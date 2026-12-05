import { DurableObject } from "cloudflare:workers";
import type { RelayEnv } from "./env";
import { hex, sha256 } from "./util";

/** Registrations not refreshed for this long are deleted (§6.7). */
export const RETENTION_MS = 180 * 24 * 3600 * 1000;
/** A token-claim nonce must be confirmed within this window (§6.5). */
export const CLAIM_TTL_MS = 120_000;

export type ApnsEnvironment = "development" | "production";

export interface Registration {
  id: string;
  /** b64u X9.63 signing public key, fixed by the first registration. */
  sig_pub: string;
  token: string;
  env: ApnsEnvironment;
  topic: string;
  /** ms since epoch of the last registration / refresh. */
  updated: number;
}

export type RegistrationInput = Omit<Registration, "updated">;

export interface PushTarget {
  sig_pub: string;
  token: string;
  env: ApnsEnvironment;
  topic: string;
  /** Grants for the asking desktop with iat < before are revoked (0 = none). */
  before: number;
}

export type RegisterResult = "ok" | "conflict" | "key_mismatch";
export type ConfirmResult = "ok" | "forbidden" | "key_mismatch";

interface PendingClaim extends RegistrationInput {
  exp: number;
}

const REG = "reg";
const REV = "rev:";
/** Retention deadline for revocations kept after an APNs 410 dropped the registration. */
const REV_UNTIL = "rev_until";
/** The claim this phone started (it is the claimer). */
const CLAIM = "claim";

export async function tokenKey(token: string): Promise<string> {
  return hex(await sha256(token));
}

export function phoneStub(env: Pick<RelayEnv, "PHONES">, id: string) {
  return env.PHONES.get(env.PHONES.idFromName(id));
}

export async function tokenStub(env: Pick<RelayEnv, "TOKENS">, token: string) {
  return env.TOKENS.get(env.TOKENS.idFromName(await tokenKey(token)));
}

/**
 * One instance per phone id (SQLite-backed storage). Keys:
 * - "reg": the registration
 * - "rev:<desktop id>": revocation `before` (unix s)
 * - "rev_until": retention deadline for revocations kept after an APNs 410
 * - "claim": a pending token claim started by this phone (expires after 120 s)
 * One alarm covers retention (updated + 180 d) and claim expiry.
 */
export class PhoneRegistry extends DurableObject<RelayEnv> {
  // Serialises mutations: they await other Durable Objects, which would
  // otherwise let a second mutation interleave.
  private chain: Promise<unknown> = Promise.resolve();
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.chain.then(fn, fn);
    this.chain = p.catch(() => undefined);
    return p;
  }

  private reg(): Promise<Registration | undefined> {
    return this.ctx.storage.get<Registration>(REG);
  }

  register(r: RegistrationInput): Promise<RegisterResult> {
    return this.serial(async () => {
      const cur = await this.reg();
      // The self-certifying id already binds the key; this is defence in depth.
      if (cur && cur.sig_pub !== r.sig_pub) return "key_mismatch";
      if (!cur || cur.token !== r.token) {
        const idx = await tokenStub(this.env, r.token);
        let owner = await idx.claim(r.id);
        if (owner !== r.id) {
          // Stale index entry (owner no longer holds the token)? Take it over.
          if (await phoneStub(this.env, owner).holdsToken(r.token)) return "conflict";
          owner = await idx.claim(r.id, owner);
          if (owner !== r.id) return "conflict";
        }
      }
      await this.store(r, cur);
      return "ok";
    });
  }

  /** Persist r (index already points here) and release a previous token. */
  private async store(r: RegistrationInput, cur: Registration | undefined): Promise<void> {
    await this.ctx.storage.put<Registration>(REG, { ...r, updated: Date.now() });
    if (cur && cur.token !== r.token) await (await tokenStub(this.env, cur.token)).release(r.id);
    await this.schedule();
  }

  async holdsToken(token: string): Promise<boolean> {
    return (await this.reg())?.token === token;
  }

  async target(desktop: string): Promise<PushTarget | null> {
    const cur = await this.reg();
    if (!cur) return null;
    const before = (await this.ctx.storage.get<number>(REV + desktop)) ?? 0;
    return { sig_pub: cur.sig_pub, token: cur.token, env: cur.env, topic: cur.topic, before };
  }

  /** Revoke desktop's grants with iat < before (strict). False when not registered (404). */
  revoke(desktop: string, before: number): Promise<boolean> {
    return this.serial(async () => {
      if (!(await this.reg())) return false;
      const prev = (await this.ctx.storage.get<number>(REV + desktop)) ?? 0;
      if (before > prev) await this.ctx.storage.put(REV + desktop, before);
      return true;
    });
  }

  /** DELETE /v1/phones: registration, token index entry and revocations. */
  unregister(): Promise<boolean> {
    return this.serial(() => this.wipe());
  }

  /**
   * APNs reported the token gone. Drop the registration if it still uses that
   * token (a concurrent refresh wins). Revocations are kept until the
   * registration's retention deadline so a re-registering phone does not
   * revive revoked grants.
   */
  invalidate(token: string): Promise<boolean> {
    return this.serial(async () => {
      const cur = await this.reg();
      if (!cur || cur.token !== token) return false;
      await this.ctx.storage.delete(REG);
      await this.ctx.storage.put(REV_UNTIL, cur.updated + RETENTION_MS);
      await (await tokenStub(this.env, token)).release(cur.id);
      await this.schedule();
      return true;
    });
  }

  // ---- token claims (§6.5 "Reclaiming a token") ----------------------------

  /** Start a claim for r.token: remember it here and the nonce in the token index. */
  beginClaim(r: RegistrationInput, nonce: string): Promise<"ok" | "key_mismatch"> {
    return this.serial(async () => {
      const cur = await this.reg();
      if (cur && cur.sig_pub !== r.sig_pub) return "key_mismatch";
      const exp = Date.now() + CLAIM_TTL_MS;
      await (await tokenStub(this.env, r.token)).startClaim(r.id, nonce, exp);
      await this.ctx.storage.put<PendingClaim>(CLAIM, { ...r, exp });
      await this.schedule();
      return "ok";
    });
  }

  /**
   * Finish this phone's pending claim. On success the token index points
   * here, the previous holder's registration and revocations are deleted and
   * the token is registered to this phone.
   */
  confirmClaim(nonce: string): Promise<ConfirmResult> {
    return this.serial(async () => {
      const p = await this.ctx.storage.get<PendingClaim>(CLAIM);
      if (!p || p.exp <= Date.now()) return "forbidden";
      const cur = await this.reg();
      if (cur && cur.sig_pub !== p.sig_pub) return "key_mismatch";
      const r = await (await tokenStub(this.env, p.token)).confirmClaim(p.id, nonce);
      if (!r.ok) return "forbidden";
      await this.ctx.storage.delete(CLAIM);
      if (r.prev !== null && r.prev !== p.id) await phoneStub(this.env, r.prev).dropClaimed(p.token);
      const { exp: _exp, ...reg } = p;
      await this.store(reg, cur);
      return "ok";
    });
  }

  /** Another phone proved it owns token: delete our registration and revocations. */
  dropClaimed(token: string): Promise<void> {
    return this.serial(async () => {
      if ((await this.reg())?.token === token) await this.wipe();
    });
  }

  // ---- retention -------------------------------------------------------------

  private async wipe(): Promise<boolean> {
    const cur = await this.reg();
    // No-op when the index already moved to a claimer.
    if (cur) await (await tokenStub(this.env, cur.token)).release(cur.id);
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    return cur !== undefined;
  }

  /** Next alarm: min(retention deadline, pending claim expiry); nothing left -> wipe. */
  private async schedule(): Promise<void> {
    const cur = await this.reg();
    const deadline = cur ? cur.updated + RETENTION_MS : await this.ctx.storage.get<number>(REV_UNTIL);
    const claim = await this.ctx.storage.get<PendingClaim>(CLAIM);
    const next = Math.min(deadline ?? Infinity, claim?.exp ?? Infinity);
    if (next === Infinity) await this.wipe();
    else await this.ctx.storage.setAlarm(next);
  }

  async alarm(): Promise<void> {
    await this.serial(async () => {
      const now = Date.now();
      const claim = await this.ctx.storage.get<PendingClaim>(CLAIM);
      if (claim && claim.exp <= now) await this.ctx.storage.delete(CLAIM);
      const cur = await this.reg();
      const deadline = cur ? cur.updated + RETENTION_MS : await this.ctx.storage.get<number>(REV_UNTIL);
      if (deadline !== undefined && now >= deadline) {
        await this.wipe();
        return;
      }
      await this.schedule();
    });
  }
}

interface IndexClaim {
  nonce: string;
  exp: number;
}

function sameNonce(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/**
 * One instance per APNs token, named by hex SHA-256(token) so the raw token is
 * never a Durable Object name. Holds the owning phone id and pending claim
 * nonces ("claim:<claimer id>" -> {nonce, exp}).
 */
export class TokenIndex extends DurableObject<RelayEnv> {
  /** Claim for phone (or take over from `replace`). Returns the owner afterwards. */
  async claim(phone: string, replace?: string): Promise<string> {
    const owner = await this.ctx.storage.get<string>("owner");
    if (owner === undefined || owner === phone || (replace !== undefined && owner === replace)) {
      await this.ctx.storage.put("owner", phone);
      return phone;
    }
    return owner;
  }

  async release(phone: string): Promise<void> {
    if ((await this.ctx.storage.get<string>("owner")) === phone) await this.ctx.storage.delete("owner");
    await this.cleanup();
  }

  async owner(): Promise<string | null> {
    return (await this.ctx.storage.get<string>("owner")) ?? null;
  }

  async startClaim(claimer: string, nonce: string, exp: number): Promise<void> {
    await this.ctx.storage.put<IndexClaim>(`claim:${claimer}`, { nonce, exp });
    await this.cleanup();
  }

  /** Valid, unexpired nonce bound to claimer: move ownership. Single use. */
  async confirmClaim(claimer: string, nonce: string): Promise<{ ok: boolean; prev: string | null }> {
    const key = `claim:${claimer}`;
    const c = await this.ctx.storage.get<IndexClaim>(key);
    if (!c || c.exp <= Date.now() || !sameNonce(c.nonce, nonce)) return { ok: false, prev: null };
    const prev = (await this.ctx.storage.get<string>("owner")) ?? null;
    await this.ctx.storage.delete(key);
    await this.ctx.storage.put("owner", claimer);
    await this.cleanup();
    return { ok: true, prev };
  }

  /** Drop expired claims; delete everything once nothing is left. */
  private async cleanup(): Promise<void> {
    const now = Date.now();
    let next = Infinity;
    for (const [k, c] of await this.ctx.storage.list<IndexClaim>({ prefix: "claim:" })) {
      if (c.exp <= now) await this.ctx.storage.delete(k);
      else next = Math.min(next, c.exp);
    }
    const owner = await this.ctx.storage.get<string>("owner");
    if (owner === undefined && next === Infinity) {
      await this.ctx.storage.deleteAlarm();
      await this.ctx.storage.deleteAll();
    } else if (next === Infinity) await this.ctx.storage.deleteAlarm();
    else await this.ctx.storage.setAlarm(next);
  }

  async alarm(): Promise<void> {
    await this.cleanup();
  }
}
