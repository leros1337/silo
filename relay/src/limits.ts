import { DurableObject } from "cloudflare:workers";
import { limit, type LimitConfig, type LimitName } from "./config";
import type { RelayEnv } from "./env";
import { tooMany } from "./util";

interface Bucket {
  tokens: number;
  at: number;
}

export interface TakeResult {
  ok: boolean;
  /** Seconds until a token is available (when !ok). */
  retryAfter: number;
}

/**
 * Token bucket, one instance per "<scope>:<subject>". State is persisted so an
 * evicted instance does not reset its budget; an alarm deletes it once the
 * bucket would be full again (so idle subjects leave nothing behind).
 */
export class Limiter extends DurableObject<RelayEnv> {
  async take(cfg: LimitConfig): Promise<TakeResult> {
    const now = Date.now();
    const b = (await this.ctx.storage.get<Bucket>("b")) ?? { tokens: cfg.burst, at: now };
    const tokens = Math.min(cfg.burst, b.tokens + (Math.max(0, now - b.at) / 1000) * cfg.rate);
    if (tokens < 1) {
      await this.ctx.storage.put<Bucket>("b", { tokens, at: now });
      return { ok: false, retryAfter: (1 - tokens) / cfg.rate };
    }
    const left = tokens - 1;
    await this.ctx.storage.put<Bucket>("b", { tokens: left, at: now });
    await this.ctx.storage.setAlarm(now + Math.ceil(((cfg.burst - left) / cfg.rate) * 1000));
    return { ok: true, retryAfter: 0 };
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

/** Throw 429 + Retry-After when the named limit for subject is exhausted. */
export async function enforce(env: RelayEnv, name: LimitName, subject: string): Promise<void> {
  const cfg = limit(env, name);
  if (!cfg) return;
  const stub = env.LIMITS.get(env.LIMITS.idFromName(`${name}:${subject}`));
  const r = await stub.take(cfg);
  if (!r.ok) throw tooMany(r.retryAfter);
}

export function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "unknown";
}

/**
 * Unauthenticated per-IP limit. With LIMIT_UNAUTH_IP set it uses the Limiter
 * DO (configurable, any period); otherwise the Workers Rate Limiting binding
 * when bound (60 / 60 s in wrangler.jsonc), else the Limiter DO default.
 */
export async function enforceUnauth(request: Request, env: RelayEnv): Promise<void> {
  const ip = clientIp(request);
  if (env.LIMIT_UNAUTH_IP === undefined && env.RELAY_LIMITER) {
    const { success } = await env.RELAY_LIMITER.limit({ key: ip });
    if (!success) throw tooMany(60);
    return;
  }
  await enforce(env, "LIMIT_UNAUTH_IP", ip);
}
