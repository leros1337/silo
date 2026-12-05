import { env } from "cloudflare:workers";
import { runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CLAIM_TTL_MS, tokenKey } from "../src/phones";
import { b64uDecode } from "../src/util";
import { call, makeEnvelope, makeGrant, mockApns, newIdentity, randomToken, register, type Identity } from "./helpers";

let apns: ReturnType<typeof mockApns>;
beforeEach(() => {
  apns = mockApns();
});
afterEach(() => vi.restoreAllMocks());

const phoneStub = (id: string) => env.PHONES.get(env.PHONES.idFromName(id));
const tokenOwner = async (token: string) => env.TOKENS.get(env.TOKENS.idFromName(await tokenKey(token))).owner();
const stored = (id: string) => runInDurableObject(phoneStub(id), async (_i, st) => Object.fromEntries(await st.storage.list()));

const claim = (phone: Identity, token: string, o: { env?: string; topic?: string } = {}, e?: Record<string, unknown>) =>
  call(phone, "POST", "/v1/phones/claim", { token, env: o.env ?? "development", topic: o.topic ?? "dev.silo.test" }, { env: e });
const confirm = (phone: Identity, nonce: unknown) => call(phone, "POST", "/v1/phones/claim/confirm", { nonce });
const lastNonce = (): string => JSON.parse(apns.calls[apns.calls.length - 1]!.init.body as string).silo_claim.nonce;

/** Phone `old` holds `token`; phone `me` wants it. */
async function contested() {
  const old = await newIdentity();
  const me = await newIdentity();
  const token = randomToken();
  expect((await register(old, { token, env: "production" })).status).toBe(200);
  expect((await register(me, { token })).status).toBe(409);
  return { old, me, token };
}

describe("POST /v1/phones/claim", () => {
  it("sends a background push with a nonce to the contested token (202)", async () => {
    const { me, token } = await contested();
    const r = await claim(me, token, { topic: "dev.silo.other" });
    expect(r.status).toBe(202);
    expect(apns.calls).toHaveLength(1);
    const { url, init } = apns.calls[0]!;
    // the claimer's env/topic: it is the device that holds the token now
    expect(url).toBe(`https://api.sandbox.push.apple.com/3/device/${token}`);
    const h = new Headers(init.headers);
    expect(h.get("apns-push-type")).toBe("background");
    expect(h.get("apns-priority")).toBe("5");
    expect(h.get("apns-topic")).toBe("dev.silo.other");
    expect(h.get("apns-collapse-id")).toBeNull();
    expect(h.get("authorization")!.startsWith("bearer ")).toBe(true);
    const payload = JSON.parse(init.body as string);
    expect(Object.keys(payload).sort()).toEqual(["aps", "silo_claim"]);
    expect(payload.aps).toEqual({ "content-available": 1 });
    expect(Object.keys(payload.silo_claim)).toEqual(["nonce"]);
    expect(b64uDecode(payload.silo_claim.nonce)).toHaveLength(16);
  });

  it("registers directly (200, no push) when the token is free or already ours", async () => {
    const me = await newIdentity();
    const token = randomToken();
    const r = await claim(me, token);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ registered: true });
    expect((await claim(me, token)).status).toBe(200);
    expect(apns.calls).toHaveLength(0);
    expect(await tokenOwner(token)).toBe(me.id);
  });

  it("validates like registration (400 / 422 / 401)", async () => {
    const me = await newIdentity();
    expect((await call(me, "POST", "/v1/phones/claim", { token: "zz", env: "development", topic: "dev.silo.test" })).status).toBe(400);
    expect((await claim(me, randomToken(), { topic: "com.example.unknown" })).status).toBe(422);
    expect((await call(null, "POST", "/v1/phones/claim", { token: randomToken(), env: "development", topic: "dev.silo.test" })).status).toBe(401);
  });

  it("at most 3 claims per phone id per hour", async () => {
    const { me, token } = await contested();
    for (let i = 0; i < 3; i++) expect((await claim(me, token)).status).toBe(202);
    const r = await claim(me, token);
    expect(r.status).toBe(429);
    expect(Number(r.headers.get("retry-after"))).toBe(1200);
    expect(apns.calls).toHaveLength(3);
  });

  it("APNs 410 for the token: 410 and the stale holder is unregistered", async () => {
    const { old, me, token } = await contested();
    apns.reply = () => Response.json({ reason: "Unregistered" }, { status: 410 });
    expect((await claim(me, token)).status).toBe(410);
    expect((await stored(old.id)).reg).toBeUndefined();
    expect(await tokenOwner(token)).toBeNull();
    apns.reply = () => new Response("", { status: 200 });
    expect((await register(me, { token })).status).toBe(200);
  });
});

describe("POST /v1/phones/claim/confirm", () => {
  it("the right nonce moves the token; the old registration and revocations are deleted", async () => {
    const { old, me, token } = await contested();
    const desktop = await newIdentity();
    await call(old, "POST", "/v1/phones/revoke", { desktop: desktop.id, before: 1764900000 });
    expect((await claim(me, token)).status).toBe(202);
    const r = await confirm(me, lastNonce());
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ registered: true });

    expect(await tokenOwner(token)).toBe(me.id);
    expect(await stored(old.id)).toEqual({});
    const mine = await stored(me.id);
    expect(mine.reg).toMatchObject({ id: me.id, sig_pub: me.pub, token, env: "development", topic: "dev.silo.test" });
    expect(mine.claim).toBeUndefined();

    // pushes now reach the token through the new phone only
    const gOld = await makeGrant(old, desktop.id);
    expect((await call(desktop, "POST", "/v1/push", { phone: old.id, grant: gOld, envelope: makeEnvelope(desktop.id, old.id) })).status).toBe(404);
    const g = await makeGrant(me, desktop.id);
    expect((await call(desktop, "POST", "/v1/push", { phone: me.id, grant: g, envelope: makeEnvelope(desktop.id, me.id) })).status).toBe(200);
    expect(apns.calls[apns.calls.length - 1]!.url).toBe(`https://api.sandbox.push.apple.com/3/device/${token}`);
  });

  it("releases the claimer's previous token", async () => {
    const { me, token } = await contested();
    const mine = randomToken();
    expect((await register(me, { token: mine })).status).toBe(200);
    expect((await claim(me, token)).status).toBe(202);
    expect((await confirm(me, lastNonce())).status).toBe(200);
    expect(await tokenOwner(mine)).toBeNull();
    expect(await tokenOwner(token)).toBe(me.id);
  });

  it("403 for a wrong nonce, then the right one still works once", async () => {
    const { me, token } = await contested();
    await claim(me, token);
    const nonce = lastNonce();
    expect((await confirm(me, "AAAAAAAAAAAAAAAAAAAAAA")).status).toBe(403);
    expect((await confirm(me, nonce.slice(0, -1))).status).toBe(403);
    expect((await confirm(me, nonce)).status).toBe(200);
    expect((await confirm(me, nonce)).status).toBe(403); // single use
  });

  it("403 for a foreign nonce (bound to the claiming phone id)", async () => {
    const { old, me, token } = await contested();
    const other = await newIdentity();
    await claim(me, token);
    const mine = lastNonce();
    await claim(other, token);
    const theirs = lastNonce();
    // `me` presents the nonce sent for `other`'s claim, and a phone without a claim tries mine
    expect((await confirm(me, theirs)).status).toBe(403);
    expect((await confirm(await newIdentity(), mine)).status).toBe(403);
    // the holder itself cannot hijack either
    expect((await confirm(old, mine)).status).toBe(403);
    expect(await tokenOwner(token)).toBe(old.id);
    expect((await confirm(me, mine)).status).toBe(200);
  });

  it("403 once the nonce is older than 120 s", async () => {
    const { old, me, token } = await contested();
    const t0 = Date.now();
    await claim(me, token);
    const nonce = lastNonce();
    vi.spyOn(Date, "now").mockReturnValue(t0 + CLAIM_TTL_MS + 1000);
    expect((await confirm(me, nonce)).status).toBe(403);
    expect(await tokenOwner(token)).toBe(old.id);
    expect((await stored(old.id)).reg).toBeDefined();
  });

  it("400 malformed, 401 unsigned", async () => {
    const me = await newIdentity();
    expect((await confirm(me, 5)).status).toBe(400);
    expect((await call(null, "POST", "/v1/phones/claim/confirm", { nonce: "x" })).status).toBe(401);
  });
});
