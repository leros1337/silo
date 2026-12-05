import { env } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RETENTION_MS, tokenKey } from "../src/phones";
import { call, makeGrant, makeEnvelope, mockApns, newIdentity, randomToken, register, type Identity } from "./helpers";

afterEach(() => vi.restoreAllMocks());

const phoneStub = (id: string) => env.PHONES.get(env.PHONES.idFromName(id));
const tokenOwner = async (token: string) => env.TOKENS.get(env.TOKENS.idFromName(await tokenKey(token))).owner();
const stored = (id: string) => runInDurableObject(phoneStub(id), async (_i, state) => Object.fromEntries(await state.storage.list()));

describe("POST /v1/phones", () => {
  it("registers and stores sig_pub, token, env, topic, updated", async () => {
    const phone = await newIdentity();
    const token = randomToken();
    const r = await register(phone, { token, env: "production", topic: "dev.silo.other" });
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ registered: true });
    const s = await stored(phone.id);
    expect(s.reg).toMatchObject({ id: phone.id, sig_pub: phone.pub, token, env: "production", topic: "dev.silo.other" });
    expect(Math.abs((s.reg as { updated: number }).updated - Date.now())).toBeLessThan(5000);
    expect(await tokenOwner(token)).toBe(phone.id);
  });

  it("normalises the token to lowercase", async () => {
    const phone = await newIdentity();
    const token = randomToken();
    expect((await register(phone, { token: token.toUpperCase() })).status).toBe(200);
    expect(((await stored(phone.id)).reg as { token: string }).token).toBe(token);
  });

  it("TOFU: the same phone can refresh and change its token; the old token is released", async () => {
    const phone = await newIdentity();
    const t1 = randomToken();
    const t2 = randomToken();
    expect((await register(phone, { token: t1 })).status).toBe(200);
    expect((await register(phone, { token: t1 })).status).toBe(200);
    expect((await register(phone, { token: t2, env: "production" })).status).toBe(200);
    expect(await tokenOwner(t1)).toBeNull();
    expect(await tokenOwner(t2)).toBe(phone.id);
    // t1 is free for someone else now.
    expect((await register(await newIdentity(), { token: t1 })).status).toBe(200);
  });

  it("409 when another phone holds the token", async () => {
    const a = await newIdentity();
    const b = await newIdentity();
    const token = randomToken();
    expect((await register(a, { token })).status).toBe(200);
    const r = await register(b, { token });
    expect(r.status).toBe(409);
    expect(await tokenOwner(token)).toBe(a.id);
    expect((await stored(b.id)).reg).toBeUndefined();
  });

  it("takes over a stale token index entry", async () => {
    const a = await newIdentity();
    const b = await newIdentity();
    const token = randomToken();
    // Index says `a`, but `a` holds no registration (e.g. a crash between steps).
    await env.TOKENS.get(env.TOKENS.idFromName(await tokenKey(token))).claim(a.id);
    expect((await register(b, { token })).status).toBe(200);
    expect(await tokenOwner(token)).toBe(b.id);
  });

  it("422 for a topic this relay cannot push to", async () => {
    expect((await register(await newIdentity(), { topic: "com.example.unknown" })).status).toBe(422);
    // push: none -> no topic is pushable
    expect((await register(await newIdentity(), {}, { env: { APNS_KEY_P8: undefined } })).status).toBe(422);
  });

  it("400 on malformed bodies", async () => {
    const phone = await newIdentity();
    const bad: unknown[] = [
      { token: "zz", env: "development", topic: "dev.silo.test" },
      { token: "ab".repeat(16), env: "development", topic: "dev.silo.test" },
      { token: randomToken(), env: "staging", topic: "dev.silo.test" },
      { token: randomToken(), env: "development" },
      { token: randomToken(), env: "development", topic: 5 },
      "not json",
      [],
    ];
    for (const b of bad) expect((await call(phone, "POST", "/v1/phones", b)).status, JSON.stringify(b)).toBe(400);
  });

  it("401 without a valid signature", async () => {
    const r = await call(null, "POST", "/v1/phones", { token: randomToken(), env: "development", topic: "dev.silo.test" });
    expect(r.status).toBe(401);
  });
});

describe("DELETE /v1/phones", () => {
  it("removes the registration, its token index entry and revocations", async () => {
    const phone = await newIdentity();
    const token = randomToken();
    await register(phone, { token });
    expect((await call(phone, "POST", "/v1/phones/revoke", { desktop: phone.id, before: 1764900000 })).status).toBe(200);
    const r = await call(phone, "DELETE", "/v1/phones");
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ deleted: true });
    expect(await stored(phone.id)).toEqual({});
    expect(await tokenOwner(token)).toBeNull();
    const alarm = await runInDurableObject(phoneStub(phone.id), (_i, s) => s.storage.getAlarm());
    expect(alarm).toBeNull();
  });

  it("push to a deleted phone is 404", async () => {
    mockApns();
    const phone = await newIdentity();
    const desktop = await newIdentity();
    await register(phone);
    await call(phone, "DELETE", "/v1/phones");
    const body = { phone: phone.id, grant: await makeGrant(phone, desktop.id), envelope: makeEnvelope(desktop.id, phone.id) };
    expect((await call(desktop, "POST", "/v1/push", body)).status).toBe(404);
  });

  it("404 for an unregistered phone, 401 unsigned", async () => {
    const phone = await newIdentity();
    expect((await call(phone, "DELETE", "/v1/phones")).status).toBe(404);
    await register(phone);
    expect((await call(phone, "DELETE", "/v1/phones")).status).toBe(200);
    expect((await call(phone, "DELETE", "/v1/phones")).status).toBe(404);
    expect((await call(null, "DELETE", "/v1/phones")).status).toBe(401);
  });
});

describe("POST /v1/phones/revoke", () => {
  it("stores the latest `before` per desktop", async () => {
    const phone = await newIdentity();
    const desktop = await newIdentity();
    await register(phone);
    const rev = (before: number) => call(phone, "POST", "/v1/phones/revoke", { desktop: desktop.id, before });
    const r = await rev(1764900000);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ revoked: true });
    await rev(1764800000); // older value does not un-revoke
    expect((await stored(phone.id))[`rev:${desktop.id}`]).toBe(1764900000);
  });

  it("404 when not registered, 400 malformed, 401 unsigned", async () => {
    const phone = await newIdentity();
    const desktop = await newIdentity();
    expect((await call(phone, "POST", "/v1/phones/revoke", { desktop: desktop.id, before: 1 })).status).toBe(404);
    await register(phone);
    for (const b of [{ desktop: "short", before: 1 }, { desktop: desktop.id, before: 0 }, { desktop: desktop.id, before: "1" }, { desktop: desktop.id }]) {
      expect((await call(phone, "POST", "/v1/phones/revoke", b)).status).toBe(400);
    }
    expect((await call(null, "POST", "/v1/phones/revoke", { desktop: desktop.id, before: 1 })).status).toBe(401);
  });
});

describe("retention (§6.7)", () => {
  async function registered(): Promise<[Identity, string]> {
    const phone = await newIdentity();
    const token = randomToken();
    await register(phone, { token });
    return [phone, token];
  }

  it("schedules an alarm 180 days after the last refresh", async () => {
    const [phone] = await registered();
    const alarm = await runInDurableObject(phoneStub(phone.id), (_i, s) => s.storage.getAlarm());
    expect(Math.abs(alarm! - (Date.now() + RETENTION_MS))).toBeLessThan(5000);
  });

  it("deletes registrations not refreshed for 180 days", async () => {
    const [phone, token] = await registered();
    await call(phone, "POST", "/v1/phones/revoke", { desktop: phone.id, before: 5 });
    const t0 = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(t0 + RETENTION_MS + 1000);
    expect(await runDurableObjectAlarm(phoneStub(phone.id))).toBe(true);
    expect(await stored(phone.id)).toEqual({});
    expect(await tokenOwner(token)).toBeNull();
  });

  it("keeps (and reschedules) a registration refreshed in the meantime", async () => {
    const [phone, token] = await registered();
    const t0 = Date.now();
    // Refresh 100 days later.
    const spy = vi.spyOn(Date, "now").mockReturnValue(t0 + 100 * 86400_000);
    await runInDurableObject(phoneStub(phone.id), async (_i, s) => {
      const reg = (await s.storage.get<{ updated: number }>("reg"))!;
      await s.storage.put("reg", { ...reg, updated: Date.now() });
    });
    spy.mockReturnValue(t0 + RETENTION_MS + 1000);
    // The original alarm (t0 + 180 d) fires: the refresh keeps the registration.
    expect(await runDurableObjectAlarm(phoneStub(phone.id))).toBe(true);
    expect((await stored(phone.id)).reg).toBeDefined();
    expect(await tokenOwner(token)).toBe(phone.id);
    const alarm = await runInDurableObject(phoneStub(phone.id), (_i, s) => s.storage.getAlarm());
    expect(alarm).toBe(t0 + 100 * 86400_000 + RETENTION_MS);
  });
});
