import { env } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseLimit } from "../src/config";
import { call, freshIp, makeEnvelope, makeGrant, mockApns, newIdentity, register, setup, type EnvOverride } from "./helpers";

beforeEach(() => {
  mockApns();
});
afterEach(() => vi.restoreAllMocks());

type Ctx = Awaited<ReturnType<typeof setup>>;
const inline = (s: Ctx) => ({ phone: s.phone.id, grant: s.grant, envelope: makeEnvelope(s.desktop.id, s.phone.id) });

async function expect429(r: Response, retryAfter?: number) {
  expect(r.status).toBe(429);
  expect(await r.json()).toEqual({ error: "rate limited" });
  const ra = Number(r.headers.get("retry-after"));
  expect(ra).toBeGreaterThanOrEqual(1);
  if (retryAfter !== undefined) expect(ra).toBe(retryAfter);
}

describe("parseLimit", () => {
  it("parses count/period[/burst], off, and falls back on garbage", () => {
    expect(parseLimit("120/3600/30", "1/1")).toEqual({ burst: 30, rate: 120 / 3600 });
    expect(parseLimit("60/60", "1/1")).toEqual({ burst: 60, rate: 1 });
    expect(parseLimit("off", "1/1")).toBeNull();
    expect(parseLimit("0", "1/1")).toBeNull();
    expect(parseLimit(undefined, "20/3600")).toEqual({ burst: 20, rate: 20 / 3600 });
    expect(parseLimit("bogus", "20/3600")).toEqual({ burst: 20, rate: 20 / 3600 });
  });
});

describe("push per desktop", () => {
  it("default: burst 30, then 429 + Retry-After", async () => {
    const s = await setup();
    for (let i = 0; i < 30; i++) expect((await call(s.desktop, "POST", "/v1/push", inline(s))).status, String(i)).toBe(200);
    // 120/h -> one token every 30 s
    await expect429(await call(s.desktop, "POST", "/v1/push", inline(s)), 30);
  });

  it("configurable via LIMIT_PUSH_DESKTOP and refills over time", async () => {
    const s = await setup();
    const e: EnvOverride = { LIMIT_PUSH_DESKTOP: "2/3600" };
    const t0 = Date.now();
    expect((await call(s.desktop, "POST", "/v1/push", inline(s), { env: e })).status).toBe(200);
    expect((await call(s.desktop, "POST", "/v1/push", inline(s), { env: e })).status).toBe(200);
    await expect429(await call(s.desktop, "POST", "/v1/push", inline(s), { env: e }), 1800);
    vi.spyOn(Date, "now").mockReturnValue(t0 + 1801_000);
    expect((await call(s.desktop, "POST", "/v1/push", inline(s), { env: e })).status).toBe(200);
  });

  it("off disables it", async () => {
    const s = await setup();
    const e: EnvOverride = { LIMIT_PUSH_DESKTOP: "off" };
    for (let i = 0; i < 35; i++) expect((await call(s.desktop, "POST", "/v1/push", inline(s), { env: e })).status).toBe(200);
  });
});

describe("push per phone", () => {
  it("counts pushes from all desktops, only once the grant is valid", async () => {
    const s = await setup();
    const e: EnvOverride = { LIMIT_PUSH_PHONE: "1/3600" };
    const intruder = await newIdentity();
    // Invalid grant attempts do not consume the phone's budget.
    for (let i = 0; i < 3; i++) {
      const body = { phone: s.phone.id, grant: s.grant, envelope: makeEnvelope(intruder.id, s.phone.id) };
      expect((await call(intruder, "POST", "/v1/push", body, { env: e })).status).toBe(403);
    }
    expect((await call(s.desktop, "POST", "/v1/push", inline(s), { env: e })).status).toBe(200);
    const d2 = await newIdentity();
    const body2 = { phone: s.phone.id, grant: await makeGrant(s.phone, d2.id), envelope: makeEnvelope(d2.id, s.phone.id) };
    await expect429(await call(d2, "POST", "/v1/push", body2, { env: e }), 3600);
  });
});

describe("registrations per IP", () => {
  it("default 20 / hour", async () => {
    const ip = freshIp();
    const o = { headers: { "cf-connecting-ip": ip } };
    for (let i = 0; i < 20; i++) expect((await register(await newIdentity(), {}, o)).status, String(i)).toBe(200);
    await expect429(await register(await newIdentity(), {}, o), 180);
    // other IPs are unaffected
    expect((await register(await newIdentity())).status).toBe(200);
  });
});

describe("WebSocket connects and stash PUTs per desktop", () => {
  it("LIMIT_WS_DESKTOP", async () => {
    const d = await newIdentity();
    const o = { env: { LIMIT_WS_DESKTOP: "1/3600" } as EnvOverride, headers: { upgrade: "websocket" } };
    const r = await call(d, "GET", `/v1/relay/${d.id}/ws`, undefined, o);
    expect(r.status).toBe(101);
    r.webSocket!.accept();
    await expect429(await call(d, "GET", `/v1/relay/${d.id}/ws`, undefined, o), 3600);
    r.webSocket!.close(1000);
  });

  it("LIMIT_STASH_DESKTOP", async () => {
    const d = await newIdentity();
    const p = await newIdentity();
    const e: EnvOverride = { LIMIT_STASH_DESKTOP: "1/3600" };
    const id = "AAECAwQFBgcICQoLDA0ODw";
    const body = makeEnvelope(d.id, p.id, { id });
    expect((await call(d, "PUT", `/v1/relay/${d.id}/stash/${id}`, body, { env: e })).status).toBe(201);
    await expect429(await call(d, "PUT", `/v1/relay/${d.id}/stash/${id}`, body, { env: e }), 3600);
  });
});

describe("unauthenticated per IP", () => {
  it("LIMIT_UNAUTH_IP applies to relay POST and stash GET", async () => {
    const d = await newIdentity();
    const o = { env: { LIMIT_UNAUTH_IP: "2/60" } as EnvOverride, headers: { "cf-connecting-ip": freshIp() } };
    const body = JSON.stringify(makeEnvelope(d.id, d.id));
    expect((await call(null, "POST", `/v1/relay/${d.id}`, body, o)).status).toBe(503);
    expect((await call(null, "GET", `/v1/relay/${d.id}/stash/AAECAwQFBgcICQoLDA0ODw`, undefined, o)).status).toBe(404);
    await expect429(await call(null, "POST", `/v1/relay/${d.id}`, body, o), 30);
    await expect429(await call(null, "GET", `/v1/relay/${d.id}/stash/AAECAwQFBgcICQoLDA0ODw`, undefined, o));
  });

  it("uses the RELAY_LIMITER binding when LIMIT_UNAUTH_IP is unset", async () => {
    const d = await newIdentity();
    let calls = 0;
    const o = { env: { RELAY_LIMITER: { limit: async () => ({ success: ++calls <= 1 }) } } as EnvOverride };
    const body = JSON.stringify(makeEnvelope(d.id, d.id));
    expect((await call(null, "POST", `/v1/relay/${d.id}`, body, o)).status).toBe(503);
    await expect429(await call(null, "POST", `/v1/relay/${d.id}`, body, o), 60);
    await expect429(await call(null, "GET", `/v1/relay/${d.id}/stash/AAECAwQFBgcICQoLDA0ODw`, undefined, o), 60);
  });
});

describe("Limiter Durable Object", () => {
  it("deletes its state once the bucket would be full again", async () => {
    const stub = env.LIMITS.get(env.LIMITS.idFromName("test:alarm"));
    expect(await stub.take({ burst: 2, rate: 1 })).toEqual({ ok: true, retryAfter: 0 });
    const alarm = await runInDurableObject(stub, (_i, s) => s.storage.getAlarm());
    expect(alarm).not.toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await runInDurableObject(stub, async (_i, s) => (await s.storage.list()).size)).toBe(0);
  });
});
