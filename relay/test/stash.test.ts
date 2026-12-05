import { env, exports } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { DESKTOP_ID, PHONE_ID, makeEnvelope, signedHeaders } from "./helpers";

const ID = (n: number) => String(n).padStart(22, "A");

async function put(id: string, body: string, o: { desktop?: string; ts?: number; signPath?: string } = {}) {
  const path = `/v1/relay/${o.desktop ?? DESKTOP_ID}/stash/${id}`;
  const headers = await signedHeaders({ method: "PUT", path, body, ts: o.ts, signPath: o.signPath });
  return exports.default.fetch(`https://relay.test${path}`, { method: "PUT", headers, body });
}
// Unique client IP per call so the real 30/min local limiter never trips.
let ipN = 0;
const get = (id: string, desktop = DESKTOP_ID) =>
  exports.default.fetch(`https://relay.test/v1/relay/${desktop}/stash/${id}`, { headers: { "cf-connecting-ip": `10.0.${Math.floor(ipN / 250)}.${ipN++ % 250}` } });
const env_ = (id: string, over: Record<string, unknown> = {}) => JSON.stringify(makeEnvelope({ id, ...over }));

afterEach(() => vi.restoreAllMocks());

describe("stash", () => {
  it("put then get returns the raw envelope, repeatedly", async () => {
    const id = ID(1);
    const body = env_(id);
    expect((await put(id, body)).status).toBe(201);
    for (let i = 0; i < 2; i++) {
      const r = await get(id);
      expect(r.status).toBe(200);
      expect(await r.text()).toBe(body);
    }
  });

  it("404 for unknown id", async () => {
    expect((await get(ID(999))).status).toBe(404);
  });

  it("works while the desktop websocket is disconnected", async () => {
    const id = ID(2);
    await put(id, env_(id));
    expect((await get(id)).status).toBe(200);
  });

  it("requires auth", async () => {
    const id = ID(3);
    const body = env_(id);
    const r = await exports.default.fetch(`https://relay.test/v1/relay/${DESKTOP_ID}/stash/${id}`, { method: "PUT", body });
    expect(r.status).toBe(401);
    expect((await put(id, body, { signPath: `/v1/relay/${DESKTOP_ID}/stash/${ID(4)}` })).status).toBe(401);
    expect((await get(id)).status).toBe(404);
  });

  it("403 when desktopId is not the authenticated device", async () => {
    expect((await put(ID(5), env_(ID(5)), { desktop: PHONE_ID })).status).toBe(403);
  });

  it("400 on id or from mismatch", async () => {
    expect((await put(ID(6), env_(ID(7)))).status).toBe(400);
    expect((await put(ID(6), env_(ID(6), { from: PHONE_ID }))).status).toBe(400);
    expect((await put(ID(6), "nope")).status).toBe(400);
    expect((await get(ID(6))).status).toBe(404);
  });

  it("413 when oversize", async () => {
    const id = ID(8);
    expect((await put(id, env_(id, { ct: "A".repeat(70 * 1024) }))).status).toBe(413);
  });

  it("expires after 120 s even before the alarm fires", async () => {
    const id = ID(9);
    const t0 = Date.now();
    await put(id, env_(id));
    const spy = vi.spyOn(Date, "now").mockReturnValue(t0 + 119_000);
    expect((await get(id)).status).toBe(200);
    spy.mockReturnValue(t0 + 121_000);
    expect((await get(id)).status).toBe(404);
  });

  it("alarm reclaims expired entries", async () => {
    const id = ID(10);
    const t0 = Date.now();
    await put(id, env_(id));
    const stub = env.RELAY.get(env.RELAY.idFromName(DESKTOP_ID));
    const { runInDurableObject, runDurableObjectAlarm } = await import("cloudflare:test");
    vi.spyOn(Date, "now").mockReturnValue(t0 + 121_000);
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const keys = await runInDurableObject(stub, async (_i, state) => [...(await state.storage.list({ prefix: "stash:" })).keys()]);
    expect(keys).not.toContain("stash:" + id);
  });

  it("keeps at most 16 entries, evicting the oldest", async () => {
    for (let i = 100; i < 117; i++) expect((await put(ID(i), env_(ID(i)))).status).toBe(201);
    expect((await get(ID(100))).status).toBe(404);
    for (let i = 101; i < 117; i++) expect((await get(ID(i))).status, String(i)).toBe(200);
  });

  it("re-putting an existing id does not evict others", async () => {
    for (let i = 200; i < 216; i++) await put(ID(i), env_(ID(i)));
    await put(ID(215), env_(ID(215)));
    for (let i = 200; i < 216; i++) expect((await get(ID(i))).status).toBe(200);
  });

  it("applies the rate limiter on GET", async () => {
    const limited = { ...env, RELAY_LIMITER: { limit: async () => ({ success: false }) } };
    const r = await worker.fetch(new Request(`https://relay.test/v1/relay/${DESKTOP_ID}/stash/${ID(1)}`), limited as never);
    expect(r.status).toBe(429);
  });
});
