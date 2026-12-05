import { env } from "cloudflare:workers";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { call, makeEnvelope, newIdentity, type Identity } from "./helpers";

const ID = (n: number) => String(n).padStart(22, "A");

let desktop: Identity;
let phone: Identity;
beforeAll(async () => {
  desktop = await newIdentity();
  phone = await newIdentity();
});

const path = (id: string, d = desktop.id) => `/v1/relay/${d}/stash/${id}`;
const put = (id: string, body: string, o: { as?: Identity; desktop?: string; ts?: number; signPath?: string } = {}) =>
  call(o.as ?? desktop, "PUT", path(id, o.desktop), body, { ts: o.ts, signPath: o.signPath });
const get = (id: string, d = desktop.id) => call(null, "GET", path(id, d));
const env_ = (id: string, over: Record<string, unknown> = {}) => JSON.stringify(makeEnvelope(desktop.id, phone.id, { id, ...over }));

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

  it("requires auth (incl. a matching X-Silo-Key)", async () => {
    const id = ID(3);
    const body = env_(id);
    expect((await call(null, "PUT", path(id), body)).status).toBe(401);
    expect((await put(id, body, { signPath: path(ID(4)) })).status).toBe(401);
    const other = await newIdentity();
    expect((await call(desktop, "PUT", path(id), body, { key: other.pub })).status).toBe(401);
    expect((await get(id)).status).toBe(404);
  });

  it("403 when desktopId is not the authenticated device", async () => {
    expect((await put(ID(5), env_(ID(5)), { desktop: phone.id })).status).toBe(403);
  });

  it("400 on id or from mismatch", async () => {
    expect((await put(ID(6), env_(ID(7)))).status).toBe(400);
    expect((await put(ID(6), env_(ID(6), { from: phone.id }))).status).toBe(400);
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
    const stub = env.RELAY.get(env.RELAY.idFromName(desktop.id));
    vi.spyOn(Date, "now").mockReturnValue(t0 + 121_000);
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const keys = await runInDurableObject(stub, async (_i, state) => [...(await state.storage.list({ prefix: "stash:" })).keys()]);
    expect(keys).not.toContain("stash:" + id);
  });

  it("keeps at most 16 entries, evicting the oldest", async () => {
    // Own desktop so the 120/h stash limit and other tests' entries don't interfere.
    const d = await newIdentity();
    const mk = (i: number) => JSON.stringify(makeEnvelope(d.id, phone.id, { id: ID(i) }));
    for (let i = 100; i < 117; i++) expect((await put(ID(i), mk(i), { as: d, desktop: d.id })).status).toBe(201);
    expect((await get(ID(100), d.id)).status).toBe(404);
    for (let i = 101; i < 117; i++) expect((await get(ID(i), d.id)).status, String(i)).toBe(200);
  });

  it("re-putting an existing id does not evict others", async () => {
    const d = await newIdentity();
    const mk = (i: number) => JSON.stringify(makeEnvelope(d.id, phone.id, { id: ID(i) }));
    for (let i = 200; i < 216; i++) await put(ID(i), mk(i), { as: d, desktop: d.id });
    await put(ID(215), mk(215), { as: d, desktop: d.id });
    for (let i = 200; i < 216; i++) expect((await get(ID(i), d.id)).status).toBe(200);
  });
});
