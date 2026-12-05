import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import pkg from "../package.json";
import { call, dispatch, makeEnvelope, makeGrant, mockApns, newIdentity, register, setup, signedHeaders } from "./helpers";

let apns: ReturnType<typeof mockApns>;
beforeEach(() => {
  apns = mockApns();
});
afterEach(() => vi.restoreAllMocks());

async function pushFor(o: Awaited<ReturnType<typeof setup>>) {
  return { phone: o.phone.id, grant: o.grant, envelope: makeEnvelope(o.desktop.id, o.phone.id) };
}

describe("device authentication", () => {
  it("accepts a valid signature with X-Silo-Key", async () => {
    const s = await setup();
    expect((await call(s.desktop, "POST", "/v1/push", await pushFor(s))).status).toBe(200);
  });

  it("401 when X-Silo-Key does not hash to X-Silo-Device", async () => {
    const s = await setup();
    const other = await newIdentity();
    const body = await pushFor(s);
    // signed by the desktop, but presenting another device's key
    expect((await call(s.desktop, "POST", "/v1/push", body, { key: other.pub })).status).toBe(401);
    // signed by `other` with its own key, claiming the desktop's id
    const r = await call(other, "POST", "/v1/push", body, { device: s.desktop.id });
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "unauthorized" });
  });

  it("401 when X-Silo-Key is missing or garbage", async () => {
    const s = await setup();
    const raw = JSON.stringify(await pushFor(s));
    const h = await signedHeaders(s.desktop, { path: "/v1/push", body: raw });
    delete h["x-silo-key"];
    expect((await dispatch(new Request("https://relay.test/v1/push", { method: "POST", headers: h, body: raw }))).status).toBe(401);
    expect((await call(s.desktop, "POST", "/v1/push", raw, { key: "AAAA" })).status).toBe(401);
  });

  it("401 on missing headers, skew, tampered body/path, garbage signature", async () => {
    const s = await setup();
    const body = await pushFor(s);
    const raw = JSON.stringify(body);
    expect((await dispatch(new Request("https://relay.test/v1/push", { method: "POST", body: raw }))).status).toBe(401);
    const now = Math.floor(Date.now() / 1000);
    expect((await call(s.desktop, "POST", "/v1/push", body, { ts: now - 120 })).status).toBe(401);
    expect((await call(s.desktop, "POST", "/v1/push", body, { ts: now + 120 })).status).toBe(401);
    expect((await call(s.desktop, "POST", "/v1/push", body, { ts: now - 30 })).status).toBe(200);
    expect((await call(s.desktop, "POST", "/v1/push", raw, { signBody: raw + " " })).status).toBe(401);
    expect((await call(s.desktop, "POST", "/v1/push", body, { signPath: "/v1/other" })).status).toBe(401);
    const h = await signedHeaders(s.desktop, { path: "/v1/push", body: raw });
    h["x-silo-signature"] = "AAAA";
    const r = await dispatch(new Request("https://relay.test/v1/push", { method: "POST", headers: h, body: raw }));
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "unauthorized" });
  });

  it("authenticates phones the same way", async () => {
    const phone = await newIdentity();
    const other = await newIdentity();
    expect((await register(phone, {}, { key: other.pub })).status).toBe(401);
    expect((await register(phone)).status).toBe(200);
  });
});

describe("private mode (DESKTOPS)", () => {
  const formats = {
    array: (id: string) => JSON.stringify([id]),
    "legacy object": (id: string) => JSON.stringify({ [id]: "ignored-key" }),
  };
  for (const [name, fmt] of Object.entries(formats)) {
    it(`allowlists desktops (${name})`, async () => {
      const s = await setup();
      const stranger = await newIdentity();
      const env = { DESKTOPS: fmt(s.desktop.id) };
      expect((await call(s.desktop, "POST", "/v1/push", await pushFor(s), { env })).status).toBe(200);

      // A non-allowlisted desktop with a perfectly valid grant: uniform 401.
      const g = await makeGrant(s.phone, stranger.id);
      const body = { phone: s.phone.id, grant: g, envelope: makeEnvelope(stranger.id, s.phone.id) };
      const r = await call(stranger, "POST", "/v1/push", body, { env });
      expect(r.status).toBe(401);
      expect(await r.json()).toEqual({ error: "unauthorized" });
      // WebSocket and stash PUT are desktop endpoints too.
      const wsPath = `/v1/relay/${stranger.id}/ws`;
      expect((await call(stranger, "GET", wsPath, undefined, { env, headers: { upgrade: "websocket" } })).status).toBe(401);
      const stashPath = `/v1/relay/${stranger.id}/stash/AAECAwQFBgcICQoLDA0ODw`;
      expect((await call(stranger, "PUT", stashPath, makeEnvelope(stranger.id, s.phone.id), { env })).status).toBe(401);
      // In public mode the same request is fine.
      expect((await call(stranger, "POST", "/v1/push", body)).status).toBe(200);
    });
  }

  it("phones may always register; info reports the mode", async () => {
    const env = { DESKTOPS: JSON.stringify([]) };
    expect((await register(await newIdentity(), {}, { env })).status).toBe(200);
    expect(((await (await call(null, "GET", "/v1/info", undefined, { env })).json()) as { mode: string }).mode).toBe("private");
  });

  it("a malformed DESKTOPS fails closed", async () => {
    const s = await setup();
    const env = { DESKTOPS: "{not json" };
    expect((await call(s.desktop, "POST", "/v1/push", await pushFor(s), { env })).status).toBe(401);
  });

  it("an empty DESKTOPS is public", async () => {
    const s = await setup();
    expect((await call(s.desktop, "POST", "/v1/push", await pushFor(s), { env: { DESKTOPS: "" } })).status).toBe(200);
  });
});

describe("GET /v1/info, /v1/health", () => {
  it("reports capabilities", async () => {
    const r = await call(null, "GET", "/v1/info");
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({
      v: 1,
      impl: "silo-relay-worker",
      version: pkg.version,
      mode: "public",
      push: "direct",
      apns_topics: ["dev.silo.test", "dev.silo.other"],
      stash_ttl: 120,
    });
  });

  it("push none without APNs secrets", async () => {
    const r = await call(null, "GET", "/v1/info", undefined, { env: { APNS_KEY_P8: undefined } });
    expect(await r.json()).toMatchObject({ push: "none", apns_topics: [] });
  });

  it("health", async () => {
    const r = await call(null, "GET", "/v1/health");
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ ok: true });
  });

  it("404 JSON", async () => {
    const r = await call(null, "GET", "/nope");
    expect(r.status).toBe(404);
    expect(r.headers.get("content-type")).toContain("application/json");
    expect(await r.json()).toEqual({ error: "not found" });
    expect(apns.calls).toHaveLength(0);
  });
});
