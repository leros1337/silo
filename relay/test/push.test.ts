import { exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { env } from "cloudflare:workers";
import { resetApnsCache } from "../src/apns";
import { b64uDecode, utf8 } from "../src/util";
import { DESKTOP_ID, makeEnvelope, signedHeaders } from "./helpers";

const TOKEN = "ab".repeat(32);

async function push(body: unknown, opts: { ts?: number; device?: string; signBody?: string; signPath?: string } = {}) {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  const headers = await signedHeaders({ path: "/v1/push", body: raw, ...opts });
  return exports.default.fetch("https://relay.test/v1/push", { method: "POST", headers, body: raw });
}

let apnsCalls: { url: string; init: RequestInit }[];
let apnsReply: () => Response;

beforeEach(() => {
  resetApnsCache();
  apnsCalls = [];
  apnsReply = () => new Response("", { status: 200, headers: { "apns-id": "APNS-UUID-1" } });
  const real = globalThis.fetch;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : (input as Request).url;
    if (url.includes("push.apple.com")) {
      apnsCalls.push({ url, init: init ?? {} });
      return apnsReply();
    }
    return real(input as RequestInfo, init);
  });
});
afterEach(() => vi.restoreAllMocks());

describe("auth", () => {
  const body = { token: TOKEN, env: "development", envelope: makeEnvelope() };

  it("accepts a valid signature", async () => {
    expect((await push(body)).status).toBe(200);
  });
  it("rejects unknown device", async () => {
    expect((await push(body, { device: "AAAAAAAAAAAAAAAAAAAAAA" })).status).toBe(401);
  });
  it("rejects missing headers", async () => {
    const r = await exports.default.fetch("https://relay.test/v1/push", { method: "POST", body: JSON.stringify(body) });
    expect(r.status).toBe(401);
  });
  it("rejects clock skew beyond 60 s (both directions)", async () => {
    const now = Math.floor(Date.now() / 1000);
    expect((await push(body, { ts: now - 120 })).status).toBe(401);
    expect((await push(body, { ts: now + 120 })).status).toBe(401);
  });
  it("accepts skew within window", async () => {
    expect((await push(body, { ts: Math.floor(Date.now() / 1000) - 30 })).status).toBe(200);
  });
  it("rejects tampered body", async () => {
    const other = JSON.stringify({ ...body, token: "cd".repeat(32) });
    expect((await push(JSON.stringify(body), { signBody: other })).status).toBe(401);
  });
  it("rejects tampered path", async () => {
    expect((await push(body, { signPath: "/v1/other" })).status).toBe(401);
  });
  it("rejects garbage signature", async () => {
    const raw = JSON.stringify(body);
    const h = await signedHeaders({ path: "/v1/push", body: raw });
    h["x-silo-signature"] = "AAAA";
    const r = await exports.default.fetch("https://relay.test/v1/push", { method: "POST", headers: h, body: raw });
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "unauthorized" });
  });
});

describe("POST /v1/push", () => {
  it("sends the APNs request with the right headers, JWT and payload", async () => {
    const envelope = makeEnvelope();
    const r = await push({ token: TOKEN, env: "development", envelope });
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ apns_id: "APNS-UUID-1" });

    expect(apnsCalls).toHaveLength(1);
    const { url, init } = apnsCalls[0]!;
    expect(url).toBe(`https://api.sandbox.push.apple.com/3/device/${TOKEN}`);
    expect(init.method).toBe("POST");
    const h = new Headers(init.headers);
    expect(h.get("apns-topic")).toBe("dev.silo.test");
    expect(h.get("apns-push-type")).toBe("alert");
    expect(h.get("apns-priority")).toBe("10");
    expect(h.get("apns-collapse-id")).toBe(envelope.id);
    const exp = Number(h.get("apns-expiration"));
    expect(Math.abs(exp - (Date.now() / 1000 + 60))).toBeLessThan(5);

    expect(JSON.parse(init.body as string)).toEqual({
      aps: {
        alert: { title: "Silo", body: "Signature request — tap to review" },
        "mutable-content": 1,
        "interruption-level": "time-sensitive",
        sound: "default",
        "thread-id": "silo",
      },
      silo: envelope,
    });

    // JWT shape + ES256 signature
    const auth = h.get("authorization")!;
    expect(auth.startsWith("bearer ")).toBe(true);
    const [hdr, claims, sig] = auth.slice(7).split(".") as [string, string, string];
    const dec = (s: string) => JSON.parse(new TextDecoder().decode(b64uDecode(s)!));
    expect(dec(hdr)).toEqual({ alg: "ES256", kid: "KEYID12345" });
    const c = dec(claims);
    expect(c.iss).toBe("TEAMID1234");
    expect(Math.abs(c.iat - Date.now() / 1000)).toBeLessThan(5);
    const priv = await crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(atob(env.APNS_KEY_P8.replace(/-----[A-Z ]+-----|\s/g, "")), (ch) => ch.charCodeAt(0)),
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"],
    );
    const jwk = (await crypto.subtle.exportKey("jwk", priv)) as JsonWebKey;
    delete jwk.d;
    jwk.key_ops = ["verify"];
    const pub = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const sigBytes = b64uDecode(sig)!;
    expect(sigBytes.length).toBe(64);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sigBytes, utf8(`${hdr}.${claims}`))).toBe(true);
  });

  it("uses the production host and caches the JWT", async () => {
    await push({ token: TOKEN, env: "production", envelope: makeEnvelope() });
    await push({ token: TOKEN, env: "production", envelope: makeEnvelope() });
    expect(apnsCalls[0]!.url.startsWith("https://api.push.apple.com/3/device/")).toBe(true);
    const a = new Headers(apnsCalls[0]!.init.headers).get("authorization");
    const b = new Headers(apnsCalls[1]!.init.headers).get("authorization");
    expect(a).toBe(b);
  });

  it("refreshes the JWT after 50 minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date());
      await push({ token: TOKEN, env: "production", envelope: makeEnvelope() });
      vi.setSystemTime(Date.now() + 51 * 60 * 1000);
      await push({ token: TOKEN, env: "production", envelope: makeEnvelope() });
    } finally {
      vi.useRealTimers();
    }
    const a = new Headers(apnsCalls[0]!.init.headers).get("authorization");
    const b = new Headers(apnsCalls[1]!.init.headers).get("authorization");
    expect(a).not.toBe(b);
  });

  it("validates input", async () => {
    const e = makeEnvelope();
    expect((await push({ token: "zz", env: "development", envelope: e })).status).toBe(400);
    expect((await push({ token: TOKEN, env: "staging", envelope: e })).status).toBe(400);
    expect((await push({ token: TOKEN, env: "development" })).status).toBe(400);
    expect((await push({ token: TOKEN, env: "development", envelope: { ...e, ct: 5 } })).status).toBe(400);
    expect((await push({ token: TOKEN, env: "development", envelope: { ...e, v: 2 } })).status).toBe(400);
    expect((await push("not json")).status).toBe(400);
    expect(apnsCalls).toHaveLength(0);
  });

  it("rejects envelope.from that is not the authenticated device", async () => {
    const r = await push({ token: TOKEN, env: "development", envelope: makeEnvelope({ from: "AAAAAAAAAAAAAAAAAAAAAA" }) });
    expect(r.status).toBe(403);
    expect(apnsCalls).toHaveLength(0);
  });

  it("returns 413 when the APNs payload exceeds 4096 bytes", async () => {
    const r = await push({ token: TOKEN, env: "development", envelope: makeEnvelope({ ct: "A".repeat(4200) }) });
    expect(r.status).toBe(413);
    expect(apnsCalls).toHaveLength(0);
  });

  it("returns 413 when the request body exceeds 64 KiB", async () => {
    const r = await push({ token: TOKEN, env: "development", envelope: makeEnvelope({ ct: "A".repeat(70000) }) });
    expect(r.status).toBe(413);
  });

  it("maps APNs 410 to 410", async () => {
    apnsReply = () => Response.json({ reason: "Unregistered" }, { status: 410 });
    expect((await push({ token: TOKEN, env: "development", envelope: makeEnvelope() })).status).toBe(410);
  });
  it("maps APNs 400 BadDeviceToken to 410", async () => {
    apnsReply = () => Response.json({ reason: "BadDeviceToken" }, { status: 400 });
    expect((await push({ token: TOKEN, env: "development", envelope: makeEnvelope() })).status).toBe(410);
  });
  it("maps other APNs errors to 502 with the reason", async () => {
    apnsReply = () => Response.json({ reason: "TooManyRequests" }, { status: 429 });
    const r = await push({ token: TOKEN, env: "development", envelope: makeEnvelope() });
    expect(r.status).toBe(502);
    const j = (await r.json()) as { error: string; reason: string };
    expect(j.reason).toBe("TooManyRequests");
    expect(j.error).toContain("TooManyRequests");
  });
  it("maps APNs 400 with another reason to 502", async () => {
    apnsReply = () => Response.json({ reason: "PayloadEmpty" }, { status: 400 });
    expect((await push({ token: TOKEN, env: "development", envelope: makeEnvelope() })).status).toBe(502);
  });
});

describe("misc routes", () => {
  it("health", async () => {
    const r = await exports.default.fetch("https://relay.test/v1/health");
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ ok: true });
  });
  it("404 JSON", async () => {
    const r = await exports.default.fetch("https://relay.test/nope");
    expect(r.status).toBe(404);
    expect(r.headers.get("content-type")).toContain("application/json");
    expect(await r.json()).toEqual({ error: "not found" });
  });
  it("uses DESKTOP_ID constant", () => expect(DESKTOP_ID).toHaveLength(22));
});

describe("POST /v1/push with fetch", () => {
  const hint = (over: Record<string, unknown> = {}) => ({
    v: 1,
    from: DESKTOP_ID,
    to: "mxhZcyqL2g5hSK2OyaCPjQ",
    id: "AAECAwQFBgcICQoLDA0ODw",
    endpoints: ["http://100.101.102.103:7465", "https://mac.tail1234.ts.net:7465"],
    relay: true,
    ...over,
  });
  const send = (f: unknown) => push({ token: TOKEN, env: "development", fetch: f });

  it("sends silo_fetch with the same aps block and collapse id", async () => {
    const f = hint();
    const r = await send(f);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ apns_id: "APNS-UUID-1" });
    const { init } = apnsCalls[0]!;
    expect(new Headers(init.headers).get("apns-collapse-id")).toBe(f.id);
    const p = JSON.parse(init.body as string);
    expect(p.silo).toBeUndefined();
    expect(p.silo_fetch).toEqual(f);
    expect(p.aps).toEqual({
      alert: { title: "Silo", body: "Signature request — tap to review" },
      "mutable-content": 1,
      "interruption-level": "time-sensitive",
      sound: "default",
      "thread-id": "silo",
    });
  });

  it("rejects both envelope and fetch, or neither", async () => {
    expect((await push({ token: TOKEN, env: "development", envelope: makeEnvelope(), fetch: hint() })).status).toBe(400);
    expect((await push({ token: TOKEN, env: "development" })).status).toBe(400);
    expect(apnsCalls).toHaveLength(0);
  });

  it("validates fetch fields", async () => {
    const bad: Record<string, unknown>[] = [
      { v: 2 },
      { to: "short" },
      { id: "short" },
      { id: 5 },
      { endpoints: "http://x" },
      { endpoints: Array(9).fill("http://a") },
      { endpoints: ["ftp://a"] },
      { endpoints: [5] },
      { endpoints: ["http://" + "a".repeat(250)] },
      { relay: "yes" },
    ];
    for (const o of bad) expect((await send(hint(o))).status, JSON.stringify(o).slice(0, 40)).toBe(400);
    expect((await send("str")).status).toBe(400);
    expect(apnsCalls).toHaveLength(0);
  });

  it("accepts 8 endpoints and empty list", async () => {
    expect((await send(hint({ endpoints: Array(8).fill("http://a:1") }))).status).toBe(200);
    expect((await send(hint({ endpoints: [] }))).status).toBe(200);
  });

  it("rejects fetch.from that is not the authenticated device", async () => {
    expect((await send(hint({ from: "AAAAAAAAAAAAAAAAAAAAAA" }))).status).toBe(403);
  });
});
