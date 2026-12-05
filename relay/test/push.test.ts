import { env } from "cloudflare:workers";
import { runInDurableObject } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetApnsCache } from "../src/apns";
import { tokenKey } from "../src/phones";
import { b64uDecode, utf8 } from "../src/util";
import { call, makeEnvelope, makeGrant, mockApns, newIdentity, randomToken, register, setup, type EnvOverride, type Identity } from "./helpers";

let apns: ReturnType<typeof mockApns>;
beforeEach(() => {
  resetApnsCache();
  apns = mockApns();
});
afterEach(() => vi.restoreAllMocks());

const APS = {
  alert: { title: "Silo", body: "Signature request — tap to review" },
  "mutable-content": 1,
  "interruption-level": "time-sensitive",
  sound: "default",
  "thread-id": "silo",
};

type Ctx = Awaited<ReturnType<typeof setup>>;
const push = (desktop: Identity, body: unknown, e?: EnvOverride) => call(desktop, "POST", "/v1/push", body, { env: e });
const inline = (s: Ctx, over: Record<string, unknown> = {}) => ({ phone: s.phone.id, grant: s.grant, envelope: makeEnvelope(s.desktop.id, s.phone.id), ...over });
const hint = (s: Ctx, over: Record<string, unknown> = {}) => ({
  v: 1,
  from: s.desktop.id,
  to: s.phone.id,
  id: "AAECAwQFBgcICQoLDA0ODw",
  endpoints: ["http://100.101.102.103:7465", "https://mac.tail1234.ts.net:7465"],
  relay: true,
  ...over,
});

describe("POST /v1/push (inline envelope)", () => {
  it("sends APNs with the registered token, env and topic, the JWT and the payload", async () => {
    const s = await setup({ env: "development", topic: "dev.silo.other" });
    const body = inline(s);
    const r = await push(s.desktop, body);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ apns_id: "APNS-UUID-1" });

    expect(apns.calls).toHaveLength(1);
    const { url, init } = apns.calls[0]!;
    expect(url).toBe(`https://api.sandbox.push.apple.com/3/device/${s.token}`);
    expect(init.method).toBe("POST");
    const h = new Headers(init.headers);
    expect(h.get("apns-topic")).toBe("dev.silo.other");
    expect(h.get("apns-push-type")).toBe("alert");
    expect(h.get("apns-priority")).toBe("10");
    expect(h.get("apns-collapse-id")).toBe(body.envelope.id);
    expect(Math.abs(Number(h.get("apns-expiration")) - (Date.now() / 1000 + 60))).toBeLessThan(5);
    expect(JSON.parse(init.body as string)).toEqual({ aps: APS, silo: body.envelope });

    const auth = h.get("authorization")!;
    expect(auth.startsWith("bearer ")).toBe(true);
    const [hdr, claims, sig] = auth.slice(7).split(".") as [string, string, string];
    const dec = (x: string) => JSON.parse(new TextDecoder().decode(b64uDecode(x)!));
    expect(dec(hdr)).toEqual({ alg: "ES256", kid: "KEYID12345" });
    const c = dec(claims);
    expect(c.iss).toBe("TEAMID1234");
    expect(Math.abs(c.iat - Date.now() / 1000)).toBeLessThan(5);
    const priv = await crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(atob(env.APNS_KEY_P8!.replace(/-----[A-Z ]+-----|\s/g, "")), (ch) => ch.charCodeAt(0)),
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

  it("uses the production host for production registrations and caches the JWT", async () => {
    const s = await setup({ env: "production" });
    await push(s.desktop, inline(s));
    await push(s.desktop, inline(s));
    expect(apns.calls[0]!.url).toBe(`https://api.push.apple.com/3/device/${s.token}`);
    const a = new Headers(apns.calls[0]!.init.headers).get("authorization");
    const b = new Headers(apns.calls[1]!.init.headers).get("authorization");
    expect(a).toBe(b);
  });

  it("refreshes the JWT after 50 minutes", async () => {
    const s = await setup();
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date());
      await push(s.desktop, inline(s));
      vi.setSystemTime(Date.now() + 51 * 60 * 1000);
      // a fresh grant/sig timestamp is not needed: only the request ts moves
      await push(s.desktop, inline(s));
    } finally {
      vi.useRealTimers();
    }
    const a = new Headers(apns.calls[0]!.init.headers).get("authorization");
    const b = new Headers(apns.calls[1]!.init.headers).get("authorization");
    expect(a).not.toBe(b);
  });

  it("APNS_HOST overrides the Apple hosts", async () => {
    const s = await setup({ env: "production" });
    expect((await push(s.desktop, inline(s), { APNS_HOST: "http://apns.mock:8443/" })).status).toBe(200);
    expect(apns.calls[0]!.url).toBe(`http://apns.mock:8443/3/device/${s.token}`);
  });

  it("rejects a non-http(s) APNS_HOST", async () => {
    const s = await setup();
    expect((await push(s.desktop, inline(s), { APNS_HOST: "ftp://apns.mock" })).status).toBe(500);
    expect((await push(s.desktop, inline(s), { APNS_HOST: "not a url" })).status).toBe(500);
    expect(apns.calls).toHaveLength(0);
  });

  it("503 when push is not configured (push: none)", async () => {
    const s = await setup();
    expect((await push(s.desktop, inline(s), { APNS_KEY_ID: "" })).status).toBe(503);
  });

  it("validates input", async () => {
    const s = await setup();
    const e = makeEnvelope(s.desktop.id, s.phone.id);
    const bad: unknown[] = [
      inline(s, { phone: "short" }),
      inline(s, { phone: undefined }),
      inline(s, { grant: undefined }),
      inline(s, { grant: "x" }),
      inline(s, { grant: { ...s.grant, sig: "!!" } }),
      inline(s, { grant: { ...s.grant, iat: "1" } }),
      inline(s, { grant: { ...s.grant, desktop: 5 } }),
      inline(s, { envelope: undefined }),
      inline(s, { envelope: { ...e, ct: 5 } }),
      inline(s, { envelope: { ...e, v: 2 } }),
      inline(s, { fetch: hint(s) }),
      "not json",
    ];
    for (const b of bad) expect((await push(s.desktop, b)).status, JSON.stringify(b).slice(0, 80)).toBe(400);
    expect(apns.calls).toHaveLength(0);
  });

  it("403 when envelope.from is not the authenticated desktop", async () => {
    const s = await setup();
    const other = await newIdentity();
    expect((await push(s.desktop, inline(s, { envelope: makeEnvelope(other.id, s.phone.id) }))).status).toBe(403);
    expect(apns.calls).toHaveLength(0);
  });

  it("413 when the APNs payload exceeds 4096 bytes", async () => {
    const s = await setup();
    expect((await push(s.desktop, inline(s, { envelope: makeEnvelope(s.desktop.id, s.phone.id, { ct: "A".repeat(4200) }) }))).status).toBe(413);
    expect(apns.calls).toHaveLength(0);
  });

  it("413 when the request body exceeds 64 KiB", async () => {
    const s = await setup();
    expect((await push(s.desktop, inline(s, { envelope: makeEnvelope(s.desktop.id, s.phone.id, { ct: "A".repeat(70000) }) }))).status).toBe(413);
  });
});

describe("POST /v1/push (fetch notice)", () => {
  it("sends silo_fetch with the same aps block and collapse id", async () => {
    const s = await setup();
    const f = hint(s);
    const r = await push(s.desktop, { phone: s.phone.id, grant: s.grant, fetch: f });
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ apns_id: "APNS-UUID-1" });
    const { url, init } = apns.calls[0]!;
    expect(url).toBe(`https://api.sandbox.push.apple.com/3/device/${s.token}`);
    expect(new Headers(init.headers).get("apns-collapse-id")).toBe(f.id);
    expect(JSON.parse(init.body as string)).toEqual({ aps: APS, silo_fetch: f });
  });

  it("validates fetch fields", async () => {
    const s = await setup();
    const send = (f: unknown) => push(s.desktop, { phone: s.phone.id, grant: s.grant, fetch: f });
    const bad: Record<string, unknown>[] = [
      { v: 2 },
      { to: "short" },
      { id: "short" },
      { id: 5 },
      { from: 5 },
      { endpoints: "http://x" },
      { endpoints: Array(9).fill("http://a") },
      { endpoints: ["ftp://a"] },
      { endpoints: [5] },
      { endpoints: ["http://" + "a".repeat(250)] },
      { relay: "yes" },
    ];
    for (const o of bad) expect((await send(hint(s, o))).status, JSON.stringify(o).slice(0, 40)).toBe(400);
    expect((await send("str")).status).toBe(400);
    expect(apns.calls).toHaveLength(0);
  });

  it("accepts 8 endpoints and an empty list", async () => {
    const s = await setup();
    const send = (f: unknown) => push(s.desktop, { phone: s.phone.id, grant: s.grant, fetch: f });
    expect((await send(hint(s, { endpoints: Array(8).fill("http://a:1") }))).status).toBe(200);
    expect((await send(hint(s, { endpoints: [] }))).status).toBe(200);
  });

  it("403 when fetch.from is not the authenticated desktop", async () => {
    const s = await setup();
    const send = (f: unknown) => push(s.desktop, { phone: s.phone.id, grant: s.grant, fetch: f });
    expect((await send(hint(s, { from: (await newIdentity()).id }))).status).toBe(403);
  });
});

describe("grants", () => {
  it("403 for a grant issued to another desktop", async () => {
    const s = await setup();
    const other = await newIdentity();
    // `other` presents the phone's grant for s.desktop
    const body = { phone: s.phone.id, grant: s.grant, envelope: makeEnvelope(other.id, s.phone.id) };
    expect((await push(other, body)).status).toBe(403);
    expect(apns.calls).toHaveLength(0);
  });

  it("403 for a grant of another phone", async () => {
    const s = await setup();
    const t = await setup();
    // s.desktop presents a grant from phone t for itself, but targets phone s
    const g = await makeGrant(t.phone, s.desktop.id);
    expect((await push(s.desktop, inline(s, { grant: g }))).status).toBe(403);
    expect(apns.calls).toHaveLength(0);
  });

  it("403 for a forged grant (not signed by the registered key)", async () => {
    const s = await setup();
    const forger = await newIdentity();
    const forged = await makeGrant(s.phone, s.desktop.id, undefined, forger);
    expect((await push(s.desktop, inline(s, { grant: forged }))).status).toBe(403);
    // the desktop forging for itself
    const self = await makeGrant(s.phone, s.desktop.id, undefined, s.desktop);
    expect((await push(s.desktop, inline(s, { grant: self }))).status).toBe(403);
    // tampered iat, wrong version, short sig
    expect((await push(s.desktop, inline(s, { grant: { ...s.grant, iat: s.grant.iat + 1 } }))).status).toBe(403);
    expect((await push(s.desktop, inline(s, { grant: { ...s.grant, v: 2 } }))).status).toBe(403);
    expect((await push(s.desktop, inline(s, { grant: { ...s.grant, sig: "AAAA" } }))).status).toBe(403);
    expect(apns.calls).toHaveLength(0);
  });

  it("403 for a revoked grant; a newer grant works again", async () => {
    const s = await setup();
    const iat = s.grant.iat;
    expect((await call(s.phone, "POST", "/v1/phones/revoke", { desktop: s.desktop.id, before: iat + 1 })).status).toBe(200);
    expect((await push(s.desktop, inline(s))).status).toBe(403);
    // iat == before is not revoked
    const fresh = await makeGrant(s.phone, s.desktop.id, iat + 1);
    expect((await push(s.desktop, inline(s, { grant: fresh }))).status).toBe(200);
    // revocations are per desktop
    const other = await newIdentity();
    const og = await makeGrant(s.phone, other.id, iat);
    expect((await push(other, { phone: s.phone.id, grant: og, envelope: makeEnvelope(other.id, s.phone.id) })).status).toBe(200);
  });

  it("404 for an unregistered phone", async () => {
    const phone = await newIdentity();
    const desktop = await newIdentity();
    const body = { phone: phone.id, grant: await makeGrant(phone, desktop.id), envelope: makeEnvelope(desktop.id, phone.id) };
    expect((await push(desktop, body)).status).toBe(404);
    expect(apns.calls).toHaveLength(0);
  });
});

describe("APNs errors", () => {
  const regOf = (id: string) =>
    runInDurableObject(env.PHONES.get(env.PHONES.idFromName(id)), (_i, st) => st.storage.get("reg"));
  const owner = async (token: string) => env.TOKENS.get(env.TOKENS.idFromName(await tokenKey(token))).owner();

  it("410 deletes the registration (and frees the token)", async () => {
    const s = await setup();
    apns.reply = () => Response.json({ reason: "Unregistered" }, { status: 410 });
    expect((await push(s.desktop, inline(s))).status).toBe(410);
    expect(await regOf(s.phone.id)).toBeUndefined();
    expect(await owner(s.token)).toBeNull();
    expect((await push(s.desktop, inline(s))).status).toBe(404);
    expect(apns.calls).toHaveLength(1);
  });

  it("400 BadDeviceToken maps to 410 and deletes the registration", async () => {
    const s = await setup();
    apns.reply = () => Response.json({ reason: "BadDeviceToken" }, { status: 400 });
    expect((await push(s.desktop, inline(s))).status).toBe(410);
    expect(await regOf(s.phone.id)).toBeUndefined();
  });

  it("410 keeps revocations so re-registering does not revive revoked grants", async () => {
    const s = await setup();
    await call(s.phone, "POST", "/v1/phones/revoke", { desktop: s.desktop.id, before: s.grant.iat + 1 });
    const old = await makeGrant(s.phone, s.desktop.id, s.grant.iat + 1);
    apns.reply = () => Response.json({ reason: "Unregistered" }, { status: 410 });
    expect((await push(s.desktop, inline(s, { grant: old }))).status).toBe(410);
    apns.reply = () => new Response("", { status: 200, headers: { "apns-id": "x" } });
    expect((await register(s.phone, { token: randomToken() })).status).toBe(200);
    expect((await push(s.desktop, inline(s))).status).toBe(403);
  });

  it("other APNs errors are 502 with the reason; the registration stays", async () => {
    const s = await setup();
    apns.reply = () => Response.json({ reason: "TooManyRequests" }, { status: 429 });
    const r = await push(s.desktop, inline(s));
    expect(r.status).toBe(502);
    const j = (await r.json()) as { error: string; reason: string };
    expect(j.reason).toBe("TooManyRequests");
    expect(j.error).toContain("TooManyRequests");
    apns.reply = () => Response.json({ reason: "PayloadEmpty" }, { status: 400 });
    expect((await push(s.desktop, inline(s))).status).toBe(502);
    expect(await regOf(s.phone.id)).toBeDefined();
  });
});
