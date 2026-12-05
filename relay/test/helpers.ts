import { env, exports } from "cloudflare:workers";
import { vi } from "vitest";
import worker from "../src/index";
import type { RelayEnv } from "../src/env";
import { signingString } from "../src/auth";
import { grantSigningString } from "../src/grant";
import { b64uDecode, b64uEncode, deviceId, utf8 } from "../src/util";

const e = env as unknown as Record<string, string>;

export interface Identity {
  id: string;
  /** b64u X9.63 signing public key */
  pub: string;
  key: CryptoKey;
}

interface VectorDevice {
  sig_priv: string;
  sig_pub: string;
  id: string;
}

export const DEVICES = JSON.parse(e.TEST_DEVICES!) as Record<"desktop" | "phone", VectorDevice>;
export const RELAY_VECTORS = JSON.parse(e.TEST_RELAY_VECTORS!);

export async function vectorIdentity(name: "desktop" | "phone"): Promise<Identity> {
  const d = DEVICES[name];
  const pub = b64uDecode(d.sig_pub)!;
  const jwk: JsonWebKey = { kty: "EC", crv: "P-256", d: d.sig_priv, x: b64uEncode(pub.slice(1, 33)), y: b64uEncode(pub.slice(33, 65)) };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  return { id: d.id, pub: d.sig_pub, key };
}

/** Fresh random device so tests never share Durable Object state or limits. */
export async function newIdentity(): Promise<Identity> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { id: await deviceId(raw), pub: b64uEncode(raw), key: kp.privateKey };
}

export async function sign(id: Identity, msg: string): Promise<string> {
  return b64uEncode(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, id.key, utf8(msg)));
}

export interface SignOpts {
  method?: string;
  path: string;
  body?: string;
  ts?: number;
  signPath?: string;
  signBody?: string;
  /** Override X-Silo-Device / X-Silo-Key. */
  device?: string;
  key?: string;
}

/** Signed X-Silo-* headers, like relayapi.Sign. */
export async function signedHeaders(id: Identity, o: SignOpts): Promise<Record<string, string>> {
  const device = o.device ?? id.id;
  const ts = String(o.ts ?? Math.floor(Date.now() / 1000));
  const msg = await signingString(o.method ?? "POST", o.signPath ?? o.path, device, ts, utf8(o.signBody ?? o.body ?? ""));
  return {
    "x-silo-device": device,
    "x-silo-key": o.key ?? id.pub,
    "x-silo-timestamp": ts,
    "x-silo-signature": await sign(id, msg),
  };
}

let ipN = 0;
/** Unique client IP per call so per-IP limits never trip by accident. */
export const freshIp = () => `10.${(ipN >> 16) & 255}.${(ipN >> 8) & 255}.${ipN++ & 255}`;

export type EnvOverride = Partial<Record<keyof RelayEnv, unknown>>;

/** Dispatch through the default export; with `over`, through worker.fetch with a patched env. */
export function dispatch(req: Request, over?: EnvOverride): Promise<Response> {
  if (!req.headers.has("cf-connecting-ip")) req.headers.set("cf-connecting-ip", freshIp());
  if (over) return worker.fetch(req, { ...env, ...over } as never);
  return exports.default.fetch(req);
}

export interface CallOpts extends Omit<SignOpts, "method" | "path" | "body"> {
  env?: EnvOverride;
  headers?: Record<string, string>;
}

export async function call(id: Identity | null, method: string, path: string, body?: unknown, o: CallOpts = {}): Promise<Response> {
  const raw = body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body);
  const h = id ? await signedHeaders(id, { ...o, method, path, body: raw ?? "" }) : {};
  return dispatch(new Request(`https://relay.test${path}`, { method, headers: { ...h, ...o.headers }, body: raw }), o.env);
}

export const randomToken = () => {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
};

export interface Reg {
  token?: string;
  env?: string;
  topic?: string;
}

export async function register(phone: Identity, r: Reg = {}, o: CallOpts = {}): Promise<Response> {
  return call(phone, "POST", "/v1/phones", { token: r.token ?? randomToken(), env: r.env ?? "development", topic: r.topic ?? "dev.silo.test" }, o);
}

export async function makeGrant(phone: Identity, desktop: string, iat = Math.floor(Date.now() / 1000), signer: Identity = phone, phoneId = phone.id) {
  return { v: 1, phone: phoneId, desktop, iat, sig: await sign(signer, grantSigningString(phoneId, desktop, iat)) };
}

export function makeEnvelope(from: string, to: string, over: Record<string, unknown> = {}) {
  return {
    v: 1,
    kind: "sign_request",
    from,
    to,
    id: "AAECAwQFBgcICQoLDA0ODw",
    ts: 1764800000,
    enc: "BI5MhRfp2pNOJBcg3nviUFaA0uaiG6aUO_koH4nLgGOiUZE-Ad0CRFRXx9WsDw_Ctwz8XODMp51JdGR-ONyhG2Q",
    ct: "unPlyMMR2viM5XWhTF1jAVD2Es08kpCC1WPDOh0YyGI5lrPBBaCgajIbDH0aq_89_X6T7KBq8s_ESt6NjrkDJI4Xhxvuc7lzdslN",
    sig: "bGIf1rOhl-yUR7IPkbQI1kTpDqtKEfzNPrlwzUBfjZdma3ivQyxYWajOtm9XxFRf40tWinzNy4DsV6USKchfZw",
    ...over,
  };
}

export interface ApnsCall {
  url: string;
  init: RequestInit;
}

/** Intercept outgoing APNs requests (Apple hosts or a test APNS_HOST). */
export function mockApns(reply: () => Response = () => new Response("", { status: 200, headers: { "apns-id": "APNS-UUID-1" } })) {
  const state = { calls: [] as ApnsCall[], reply };
  const real = globalThis.fetch;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : (input as Request).url;
    if (url.includes("push.apple.com") || url.startsWith("http://apns.mock")) {
      state.calls.push({ url, init: init ?? {} });
      return state.reply();
    }
    return real(input as RequestInfo, init);
  });
  return state;
}

/** A registered phone + a desktop it granted. */
export async function setup(reg: Reg = {}) {
  const phone = await newIdentity();
  const desktop = await newIdentity();
  const token = reg.token ?? randomToken();
  const r = await register(phone, { ...reg, token });
  if (r.status !== 200) throw new Error(`register failed: ${r.status} ${await r.text()}`);
  const grant = await makeGrant(phone, desktop.id);
  return { phone, desktop, token, grant };
}
