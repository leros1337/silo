import type { ApnsConfig } from "./config";
import type { Envelope } from "./envelope";
import type { ApnsEnvironment } from "./phones";
import { HttpError, b64uEncode, utf8 } from "./util";

export const MAX_PAYLOAD = 4096;
const JWT_TTL_MS = 50 * 60 * 1000;

type ApnsEnv = Pick<ApnsConfig, "APNS_KEY_P8" | "APNS_KEY_ID" | "APNS_TEAM_ID">;

let cached: { token: string; at: number; fp: string } | undefined;
let cachedKey: { pem: string; key: CryptoKey } | undefined;

/** Test hook. */
export function resetApnsCache(): void {
  cached = undefined;
  cachedKey = undefined;
}

async function signingKey(pem: string): Promise<CryptoKey> {
  if (cachedKey?.pem === pem) return cachedKey.key;
  const b64 = pem.replace(/\\n/g, "\n").replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  cachedKey = { pem, key };
  return key;
}

export async function providerToken(env: ApnsEnv, nowMs: number = Date.now()): Promise<string> {
  const fp = `${env.APNS_KEY_ID}|${env.APNS_TEAM_ID}|${env.APNS_KEY_P8.length}`;
  if (cached && cached.fp === fp && nowMs - cached.at < JWT_TTL_MS) return cached.token;
  const header = b64uEncode(utf8(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID })));
  const claims = b64uEncode(utf8(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: Math.floor(nowMs / 1000) })));
  const input = `${header}.${claims}`;
  const key = await signingKey(env.APNS_KEY_P8);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8(input));
  const token = `${input}.${b64uEncode(sig)}`;
  cached = { token, at: nowMs, fp };
  return token;
}

/**
 * Base URL for APNs. `override` (APNS_HOST) is for tests and local
 * conformance runs only and must be an http(s):// URL.
 */
export function apnsBase(env: ApnsEnvironment, override?: string): string {
  if (override !== undefined && override.trim() !== "") {
    let u: URL;
    try {
      u = new URL(override.trim());
    } catch {
      throw new HttpError(500, "invalid APNS_HOST");
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") throw new HttpError(500, "invalid APNS_HOST");
    return u.origin + u.pathname.replace(/\/+$/, "");
  }
  return env === "development" ? "https://api.sandbox.push.apple.com" : "https://api.push.apple.com";
}

export interface PushTo {
  token: string;
  env: ApnsEnvironment;
  topic: string;
}

export type PushBody = { key: "silo"; value: Envelope; id: string } | { key: "silo_fetch"; value: FetchHint; id: string };

export interface FetchHint {
  v: 1;
  from: string;
  to: string;
  id: string;
  endpoints: string[];
  relay: boolean;
}

export function buildPayload(body: PushBody): string {
  return JSON.stringify({
    aps: {
      alert: { title: "Silo", body: "Signature request — tap to review" },
      "mutable-content": 1,
      "interruption-level": "time-sensitive",
      sound: "default",
      "thread-id": "silo",
    },
    [body.key]: body.value,
  });
}

export function checkPayloadSize(body: PushBody): string {
  const payload = buildPayload(body);
  if (utf8(payload).length > MAX_PAYLOAD) throw new HttpError(413, "push payload exceeds 4096 bytes");
  return payload;
}

export async function sendPush(
  env: ApnsEnv,
  to: PushTo,
  body: PushBody,
  hostOverride?: string,
  nowMs: number = Date.now(),
): Promise<string> {
  const payload = checkPayloadSize(body);
  return post(env, to, payload, { "apns-push-type": "alert", "apns-priority": "10", "apns-expiration": String(Math.floor(nowMs / 1000) + 60), "apns-collapse-id": body.id }, hostOverride, nowMs);
}

/** Background push carrying a token-claim nonce (PROTOCOL 6.5 "Reclaiming a token"). */
export function buildClaimPayload(nonce: string): string {
  return JSON.stringify({ aps: { "content-available": 1 }, silo_claim: { nonce } });
}

export async function sendClaim(env: ApnsEnv, to: PushTo, nonce: string, hostOverride?: string, nowMs: number = Date.now()): Promise<string> {
  return post(env, to, buildClaimPayload(nonce), { "apns-push-type": "background", "apns-priority": "5", "apns-expiration": String(Math.floor(nowMs / 1000) + 120) }, hostOverride, nowMs);
}

async function post(env: ApnsEnv, to: PushTo, payload: string, headers: Record<string, string>, hostOverride: string | undefined, nowMs: number): Promise<string> {
  const url = `${apnsBase(to.env, hostOverride)}/3/device/${to.token}`;
  const jwt = await providerToken(env, nowMs);
  let res: Response;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: { authorization: `bearer ${jwt}`, "apns-topic": to.topic, ...headers, "content-type": "application/json" },
      body: payload,
    });
  } catch {
    throw new HttpError(502, "apns unreachable");
  }

  if (res.status === 200) return res.headers.get("apns-id") ?? "";

  let reason = "Unknown";
  try {
    const j = (await res.json()) as { reason?: unknown };
    if (typeof j.reason === "string") reason = j.reason;
  } catch {
    /* no body */
  }
  if (res.status === 410 || (res.status === 400 && reason === "BadDeviceToken")) {
    throw new HttpError(410, "device token is no longer valid", { reason });
  }
  throw new HttpError(502, `apns error: ${reason}`, { reason, apns_status: res.status });
}
