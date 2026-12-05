import type { RelayEnv } from "./env";
import type { Envelope } from "./envelope";
import { HttpError, b64uEncode, utf8 } from "./util";

export const MAX_PAYLOAD = 4096;
const JWT_TTL_MS = 50 * 60 * 1000;

type ApnsEnv = Pick<RelayEnv, "APNS_KEY_P8" | "APNS_KEY_ID" | "APNS_TEAM_ID" | "APNS_TOPIC">;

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

export function apnsHost(env: string): string {
  return env === "development" ? "api.sandbox.push.apple.com" : "api.push.apple.com";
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

export async function sendPush(
  env: ApnsEnv,
  token: string,
  apnsEnv: "development" | "production",
  body: PushBody,
  nowMs: number = Date.now(),
): Promise<string> {
  const payload = buildPayload(body);
  if (utf8(payload).length > MAX_PAYLOAD) throw new HttpError(413, "push payload exceeds 4096 bytes");

  const jwt = await providerToken(env, nowMs);
  let res: Response;
  try {
    res = await fetch(`https://${apnsHost(apnsEnv)}/3/device/${token}`, {
      method: "POST",
      headers: {
        authorization: `bearer ${jwt}`,
        "apns-topic": env.APNS_TOPIC,
        "apns-push-type": "alert",
        "apns-priority": "10",
        "apns-expiration": String(Math.floor(nowMs / 1000) + 60),
        "apns-collapse-id": body.id,
        "content-type": "application/json",
      },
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
