import type { RelayEnv } from "./env";
import { HttpError, b64uDecode, b64uEncode, utf8 } from "./util";

export const CLOCK_WINDOW_S = 60;

const keyCache = new Map<string, CryptoKey>();
let desktopsRaw: string | undefined;
let desktopsParsed: Record<string, string> = {};

function desktops(env: Pick<RelayEnv, "DESKTOPS">): Record<string, string> {
  if (env.DESKTOPS !== desktopsRaw) {
    desktopsRaw = env.DESKTOPS;
    try {
      const v: unknown = JSON.parse(env.DESKTOPS);
      desktopsParsed = v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, string>) : {};
    } catch {
      desktopsParsed = {};
    }
    keyCache.clear();
  }
  return desktopsParsed;
}

async function importKey(pub: string): Promise<CryptoKey | null> {
  const cached = keyCache.get(pub);
  if (cached) return cached;
  const raw = b64uDecode(pub);
  if (!raw || raw.length !== 65 || raw[0] !== 4) return null;
  try {
    const key = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    keyCache.set(pub, key);
    return key;
  } catch {
    return null;
  }
}

/** "silo/v1/req\n" METHOD "\n" PATH "\n" device "\n" ts "\n" b64u(SHA-256(body)) */
export async function signingString(method: string, path: string, device: string, ts: string, body: Uint8Array): Promise<string> {
  const h = b64uEncode(await crypto.subtle.digest("SHA-256", body));
  return `silo/v1/req\n${method}\n${path}\n${device}\n${ts}\n${h}`;
}

const unauthorized = () => new HttpError(401, "unauthorized");

/**
 * Verify a desktop-authenticated request. Returns the authenticated device id.
 * All failure modes share one generic 401 so callers cannot probe device ids.
 * Nothing about the signature or body is ever logged.
 */
export async function authenticate(
  request: Request,
  body: Uint8Array,
  env: Pick<RelayEnv, "DESKTOPS">,
  nowMs: number = Date.now(),
): Promise<string> {
  const device = request.headers.get("x-silo-device");
  const ts = request.headers.get("x-silo-timestamp");
  const sigHdr = request.headers.get("x-silo-signature");
  if (!device || !ts || !sigHdr) throw unauthorized();

  const pub = Object.hasOwn(desktops(env), device) ? desktops(env)[device] : undefined;
  if (typeof pub !== "string") throw unauthorized();

  if (!/^\d{1,12}$/.test(ts)) throw unauthorized();
  if (Math.abs(Math.floor(nowMs / 1000) - Number(ts)) > CLOCK_WINDOW_S) throw unauthorized();

  const sig = b64uDecode(sigHdr);
  if (!sig || sig.length !== 64) throw unauthorized();
  const key = await importKey(pub);
  if (!key) throw unauthorized();

  const path = new URL(request.url).pathname;
  const msg = await signingString(request.method, path, device, ts, body);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, utf8(msg));
  if (!ok) throw unauthorized();
  return device;
}
