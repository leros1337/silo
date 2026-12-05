import { desktopAllowed } from "./config";
import type { RelayEnv } from "./env";
import { HttpError, b64uDecode, b64uEncode, deviceId, sha256, verifyRaw } from "./util";

export const CLOCK_WINDOW_S = 60;

/** "silo/v1/req\n" METHOD "\n" PATH "\n" device "\n" ts "\n" b64u(SHA-256(body)) */
export async function signingString(method: string, path: string, device: string, ts: string, body: Uint8Array): Promise<string> {
  const h = b64uEncode(await sha256(body));
  return `silo/v1/req\n${method}\n${path}\n${device}\n${ts}\n${h}`;
}

const unauthorized = () => new HttpError(401, "unauthorized");

export interface Authenticated {
  device: string;
  /** b64u X9.63 signing public key (from X-Silo-Key, bound to device). */
  key: string;
}

/**
 * Verify a device-authenticated request (PROTOCOL §6.2). Ids are
 * self-certifying: deviceID(X-Silo-Key) must equal X-Silo-Device, so no
 * registry is consulted. All failures share one generic 401 so callers cannot
 * probe device ids. Nothing about the signature or body is ever logged.
 */
export async function authenticate(request: Request, body: Uint8Array, nowMs: number = Date.now()): Promise<Authenticated> {
  const device = request.headers.get("x-silo-device");
  const key = request.headers.get("x-silo-key");
  const ts = request.headers.get("x-silo-timestamp");
  const sigHdr = request.headers.get("x-silo-signature");
  if (!device || !key || !ts || !sigHdr) throw unauthorized();

  if (!/^\d{1,12}$/.test(ts) || Number(ts) <= 0) throw unauthorized();
  if (Math.abs(Math.floor(nowMs / 1000) - Number(ts)) > CLOCK_WINDOW_S) throw unauthorized();

  const pub = b64uDecode(key);
  if (!pub || pub.length !== 65 || (await deviceId(pub)) !== device) throw unauthorized();

  const sig = b64uDecode(sigHdr);
  if (!sig || sig.length !== 64) throw unauthorized();

  const path = new URL(request.url).pathname;
  const msg = await signingString(request.method, path, device, ts, body);
  if (!(await verifyRaw(key, msg, sig))) throw unauthorized();
  return { device, key };
}

/** Desktop-authenticated endpoints: signature plus, in private mode, the allowlist. */
export async function authenticateDesktop(
  request: Request,
  body: Uint8Array,
  env: Pick<RelayEnv, "DESKTOPS">,
  nowMs: number = Date.now(),
): Promise<Authenticated> {
  const a = await authenticate(request, body, nowMs);
  if (!desktopAllowed(env, a.device)) throw unauthorized();
  return a;
}
