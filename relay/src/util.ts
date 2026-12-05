export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
    public extra?: Record<string, unknown>,
    public headers?: Record<string, string>,
  ) {
    super(message);
  }
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...headers, "content-type": "application/json" },
  });
}

export function errorResponse(e: HttpError): Response {
  return json({ error: e.message, ...e.extra }, e.status, e.headers);
}

export function tooMany(retryAfterS: number): HttpError {
  return new HttpError(429, "rate limited", undefined, { "retry-after": String(Math.max(1, Math.ceil(retryAfterS))) });
}

const enc = new TextEncoder();
export const utf8 = (s: string): Uint8Array => enc.encode(s);

export function b64uEncode(bytes: ArrayBuffer | Uint8Array): string {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of u) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict unpadded base64url decode; returns null on malformed input. */
export function b64uDecode(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const std = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  try {
    const bin = atob(std);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export const MAX_BODY = 64 * 1024;

/** Read a body fully, rejecting anything over MAX_BODY with 413. */
export async function readBody(request: Request): Promise<Uint8Array> {
  const cl = request.headers.get("content-length");
  if (cl !== null && Number(cl) > MAX_BODY) throw new HttpError(413, "body too large");
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY) {
      await reader.cancel();
      throw new HttpError(413, "body too large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? utf8(data) : data));
}

export function hex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

/** Device ID = b64u(SHA-256(sig_pub_x963)[0:16]) (PROTOCOL §2). */
export async function deviceId(sigPub: Uint8Array): Promise<string> {
  return b64uEncode((await sha256(sigPub)).slice(0, 16));
}

export const DEVICE_ID = /^[A-Za-z0-9_-]{22}$/;

const keyCache = new Map<string, CryptoKey>();
const KEY_CACHE_MAX = 1024;

/** Import an uncompressed X9.63 P-256 public key (b64u) for ECDSA verify; null if invalid. */
export async function importVerifyKey(pubB64: string): Promise<CryptoKey | null> {
  const hit = keyCache.get(pubB64);
  if (hit) return hit;
  const raw = b64uDecode(pubB64);
  if (!raw || raw.length !== 65 || raw[0] !== 4) return null;
  try {
    const key = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (keyCache.size >= KEY_CACHE_MAX) keyCache.clear();
    keyCache.set(pubB64, key);
    return key;
  } catch {
    return null;
  }
}

/** ECDSA P-256 / SHA-256 verify of a raw r||s signature. */
export async function verifyRaw(pubB64: string, msg: string, sig: Uint8Array): Promise<boolean> {
  if (sig.length !== 64) return false;
  const key = await importVerifyKey(pubB64);
  if (!key) return false;
  try {
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, utf8(msg));
  } catch {
    return false;
  }
}
