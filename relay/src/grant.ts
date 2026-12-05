import { HttpError, DEVICE_ID, b64uDecode, verifyRaw } from "./util";

export interface Grant {
  v: number;
  phone: string;
  desktop: string;
  iat: number;
  sig: Uint8Array;
}

/** "silo/v1/grant\n" + phone + "\n" + desktop + "\n" + decimal(iat) (§6.5) */
export function grantSigningString(phone: string, desktop: string, iat: number): string {
  return `silo/v1/grant\n${phone}\n${desktop}\n${iat}`;
}

/**
 * Shape check. JSON type errors and undecodable fields are 400 (malformed);
 * semantic problems (version, iat <= 0, signature length) are left to
 * verifyGrant and surface as 403.
 */
export function parseGrant(v: unknown): Grant {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "grant must be an object");
  const o = v as Record<string, unknown>;
  if (typeof o.v !== "number") throw new HttpError(400, "grant.v must be a number");
  if (typeof o.phone !== "string" || !DEVICE_ID.test(o.phone)) throw new HttpError(400, "grant.phone malformed");
  if (typeof o.desktop !== "string" || !DEVICE_ID.test(o.desktop)) throw new HttpError(400, "grant.desktop malformed");
  if (typeof o.iat !== "number" || !Number.isSafeInteger(o.iat)) throw new HttpError(400, "grant.iat must be an integer");
  const sig = typeof o.sig === "string" ? b64uDecode(o.sig) : null;
  if (!sig) throw new HttpError(400, "grant.sig must be base64url");
  return { v: o.v, phone: o.phone, desktop: o.desktop, iat: o.iat, sig };
}

/** Signature and shape against the phone's registered signing key. */
export async function verifyGrant(g: Grant, phoneSigPub: string): Promise<boolean> {
  if (g.v !== 1 || g.iat <= 0 || g.sig.length !== 64) return false;
  return verifyRaw(phoneSigPub, grantSigningString(g.phone, g.desktop, g.iat), g.sig);
}
