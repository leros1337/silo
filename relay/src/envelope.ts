import { HttpError } from "./util";

// Every kind in PROTOCOL.md §3 (keep in sync; the conformance suite checks it).
export const KINDS = ["sign_request", "sign_response", "pair_confirm", "pair_ack", "phone_update", "pair_revoke", "relay_update"];
const STRING_FIELDS = ["kind", "from", "to", "id", "enc", "ct", "sig"] as const;

export interface Envelope {
  v: 1;
  kind: string;
  from: string;
  to: string;
  id: string;
  ts: number;
  enc: string;
  ct: string;
  sig: string;
}

/** Structural validation only; the Worker never opens or verifies envelopes. */
export function parseEnvelope(v: unknown): Envelope {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "envelope must be an object");
  const o = v as Record<string, unknown>;
  if (o.v !== 1) throw new HttpError(400, "unsupported envelope version");
  for (const f of STRING_FIELDS) {
    if (typeof o[f] !== "string" || o[f] === "") throw new HttpError(400, `envelope.${f} must be a non-empty string`);
  }
  if (!KINDS.includes(o.kind as string)) throw new HttpError(400, "unknown envelope kind");
  if (typeof o.ts !== "number" || !Number.isSafeInteger(o.ts) || o.ts < 0) throw new HttpError(400, "envelope.ts must be an integer");
  return o as unknown as Envelope;
}

export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
}
