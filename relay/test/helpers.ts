import { env } from "cloudflare:workers";
import { b64uDecode, b64uEncode, utf8 } from "../src/util";
import { signingString } from "../src/auth";

const e = env as unknown as Record<string, string>;
export const DESKTOP_ID = e.TEST_DESKTOP_ID!;
export const PHONE_ID = e.TEST_PHONE_ID!;

let keyP: Promise<CryptoKey> | undefined;
export function desktopKey(): Promise<CryptoKey> {
  keyP ??= (async () => {
    const pub = b64uDecode(e.TEST_DESKTOP_SIG_PUB!)!;
    const jwk: JsonWebKey = {
      kty: "EC",
      crv: "P-256",
      d: e.TEST_DESKTOP_SIG_PRIV!,
      x: b64uEncode(pub.slice(1, 33)),
      y: b64uEncode(pub.slice(33, 65)),
    };
    return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  })();
  return keyP;
}

export interface SignOpts {
  method?: string;
  path: string;
  body?: string;
  device?: string;
  ts?: number;
  signPath?: string;
  signBody?: string;
}

/** Build signed headers like the Go desktop daemon would. */
export async function signedHeaders(o: SignOpts): Promise<Record<string, string>> {
  const device = o.device ?? DESKTOPE();
  const ts = String(o.ts ?? Math.floor(Date.now() / 1000));
  const msg = await signingString(o.method ?? "POST", o.signPath ?? o.path, device, ts, utf8(o.signBody ?? o.body ?? ""));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, await desktopKey(), utf8(msg));
  return { "x-silo-device": device, "x-silo-timestamp": ts, "x-silo-signature": b64uEncode(sig) };
}
function DESKTOPE() {
  return DESKTOP_ID;
}

export function makeEnvelope(over: Record<string, unknown> = {}) {
  return {
    v: 1,
    kind: "sign_request",
    from: DESKTOP_ID,
    to: PHONE_ID,
    id: "AAECAwQFBgcICQoLDA0ODw",
    ts: 1764800000,
    enc: "BI5MhRfp2pNOJBcg3nviUFaA0uaiG6aUO_koH4nLgGOiUZE-Ad0CRFRXx9WsDw_Ctwz8XODMp51JdGR-ONyhG2Q",
    ct: "unPlyMMR2viM5XWhTF1jAVD2Es08kpCC1WPDOh0YyGI5lrPBBaCgajIbDH0aq_89_X6T7KBq8s_ESt6NjrkDJI4Xhxvuc7lzdslN",
    sig: "bGIf1rOhl-yUR7IPkbQI1kTpDqtKEfzNPrlwzUBfjZdma3ivQyxYWajOtm9XxFRf40tWinzNy4DsV6USKchfZw",
    ...over,
  };
}
