import type { Limiter } from "./limits";
import type { PhoneRegistry, TokenIndex } from "./phones";

export interface RelayEnv {
  /** Per-desktop hub: WebSocket + stash. */
  RELAY: DurableObjectNamespace;
  /** Per-phone registration (token, env, topic, sig_pub, revocations). */
  PHONES: DurableObjectNamespace<PhoneRegistry>;
  /** Per-token uniqueness index, keyed by hex SHA-256(token). */
  TOKENS: DurableObjectNamespace<TokenIndex>;
  /** Token-bucket counters, keyed by "<scope>:<subject>". */
  LIMITS: DurableObjectNamespace<Limiter>;

  /**
   * Optional allowlist; when set the relay runs in private mode (§6.4).
   * JSON array of desktop ids, or the legacy {"<id>":"<b64u sig pub>"} object.
   */
  DESKTOPS?: string;

  /** PEM PKCS#8 EC P-256 private key (Apple .p8). */
  APNS_KEY_P8?: string;
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  /** Bundle id(s) this relay may push to; comma-separated. */
  APNS_TOPIC?: string;
  /** Test/conformance only: http(s) base URL that replaces the Apple hosts. */
  APNS_HOST?: string;

  /** Limit overrides: "<count>/<seconds>[/<burst>]" or "off". */
  LIMIT_PUSH_DESKTOP?: string;
  LIMIT_PUSH_PHONE?: string;
  LIMIT_REGISTER_IP?: string;
  LIMIT_CLAIM_PHONE?: string;
  LIMIT_WS_DESKTOP?: string;
  LIMIT_STASH_DESKTOP?: string;
  LIMIT_UNAUTH_IP?: string;
  LIMIT_STATUS_DEVICE?: string;

  /** Workers Rate Limiting binding for unauthenticated per-IP traffic (optional). */
  RELAY_LIMITER?: { limit(opts: { key: string }): Promise<{ success: boolean }> };
}

declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof import("./index");
      durableNamespaces: "RelayHub" | "PhoneRegistry" | "TokenIndex" | "Limiter";
    }
    interface Env extends RelayEnv {}
  }
}
