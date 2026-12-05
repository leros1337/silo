export interface RelayEnv {
  RELAY: DurableObjectNamespace;
  /** JSON {"<deviceId>":"<b64u x963 sig pub>"} */
  DESKTOPS: string;
  /** PEM PKCS#8 EC P-256 private key (Apple .p8) */
  APNS_KEY_P8: string;
  APNS_KEY_ID: string;
  APNS_TEAM_ID: string;
  APNS_TOPIC: string;
  /** Workers Rate Limiting binding (optional). */
  RELAY_LIMITER?: { limit(opts: { key: string }): Promise<{ success: boolean }> };
}

declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof import("./index");
      durableNamespaces: "RelayHub";
    }
    interface Env extends RelayEnv {}
  }
}
