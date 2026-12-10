import type { RelayEnv } from "./env";

// ---- access mode (§6.4) ----------------------------------------------------

let allowRaw: string | undefined;
let allowSet: Set<string> | null = null;

/**
 * null = public mode. A set (possibly empty) = private mode. A malformed
 * DESKTOPS value fails closed: private mode with nobody allowed.
 */
export function allowlist(env: Pick<RelayEnv, "DESKTOPS">): Set<string> | null {
  const raw = env.DESKTOPS?.trim() ?? "";
  if (raw === allowRaw) return allowSet;
  allowRaw = raw;
  if (raw === "") {
    allowSet = null;
    return allowSet;
  }
  allowSet = new Set();
  try {
    const v: unknown = JSON.parse(raw);
    if (Array.isArray(v)) {
      for (const id of v) if (typeof id === "string") allowSet.add(id);
    } else if (v && typeof v === "object") {
      for (const id of Object.keys(v)) allowSet.add(id);
    }
  } catch {
    /* fail closed */
  }
  return allowSet;
}

export function mode(env: Pick<RelayEnv, "DESKTOPS">): "public" | "private" {
  return allowlist(env) === null ? "public" : "private";
}

export function desktopAllowed(env: Pick<RelayEnv, "DESKTOPS">, id: string): boolean {
  const set = allowlist(env);
  return set === null || set.has(id);
}

// ---- push mode -------------------------------------------------------------

export type ApnsConfig = Required<Pick<RelayEnv, "APNS_KEY_P8" | "APNS_KEY_ID" | "APNS_TEAM_ID">> & { topics: string[] };

export function topics(env: Pick<RelayEnv, "APNS_TOPIC">): string[] {
  return (env.APNS_TOPIC ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t !== "");
}

/** APNs credentials when push is "direct", else null ("none"). */
export function apnsConfig(env: RelayEnv): ApnsConfig | null {
  const t = topics(env);
  if (!env.APNS_KEY_P8 || !env.APNS_KEY_ID || !env.APNS_TEAM_ID || t.length === 0) return null;
  return { APNS_KEY_P8: env.APNS_KEY_P8, APNS_KEY_ID: env.APNS_KEY_ID, APNS_TEAM_ID: env.APNS_TEAM_ID, topics: t };
}

// ---- limits (§6.6) ---------------------------------------------------------

export interface LimitConfig {
  /** Bucket capacity (burst). */
  burst: number;
  /** Tokens added per second. */
  rate: number;
}

export type LimitName =
  | "LIMIT_PUSH_DESKTOP"
  | "LIMIT_PUSH_PHONE"
  | "LIMIT_REGISTER_IP"
  | "LIMIT_CLAIM_PHONE"
  | "LIMIT_WS_DESKTOP"
  | "LIMIT_STASH_DESKTOP"
  | "LIMIT_UNAUTH_IP"
  | "LIMIT_STATUS_DEVICE";

export const LIMIT_DEFAULTS: Record<LimitName, string> = {
  LIMIT_PUSH_DESKTOP: "120/3600/30",
  LIMIT_PUSH_PHONE: "240/3600",
  LIMIT_REGISTER_IP: "20/3600",
  LIMIT_CLAIM_PHONE: "3/3600",
  LIMIT_WS_DESKTOP: "30/3600",
  LIMIT_STASH_DESKTOP: "120/3600",
  LIMIT_UNAUTH_IP: "60/60",
  LIMIT_STATUS_DEVICE: "60/60",
};

/** "<count>/<seconds>[/<burst>]" -> config; "off" or "0" -> null (disabled). Invalid -> default. */
export function parseLimit(spec: string | undefined, fallback: string): LimitConfig | null {
  const s = (spec ?? "").trim().toLowerCase();
  if (s === "off" || s === "0") return null;
  const m = /^(\d+)\/(\d+)(?:\/(\d+))?$/.exec(s);
  if (!m) return s === fallback ? null : parseLimit(fallback, fallback);
  const count = Number(m[1]);
  const period = Number(m[2]);
  const burst = m[3] !== undefined ? Number(m[3]) : count;
  if (count <= 0 || period <= 0 || burst <= 0) return null;
  return { burst, rate: count / period };
}

export function limit(env: Partial<Record<LimitName, string>>, name: LimitName): LimitConfig | null {
  return parseLimit(env[name], LIMIT_DEFAULTS[name]);
}
