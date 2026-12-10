import { version } from "../package.json";
import { authenticate, authenticateDesktop } from "./auth";
import { checkPayloadSize, sendClaim, sendPush, type FetchHint, type PushBody } from "./apns";
import { apnsConfig, mode } from "./config";
import { parseEnvelope, parseJson } from "./envelope";
import type { RelayEnv } from "./env";
import { parseGrant, verifyGrant } from "./grant";
import { clientIp, enforce, enforceUnauth } from "./limits";
import { phoneStub, tokenStub, type RegistrationInput } from "./phones";
import { STASH_TTL_MS } from "./hub";
import { DEVICE_ID, HttpError, b64uEncode, errorResponse, json, readBody } from "./util";

export { RelayHub } from "./hub";
export { PhoneRegistry, TokenIndex } from "./phones";
export { Limiter } from "./limits";
// Only handlers and Durable Object classes may be exported from the entry module.

const IMPL = "silo-relay-worker";
const VERSION: string = version;

const HEX_TOKEN = /^(?:[0-9a-fA-F]{2}){32,100}$/;
const TOPIC = /^[A-Za-z0-9.\-_]{1,255}$/;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

function decode(body: Uint8Array): string {
  try {
    return decoder.decode(body);
  } catch {
    throw new HttpError(400, "body is not valid UTF-8");
  }
}

function parseObject(body: Uint8Array): Record<string, unknown> {
  const j = parseJson(decode(body));
  if (!j || typeof j !== "object" || Array.isArray(j)) throw new HttpError(400, "body must be an object");
  return j as Record<string, unknown>;
}

function handleInfo(env: RelayEnv): Response {
  const apns = apnsConfig(env);
  return json({
    v: 1,
    impl: IMPL,
    version: VERSION,
    mode: mode(env),
    push: apns ? "direct" : "none",
    apns_topics: apns ? apns.topics : [],
    stash_ttl: STASH_TTL_MS / 1000,
  });
}

// ---- phones (§6.5) ---------------------------------------------------------

/** Common prologue of the phone endpoints: body cap, device auth, per-IP limit. */
async function phoneRequest(request: Request, env: RelayEnv): Promise<{ device: string; key: string; body: Uint8Array }> {
  const body = await readBody(request);
  const a = await authenticate(request, body);
  await enforce(env, "LIMIT_REGISTER_IP", clientIp(request));
  return { ...a, body };
}

/** Body of POST /v1/phones and /v1/phones/claim. */
function parseRegistration(env: RelayEnv, device: string, key: string, body: Uint8Array): RegistrationInput {
  const o = parseObject(body);
  if (typeof o.token !== "string" || !HEX_TOKEN.test(o.token)) throw new HttpError(400, "token must be hex");
  if (o.env !== "development" && o.env !== "production") throw new HttpError(400, "env must be development or production");
  if (typeof o.topic !== "string" || !TOPIC.test(o.topic)) throw new HttpError(400, "topic malformed");
  if (!apnsConfig(env)?.topics.includes(o.topic)) throw new HttpError(422, "this relay cannot push to that topic");
  return { id: device, sig_pub: key, token: o.token.toLowerCase(), env: o.env, topic: o.topic };
}

async function handleRegister(request: Request, env: RelayEnv): Promise<Response> {
  const { device, key, body } = await phoneRequest(request, env);
  const r = await phoneStub(env, device).register(parseRegistration(env, device, key, body));
  if (r === "conflict") throw new HttpError(409, "token is registered to another phone");
  if (r === "key_mismatch") throw new HttpError(401, "unauthorized");
  return json({ registered: true });
}

/**
 * POST /v1/phones/claim (§6.5 "Reclaiming a token"). If the token is free (or
 * already ours, or the index entry is stale) it is simply registered: 200.
 * Otherwise a background push with a fresh nonce goes to the token: 202.
 */
async function handleClaim(request: Request, env: RelayEnv): Promise<Response> {
  const { device, key, body } = await phoneRequest(request, env);
  const reg = parseRegistration(env, device, key, body);
  const apns = apnsConfig(env)!; // parseRegistration already required a pushable topic
  const stub = phoneStub(env, device);
  const r = await stub.register(reg);
  if (r === "key_mismatch") throw new HttpError(401, "unauthorized");
  if (r === "ok") return json({ registered: true });

  await enforce(env, "LIMIT_CLAIM_PHONE", device);
  const nonce = b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
  if ((await stub.beginClaim(reg, nonce)) !== "ok") throw new HttpError(401, "unauthorized");
  try {
    await sendClaim(apns, reg, nonce, env.APNS_HOST);
  } catch (e) {
    if (e instanceof HttpError && e.status === 410) {
      // The holder's registration is dead too.
      const owner = await (await tokenStub(env, reg.token)).owner();
      if (owner !== null) await phoneStub(env, owner).invalidate(reg.token);
    }
    throw e;
  }
  return json({ claim: "sent" }, 202);
}

/** POST /v1/phones/claim/confirm {"nonce"}: 200, or 403 for a wrong, expired or foreign nonce. */
async function handleClaimConfirm(request: Request, env: RelayEnv): Promise<Response> {
  const { device, body } = await phoneRequest(request, env);
  const o = parseObject(body);
  if (typeof o.nonce !== "string" || o.nonce === "" || o.nonce.length > 64) throw new HttpError(400, "nonce malformed");
  const r = await phoneStub(env, device).confirmClaim(o.nonce);
  if (r === "key_mismatch") throw new HttpError(401, "unauthorized");
  if (r === "forbidden") throw new HttpError(403, "invalid or expired claim");
  return json({ registered: true });
}

async function handleUnregister(request: Request, env: RelayEnv): Promise<Response> {
  const { device } = await phoneRequest(request, env);
  // Any leftover state (e.g. revocations kept after an APNs 410) is wiped either way.
  if (!(await phoneStub(env, device).unregister())) throw new HttpError(404, "phone not registered");
  return json({ deleted: true });
}

async function handleRevoke(request: Request, env: RelayEnv): Promise<Response> {
  const { device, body } = await phoneRequest(request, env);
  const o = parseObject(body);
  if (typeof o.desktop !== "string" || !DEVICE_ID.test(o.desktop)) throw new HttpError(400, "desktop malformed");
  if (typeof o.before !== "number" || !Number.isSafeInteger(o.before) || o.before <= 0) throw new HttpError(400, "before must be a positive integer");
  if (!(await phoneStub(env, device).revoke(o.desktop, o.before))) throw new HttpError(404, "phone not registered");
  return json({ revoked: true });
}

// ---- push ------------------------------------------------------------------

async function handlePush(request: Request, env: RelayEnv): Promise<Response> {
  const body = await readBody(request);
  const { device } = await authenticateDesktop(request, body, env);
  await enforce(env, "LIMIT_PUSH_DESKTOP", device);

  const o = parseObject(body);
  if (typeof o.phone !== "string" || !DEVICE_ID.test(o.phone)) throw new HttpError(400, "phone malformed");
  const phone = o.phone;
  const grant = parseGrant(o.grant);
  const apns = apnsConfig(env);
  if (!apns) throw new HttpError(503, "push notifications are disabled on this relay");
  const hasEnv = o.envelope !== undefined;
  const hasFetch = o.fetch !== undefined;
  if (hasEnv === hasFetch) throw new HttpError(400, "exactly one of envelope or fetch is required");
  let pb: PushBody;
  if (hasFetch) {
    const f = parseFetchHint(o.fetch, device);
    pb = { key: "silo_fetch", value: f, id: f.id };
  } else {
    const e = parseEnvelope(o.envelope);
    if (e.from !== device) throw new HttpError(403, "envelope.from does not match authenticated device");
    pb = { key: "silo", value: e, id: e.id };
  }

  if (grant.phone !== phone) throw new HttpError(403, "grant is for another phone");
  if (grant.desktop !== device) throw new HttpError(403, "grant is for another desktop");
  const stub = phoneStub(env, phone);
  const target = await stub.target(device);
  if (!target) throw new HttpError(404, "phone not registered");
  if (!(await verifyGrant(grant, target.sig_pub))) throw new HttpError(403, "invalid grant");
  if (grant.iat < target.before) throw new HttpError(403, "grant revoked");
  checkPayloadSize(pb);
  // After the grant check, so desktops without a valid grant cannot drain a phone's budget.
  await enforce(env, "LIMIT_PUSH_PHONE", phone);

  try {
    return json({ apns_id: await sendPush(apns, target, pb, env.APNS_HOST) });
  } catch (e) {
    if (e instanceof HttpError && e.status === 410) await stub.invalidate(target.token);
    throw e;
  }
}

function parseFetchHint(v: unknown, device: string): FetchHint {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "fetch must be an object");
  const o = v as Record<string, unknown>;
  if (o.v !== 1) throw new HttpError(400, "unsupported fetch version");
  if (typeof o.from !== "string") throw new HttpError(400, "fetch.from malformed");
  if (o.from !== device) throw new HttpError(403, "fetch.from does not match authenticated device");
  if (typeof o.to !== "string" || !DEVICE_ID.test(o.to)) throw new HttpError(400, "fetch.to malformed");
  if (typeof o.id !== "string" || !DEVICE_ID.test(o.id)) throw new HttpError(400, "fetch.id malformed");
  const eps = o.endpoints;
  if (!Array.isArray(eps) || eps.length > 8) throw new HttpError(400, "fetch.endpoints must be an array of at most 8");
  for (const e of eps) {
    if (typeof e !== "string" || e.length > 256 || !/^https?:\/\//.test(e)) throw new HttpError(400, "fetch.endpoints entry invalid");
  }
  if (typeof o.relay !== "boolean") throw new HttpError(400, "fetch.relay must be a boolean");
  return { v: 1, from: o.from, to: o.to, id: o.id, endpoints: eps as string[], relay: o.relay };
}

// ---- relay / stash / websocket ---------------------------------------------

function hub(env: RelayEnv, desktopId: string) {
  return env.RELAY.get(env.RELAY.idFromName(desktopId));
}

async function handleStashPut(request: Request, env: RelayEnv, desktopId: string, id: string): Promise<Response> {
  const body = await readBody(request);
  const { device } = await authenticateDesktop(request, body, env);
  if (device !== desktopId) throw new HttpError(403, "desktop id mismatch");
  await enforce(env, "LIMIT_STASH_DESKTOP", device);
  const text = decode(body);
  const e = parseEnvelope(parseJson(text));
  if (e.id !== id) throw new HttpError(400, "envelope.id does not match stash id");
  if (e.from !== desktopId) throw new HttpError(400, "envelope.from does not match desktop id");
  const res = await hub(env, desktopId).fetch(new Request(`https://hub/stash/${id}`, { method: "PUT", body: text }));
  if (res.status !== 201) throw new HttpError(500, "stash failed");
  return json({ ok: true }, 201);
}

async function handleStashGet(request: Request, env: RelayEnv, desktopId: string, id: string): Promise<Response> {
  await enforceUnauth(request, env);
  return hub(env, desktopId).fetch(new Request(`https://hub/stash/${id}`));
}

async function handleWs(request: Request, env: RelayEnv, desktopId: string): Promise<Response> {
  const { device } = await authenticateDesktop(request, new Uint8Array(0), env);
  if (device !== desktopId) throw new HttpError(403, "desktop id mismatch");
  if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") throw new HttpError(426, "expected websocket upgrade");
  await enforce(env, "LIMIT_WS_DESKTOP", device);
  return hub(env, desktopId).fetch(new Request("https://hub/ws", { headers: { upgrade: "websocket" } }));
}

async function handleRelay(request: Request, env: RelayEnv, desktopId: string): Promise<Response> {
  await enforceUnauth(request, env);
  const body = await readBody(request);
  const text = decode(body);
  const e = parseEnvelope(parseJson(text));
  if (e.to !== desktopId) throw new HttpError(400, "envelope.to does not match desktop id");
  const res = await hub(env, desktopId).fetch(new Request("https://hub/deliver", { method: "POST", body: text }));
  if (res.status === 202) return json({ ok: true }, 202);
  throw new HttpError(503, "desktop not connected");
}

/** GET /v1/relay/{desktopId}/status: is the desktop's WebSocket attached? Any authenticated device may ask. */
async function handleStatus(request: Request, env: RelayEnv, desktopId: string): Promise<Response> {
  const { device } = await authenticate(request, new Uint8Array(0));
  await enforce(env, "LIMIT_STATUS_DEVICE", device);
  const res = await hub(env, desktopId).fetch(new Request("https://hub/status"));
  const { connected } = (await res.json()) as { connected: boolean };
  return json({ connected: connected === true });
}

async function route(request: Request, env: RelayEnv): Promise<Response> {
  const { pathname } = new URL(request.url);
  const m = request.method;
  if (pathname === "/v1/health" && m === "GET") return json({ ok: true });
  if (pathname === "/v1/info" && m === "GET") return handleInfo(env);
  if (pathname === "/v1/push" && m === "POST") return handlePush(request, env);
  if (pathname === "/v1/phones" && m === "POST") return handleRegister(request, env);
  if (pathname === "/v1/phones" && m === "DELETE") return handleUnregister(request, env);
  if (pathname === "/v1/phones/revoke" && m === "POST") return handleRevoke(request, env);
  if (pathname === "/v1/phones/claim" && m === "POST") return handleClaim(request, env);
  if (pathname === "/v1/phones/claim/confirm" && m === "POST") return handleClaimConfirm(request, env);
  const ws = /^\/v1\/relay\/([^/]+)\/ws$/.exec(pathname);
  if (ws && m === "GET") {
    if (!DEVICE_ID.test(ws[1]!)) throw new HttpError(404, "not found");
    return handleWs(request, env, ws[1]!);
  }
  const status = /^\/v1\/relay\/([^/]+)\/status$/.exec(pathname);
  if (status && m === "GET") {
    if (!DEVICE_ID.test(status[1]!)) throw new HttpError(404, "not found");
    return handleStatus(request, env, status[1]!);
  }
  const stash = /^\/v1\/relay\/([^/]+)\/stash\/([^/]+)$/.exec(pathname);
  if (stash && (m === "PUT" || m === "GET")) {
    const [, d, id] = stash;
    if (!DEVICE_ID.test(d!)) throw new HttpError(404, "not found");
    if (m === "PUT") {
      if (!DEVICE_ID.test(id!)) throw new HttpError(400, "malformed stash id");
      return handleStashPut(request, env, d!, id!);
    }
    return handleStashGet(request, env, d!, id!);
  }
  const rel = /^\/v1\/relay\/([^/]+)$/.exec(pathname);
  if (rel && m === "POST") {
    if (!DEVICE_ID.test(rel[1]!)) throw new HttpError(404, "not found");
    return handleRelay(request, env, rel[1]!);
  }
  throw new HttpError(404, "not found");
}

export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    try {
      return await route(request, env);
    } catch (e) {
      if (e instanceof HttpError) return errorResponse(e);
      console.error("unhandled error", e instanceof Error ? e.name : "unknown");
      return json({ error: "internal error" }, 500);
    }
  },
} satisfies ExportedHandler<RelayEnv>;
