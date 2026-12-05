import { authenticate } from "./auth";
import { sendPush, type FetchHint, type PushBody } from "./apns";
import { parseEnvelope, parseJson } from "./envelope";
import type { RelayEnv } from "./env";
import { HttpError, errorResponse, json, readBody } from "./util";

export { RelayHub } from "./hub";

const DEVICE_ID = /^[A-Za-z0-9_-]{22}$/;
const HEX_TOKEN = /^(?:[0-9a-fA-F]{2}){32,100}$/;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

function decode(body: Uint8Array): string {
  try {
    return decoder.decode(body);
  } catch {
    throw new HttpError(400, "body is not valid UTF-8");
  }
}

async function handlePush(request: Request, env: RelayEnv): Promise<Response> {
  const body = await readBody(request);
  const device = await authenticate(request, body, env);
  const j = parseJson(decode(body));
  if (!j || typeof j !== "object" || Array.isArray(j)) throw new HttpError(400, "body must be an object");
  const { token, env: apnsEnv, envelope } = j as Record<string, unknown>;
  if (typeof token !== "string" || !HEX_TOKEN.test(token)) throw new HttpError(400, "token must be hex");
  if (apnsEnv !== "development" && apnsEnv !== "production") throw new HttpError(400, "env must be development or production");
  const hasEnv = (j as Record<string, unknown>).envelope !== undefined;
  const hasFetch = (j as Record<string, unknown>).fetch !== undefined;
  if (hasEnv === hasFetch) throw new HttpError(400, "exactly one of envelope or fetch is required");
  let pb: PushBody;
  if (hasFetch) {
    const f = parseFetchHint((j as Record<string, unknown>).fetch, device);
    pb = { key: "silo_fetch", value: f, id: f.id };
  } else {
    const env_ = parseEnvelope(envelope);
    if (env_.from !== device) throw new HttpError(403, "envelope.from does not match authenticated device");
    pb = { key: "silo", value: env_, id: env_.id };
  }
  const apnsId = await sendPush(env, token, apnsEnv, pb);
  return json({ apns_id: apnsId });
}

function parseFetchHint(v: unknown, device: string): FetchHint {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new HttpError(400, "fetch must be an object");
  const o = v as Record<string, unknown>;
  if (o.v !== 1) throw new HttpError(400, "unsupported fetch version");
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

async function rateLimit(request: Request, env: RelayEnv): Promise<void> {
  if (!env.RELAY_LIMITER) return;
  const key = request.headers.get("cf-connecting-ip") ?? "unknown";
  const { success } = await env.RELAY_LIMITER.limit({ key });
  if (!success) throw new HttpError(429, "rate limited");
}

async function handleStashPut(request: Request, env: RelayEnv, desktopId: string, id: string): Promise<Response> {
  const body = await readBody(request);
  const device = await authenticate(request, body, env);
  if (device !== desktopId) throw new HttpError(403, "desktop id mismatch");
  const text = decode(body);
  const e = parseEnvelope(parseJson(text));
  if (e.id !== id) throw new HttpError(400, "envelope.id does not match stash id");
  if (e.from !== desktopId) throw new HttpError(400, "envelope.from does not match desktop id");
  const stub = env.RELAY.get(env.RELAY.idFromName(desktopId));
  const res = await stub.fetch(new Request(`https://hub/stash/${id}`, { method: "PUT", body: text }));
  if (res.status !== 201) throw new HttpError(500, "stash failed");
  return json({ ok: true }, 201);
}

async function handleStashGet(request: Request, env: RelayEnv, desktopId: string, id: string): Promise<Response> {
  await rateLimit(request, env);
  const stub = env.RELAY.get(env.RELAY.idFromName(desktopId));
  return stub.fetch(new Request(`https://hub/stash/${id}`));
}

async function handleWs(request: Request, env: RelayEnv, desktopId: string): Promise<Response> {
  const device = await authenticate(request, new Uint8Array(0), env);
  if (device !== desktopId) throw new HttpError(403, "desktop id mismatch");
  if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") throw new HttpError(426, "expected websocket upgrade");
  const stub = env.RELAY.get(env.RELAY.idFromName(desktopId));
  return stub.fetch(new Request("https://hub/ws", { headers: { upgrade: "websocket" } }));
}

async function handleRelay(request: Request, env: RelayEnv, desktopId: string): Promise<Response> {
  await rateLimit(request, env);
  const body = await readBody(request);
  const text = decode(body);
  const e = parseEnvelope(parseJson(text));
  if (e.to !== desktopId) throw new HttpError(400, "envelope.to does not match desktop id");
  const stub = env.RELAY.get(env.RELAY.idFromName(desktopId));
  const res = await stub.fetch(new Request("https://hub/deliver", { method: "POST", body: text }));
  if (res.status === 202) return json({ ok: true }, 202);
  throw new HttpError(503, "desktop not connected");
}

async function route(request: Request, env: RelayEnv): Promise<Response> {
  const { pathname } = new URL(request.url);
  const m = request.method;
  if (pathname === "/v1/health" && m === "GET") return json({ ok: true });
  if (pathname === "/v1/push" && m === "POST") return handlePush(request, env);
  const ws = /^\/v1\/relay\/([^/]+)\/ws$/.exec(pathname);
  if (ws && m === "GET") {
    if (!DEVICE_ID.test(ws[1]!)) throw new HttpError(404, "not found");
    return handleWs(request, env, ws[1]!);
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
