import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { env } from "cloudflare:workers";
import { DESKTOP_ID, PHONE_ID, makeEnvelope, signedHeaders } from "./helpers";

async function connect(id = DESKTOP_ID, over: { ts?: number; signPath?: string; device?: string } = {}) {
  const path = `/v1/relay/${id}/ws`;
  const h = await signedHeaders({ method: "GET", path, ...over });
  return exports.default.fetch(`https://relay.test${path}`, { headers: { ...h, upgrade: "websocket" } });
}

function nextMessage(ws: WebSocket): Promise<string> {
  return new Promise((resolve) => ws.addEventListener("message", (e) => resolve(e.data as string), { once: true }));
}
function nextClose(ws: WebSocket): Promise<CloseEvent> {
  return new Promise((resolve) => ws.addEventListener("close", (e) => resolve(e), { once: true }));
}

function post(id: string, body: string) {
  return exports.default.fetch(`https://relay.test/v1/relay/${id}`, { method: "POST", body });
}

// Distinct DO per test so state never leaks: use the real desktop id for WS
// tests (auth requires it) but run them sequentially and close sockets.
describe("GET /v1/relay/{id}/ws", () => {
  it("upgrades when authenticated", async () => {
    const r = await connect();
    expect(r.status).toBe(101);
    r.webSocket!.accept();
    r.webSocket!.close(1000);
  });
  it("401 without auth", async () => {
    const r = await exports.default.fetch(`https://relay.test/v1/relay/${DESKTOP_ID}/ws`, { headers: { upgrade: "websocket" } });
    expect(r.status).toBe(401);
  });
  it("401 on tampered path", async () => {
    const r = await connect(DESKTOP_ID, { signPath: "/v1/relay/other/ws" });
    expect(r.status).toBe(401);
  });
  it("401 on skew", async () => {
    expect((await connect(DESKTOP_ID, { ts: Math.floor(Date.now() / 1000) - 300 })).status).toBe(401);
  });
  it("403 when desktopId is not the authenticated device", async () => {
    const r = await connect(PHONE_ID, {});
    // signature is over PHONE_ID path with DESKTOP device -> valid sig, wrong id
    expect(r.status).toBe(403);
  });
  it("426 without upgrade header", async () => {
    const path = `/v1/relay/${DESKTOP_ID}/ws`;
    const h = await signedHeaders({ method: "GET", path });
    const r = await exports.default.fetch(`https://relay.test${path}`, { headers: h });
    expect(r.status).toBe(426);
  });
});

describe("POST /v1/relay/{id}", () => {
  it("503 when nothing is connected", async () => {
    const r = await post(DESKTOP_ID, JSON.stringify(makeEnvelope({ from: PHONE_ID, to: DESKTOP_ID, kind: "sign_response" })));
    expect(r.status).toBe(503);
  });

  it("delivers to the connected desktop (202)", async () => {
    const ws = (await connect()).webSocket!;
    ws.accept();
    const got = nextMessage(ws);
    const body = JSON.stringify(makeEnvelope({ from: PHONE_ID, to: DESKTOP_ID, kind: "sign_response" }));
    const r = await post(DESKTOP_ID, body);
    expect(r.status).toBe(202);
    expect(await got).toBe(body); // raw text forwarded unchanged
    ws.close(1000);
  });

  it("rejects an envelope whose `to` is not the desktop", async () => {
    const ws = (await connect()).webSocket!;
    ws.accept();
    const r = await post(DESKTOP_ID, JSON.stringify(makeEnvelope({ from: PHONE_ID, to: PHONE_ID })));
    expect(r.status).toBe(400);
    ws.close(1000);
  });

  it("rejects malformed bodies", async () => {
    expect((await post(DESKTOP_ID, "nope")).status).toBe(400);
    expect((await post(DESKTOP_ID, JSON.stringify({ v: 1 }))).status).toBe(400);
  });

  it("rejects oversize bodies (413)", async () => {
    const big = JSON.stringify(makeEnvelope({ to: DESKTOP_ID, ct: "A".repeat(70 * 1024) }));
    expect((await post(DESKTOP_ID, big)).status).toBe(413);
  });

  it("rejects bad desktop ids with 404", async () => {
    expect((await post("short", "{}")).status).toBe(404);
  });

  it("a new connection replaces the old one", async () => {
    const first = (await connect()).webSocket!;
    first.accept();
    const closed = nextClose(first);
    const second = (await connect()).webSocket!;
    second.accept();
    const ev = await closed;
    expect(ev.code).toBe(1012);

    const got = nextMessage(second);
    const body = JSON.stringify(makeEnvelope({ from: PHONE_ID, to: DESKTOP_ID }));
    expect((await post(DESKTOP_ID, body)).status).toBe(202);
    expect(await got).toBe(body);
    second.close(1000);
  });

  it("applies the rate limiter when bound", async () => {
    let calls = 0;
    const limited = {
      ...env,
      RELAY_LIMITER: { limit: async () => ({ success: ++calls <= 1 }) },
    };
    const mk = () =>
      worker.fetch(
        new Request(`https://relay.test/v1/relay/${DESKTOP_ID}`, {
          method: "POST",
          headers: { "cf-connecting-ip": "1.2.3.4" },
          body: JSON.stringify(makeEnvelope({ to: DESKTOP_ID })),
        }),
        limited as never,
      );
    expect((await mk()).status).toBe(503); // allowed, no desktop connected
    expect((await mk()).status).toBe(429);
  });
});
