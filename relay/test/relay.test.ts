import { beforeAll, describe, expect, it } from "vitest";
import { call, makeEnvelope, newIdentity, type Identity } from "./helpers";

let desktop: Identity;
let phone: Identity;
beforeAll(async () => {
  desktop = await newIdentity();
  phone = await newIdentity();
});

const wsPath = (id: string) => `/v1/relay/${id}/ws`;
async function connect(as: Identity = desktop, id: string = as.id, over: { ts?: number; signPath?: string } = {}) {
  return call(as, "GET", wsPath(id), undefined, { ...over, headers: { upgrade: "websocket" } });
}

function nextMessage(ws: WebSocket): Promise<string> {
  return new Promise((resolve) => ws.addEventListener("message", (e) => resolve(e.data as string), { once: true }));
}
function nextClose(ws: WebSocket): Promise<CloseEvent> {
  return new Promise((resolve) => ws.addEventListener("close", (e) => resolve(e), { once: true }));
}

const post = (id: string, body: string) => call(null, "POST", `/v1/relay/${id}`, body);
const reply = (over: Record<string, unknown> = {}) => JSON.stringify(makeEnvelope(phone.id, desktop.id, { kind: "sign_response", ...over }));

describe("GET /v1/relay/{id}/ws", () => {
  it("upgrades when authenticated (any desktop in public mode)", async () => {
    const r = await connect();
    expect(r.status).toBe(101);
    r.webSocket!.accept();
    r.webSocket!.close(1000);
  });
  it("401 without auth", async () => {
    expect((await call(null, "GET", wsPath(desktop.id), undefined, { headers: { upgrade: "websocket" } })).status).toBe(401);
  });
  it("401 with a mismatching X-Silo-Key", async () => {
    const other = await newIdentity();
    const r = await call(desktop, "GET", wsPath(desktop.id), undefined, { key: other.pub, headers: { upgrade: "websocket" } });
    expect(r.status).toBe(401);
  });
  it("401 on tampered path", async () => {
    expect((await connect(desktop, desktop.id, { signPath: "/v1/relay/other/ws" })).status).toBe(401);
  });
  it("401 on skew", async () => {
    expect((await connect(desktop, desktop.id, { ts: Math.floor(Date.now() / 1000) - 300 })).status).toBe(401);
  });
  it("403 when desktopId is not the authenticated device", async () => {
    expect((await connect(desktop, phone.id)).status).toBe(403);
  });
  it("426 without upgrade header", async () => {
    expect((await call(desktop, "GET", wsPath(desktop.id))).status).toBe(426);
  });
});

describe("POST /v1/relay/{id}", () => {
  it("503 when nothing is connected", async () => {
    const lonely = await newIdentity();
    expect((await post(lonely.id, JSON.stringify(makeEnvelope(phone.id, lonely.id)))).status).toBe(503);
  });

  it("delivers to the connected desktop (202)", async () => {
    const ws = (await connect()).webSocket!;
    ws.accept();
    const got = nextMessage(ws);
    const body = reply();
    const r = await post(desktop.id, body);
    expect(r.status).toBe(202);
    expect(await got).toBe(body); // raw text forwarded unchanged
    ws.close(1000);
  });

  it("rejects an envelope whose `to` is not the desktop", async () => {
    const ws = (await connect()).webSocket!;
    ws.accept();
    expect((await post(desktop.id, reply({ to: phone.id }))).status).toBe(400);
    ws.close(1000);
  });

  it("rejects malformed bodies", async () => {
    expect((await post(desktop.id, "nope")).status).toBe(400);
    expect((await post(desktop.id, JSON.stringify({ v: 1 }))).status).toBe(400);
  });

  it("rejects oversize bodies (413)", async () => {
    expect((await post(desktop.id, reply({ ct: "A".repeat(70 * 1024) }))).status).toBe(413);
  });

  it("rejects bad desktop ids with 404", async () => {
    expect((await post("short", "{}")).status).toBe(404);
  });

  it("a new connection replaces the old one (1012)", async () => {
    const first = (await connect()).webSocket!;
    first.accept();
    const closed = nextClose(first);
    const second = (await connect()).webSocket!;
    second.accept();
    expect((await closed).code).toBe(1012);

    const got = nextMessage(second);
    const body = reply();
    expect((await post(desktop.id, body)).status).toBe(202);
    expect(await got).toBe(body);
    second.close(1000);
  });
});
