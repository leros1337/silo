import { beforeAll, describe, expect, it } from "vitest";
import { call, newIdentity, type Identity } from "./helpers";

let desktop: Identity;
let phone: Identity;
beforeAll(async () => {
  desktop = await newIdentity();
  phone = await newIdentity();
});

const status = (id: string) => `/v1/relay/${id}/status`;

describe("GET /v1/relay/{id}/status", () => {
  it("401 without auth", async () => {
    const r = await call(null, "GET", status(desktop.id));
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: "unauthorized" });
  });

  it("401 on a tampered path", async () => {
    expect((await call(phone, "GET", status(desktop.id), undefined, { signPath: status(phone.id) })).status).toBe(401);
  });

  it("connected:false without a WebSocket, then true while attached, then false again", async () => {
    const d = await newIdentity();
    let r = await call(phone, "GET", status(d.id));
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ connected: false });

    const up = await call(d, "GET", `/v1/relay/${d.id}/ws`, undefined, { headers: { upgrade: "websocket" } });
    expect(up.status).toBe(101);
    const ws = up.webSocket!;
    ws.accept();
    r = await call(phone, "GET", status(d.id));
    expect(await r.json()).toEqual({ connected: true });
    // asking does not disturb the socket
    r = await call(phone, "GET", status(d.id));
    expect(await r.json()).toEqual({ connected: true });

    const closed = new Promise((res) => ws.addEventListener("close", res, { once: true }));
    ws.close(1000);
    await closed;
    r = await call(phone, "GET", status(d.id));
    expect(await r.json()).toEqual({ connected: false });
  });

  it("404 for a malformed desktop id, like the other relay routes", async () => {
    expect((await call(phone, "GET", status("nope"))).status).toBe(404);
    expect((await call(null, "GET", status("nope"))).status).toBe(404);
  });

  it("other methods are 404", async () => {
    expect((await call(phone, "POST", status(desktop.id))).status).toBe(404);
    expect((await call(phone, "DELETE", status(desktop.id))).status).toBe(404);
  });

  it("answered in private mode for a device that is not allowlisted", async () => {
    const r = await call(phone, "GET", status(desktop.id), undefined, { env: { DESKTOPS: JSON.stringify([desktop.id]) } });
    expect(r.status).toBe(200);
  });

  it("rate limit: default burst 60 per device, then 429 + Retry-After; per device id", async () => {
    const p = await newIdentity();
    const e = { LIMIT_STATUS_DEVICE: "3/60" };
    for (let i = 0; i < 3; i++) expect((await call(p, "GET", status(desktop.id), undefined, { env: e })).status).toBe(200);
    const r = await call(p, "GET", status(desktop.id), undefined, { env: e });
    expect(r.status).toBe(429);
    expect(await r.json()).toEqual({ error: "rate limited" });
    expect(Number(r.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    const other = await newIdentity();
    expect((await call(other, "GET", status(desktop.id), undefined, { env: e })).status).toBe(200);
  });

  it("LIMIT_STATUS_DEVICE=off disables it; default is 60/minute", async () => {
    const p = await newIdentity();
    for (let i = 0; i < 61; i++) expect((await call(p, "GET", status(desktop.id), undefined, { env: { LIMIT_STATUS_DEVICE: "off" } })).status).toBe(200);
    const q = await newIdentity();
    for (let i = 0; i < 60; i++) expect((await call(q, "GET", status(desktop.id))).status, String(i)).toBe(200);
    expect((await call(q, "GET", status(desktop.id))).status).toBe(429);
  });
});
