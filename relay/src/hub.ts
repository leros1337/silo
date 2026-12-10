import { DurableObject } from "cloudflare:workers";
import type { RelayEnv } from "./env";

/**
 * One instance per desktop id. Holds at most one hibernatable WebSocket (the
 * desktop daemon); relayed envelopes are forwarded and dropped. The only
 * persisted data is the stash: encrypted envelopes, at most 16, for 120 s.
 */
export const STASH_TTL_MS = 120_000;
export const STASH_MAX = 16;
const PREFIX = "stash:";

interface StashEntry {
  body: string;
  exp: number;
  seq: number;
}

export class RelayHub extends DurableObject<RelayEnv> {
  constructor(ctx: DurableObjectState, env: RelayEnv) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/ws") {
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return Response.json({ error: "expected websocket upgrade" }, { status: 426 });
      }
      for (const old of this.ctx.getWebSockets()) {
        try {
          old.close(1012, "replaced by newer connection");
        } catch {
          /* already closed */
        }
      }
      const pair = new WebSocketPair();
      const [client, server] = [pair[0], pair[1]];
      this.ctx.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (url.pathname === "/status" && request.method === "GET") {
      return Response.json({ connected: this.ctx.getWebSockets().length > 0 });
    }
    if (url.pathname === "/deliver" && request.method === "POST") {
      const text = await request.text();
      const sockets = this.ctx.getWebSockets();
      const target = sockets[sockets.length - 1];
      if (!target) return Response.json({ error: "desktop not connected" }, { status: 503 });
      try {
        target.send(text);
      } catch {
        return Response.json({ error: "desktop not connected" }, { status: 503 });
      }
      return Response.json({ ok: true }, { status: 202 });
    }
    const st = /^\/stash\/([^/]+)$/.exec(url.pathname);
    if (st && request.method === "PUT") return this.stashPut(st[1]!, await request.text());
    if (st && request.method === "GET") return this.stashGet(st[1]!);
    return Response.json({ error: "not found" }, { status: 404 });
  }

  private async stashPut(id: string, body: string): Promise<Response> {
    const now = Date.now();
    const all = await this.ctx.storage.list<StashEntry>({ prefix: PREFIX });
    const live = [...all.entries()].filter(([, e]) => e.exp > now);
    for (const [k, e] of all) if (e.exp <= now) await this.ctx.storage.delete(k);
    live.sort((a, b) => a[1].seq - b[1].seq);
    const key = PREFIX + id;
    const others = live.filter(([k]) => k !== key);
    // Make room for the new entry: keep at most STASH_MAX - 1 others.
    const drop = others.slice(0, Math.max(0, others.length - (STASH_MAX - 1)));
    for (const [k] of drop) await this.ctx.storage.delete(k);
    const seq = (live.length ? live[live.length - 1]![1].seq : 0) + 1;
    await this.ctx.storage.put<StashEntry>(key, { body, exp: now + STASH_TTL_MS, seq });
    await this.scheduleAlarm();
    return Response.json({ ok: true }, { status: 201 });
  }

  private async stashGet(id: string): Promise<Response> {
    const e = await this.ctx.storage.get<StashEntry>(PREFIX + id);
    // Expiry is checked on read; the alarm only reclaims storage.
    if (!e || e.exp <= Date.now()) return Response.json({ error: "not found" }, { status: 404 });
    return new Response(e.body, { headers: { "content-type": "application/json" } });
  }

  private async scheduleAlarm(): Promise<void> {
    const all = await this.ctx.storage.list<StashEntry>({ prefix: PREFIX });
    let min = Infinity;
    for (const e of all.values()) min = Math.min(min, e.exp);
    if (min === Infinity) await this.ctx.storage.deleteAlarm();
    else await this.ctx.storage.setAlarm(min);
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const all = await this.ctx.storage.list<StashEntry>({ prefix: PREFIX });
    for (const [k, e] of all) if (e.exp <= now) await this.ctx.storage.delete(k);
    await this.scheduleAlarm();
  }

  // The desktop never sends application data; ignore anything it does send.
  webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): void {}

  webSocketClose(ws: WebSocket, code: number, _reason: string, _wasClean: boolean): void {
    try {
      ws.close(code === 1005 || code === 1006 ? 1000 : code, "closing");
    } catch {
      /* already closed */
    }
  }

  webSocketError(ws: WebSocket, _error: unknown): void {
    try {
      ws.close(1011, "error");
    } catch {
      /* already closed */
    }
  }
}
