import { describe, expect, it } from "vitest";
import { authenticate, signingString } from "../src/auth";
import { grantSigningString, parseGrant, verifyGrant } from "../src/grant";
import { b64uDecode, deviceId, utf8, verifyRaw } from "../src/util";
import { DEVICES, RELAY_VECTORS } from "./helpers";

interface ReqVector {
  name: string;
  signer: "desktop" | "phone";
  method: string;
  path: string;
  ts: number;
  body: string;
  signing_string: string;
  headers: Record<string, string>;
}

describe("proto/vectors/relay.json", () => {
  it("device ids match", () => {
    expect(RELAY_VECTORS.devices.desktop).toBe(DEVICES.desktop.id);
    expect(RELAY_VECTORS.devices.phone).toBe(DEVICES.phone.id);
  });

  for (const v of RELAY_VECTORS.requests as ReqVector[]) {
    describe(v.name, () => {
      it("signing string", async () => {
        expect(await signingString(v.method, v.path, DEVICES[v.signer].id, String(v.ts), utf8(v.body))).toBe(v.signing_string);
      });
      it("X-Silo-Key is self-certifying for X-Silo-Device", async () => {
        expect(v.headers["X-Silo-Key"]).toBe(DEVICES[v.signer].sig_pub);
        expect(await deviceId(b64uDecode(v.headers["X-Silo-Key"]!)!)).toBe(v.headers["X-Silo-Device"]);
      });
      it("signature verifies with WebCrypto", async () => {
        expect(await verifyRaw(v.headers["X-Silo-Key"]!, v.signing_string, b64uDecode(v.headers["X-Silo-Signature"]!)!)).toBe(true);
      });
      it("authenticate() accepts the vector request at its timestamp", async () => {
        const req = new Request(`https://relay.test${v.path}`, { method: v.method, headers: v.headers, body: v.body === "" ? undefined : v.body });
        expect(await authenticate(req, utf8(v.body), v.ts * 1000)).toEqual({ device: DEVICES[v.signer].id, key: DEVICES[v.signer].sig_pub });
        // ...and rejects it outside the 60 s window.
        await expect(authenticate(req, utf8(v.body), (v.ts + 61) * 1000)).rejects.toMatchObject({ status: 401 });
      });
    });
  }

  it("grant signing string and signature", async () => {
    const g = RELAY_VECTORS.grant;
    expect(grantSigningString(g.grant.phone, g.grant.desktop, g.grant.iat)).toBe(g.signing_string);
    const parsed = parseGrant(g.grant);
    expect(await verifyGrant(parsed, DEVICES.phone.sig_pub)).toBe(true);
    // Not valid under the desktop key, nor with a changed iat.
    expect(await verifyGrant(parsed, DEVICES.desktop.sig_pub)).toBe(false);
    expect(await verifyGrant({ ...parsed, iat: parsed.iat + 1 }, DEVICES.phone.sig_pub)).toBe(false);
  });
});
