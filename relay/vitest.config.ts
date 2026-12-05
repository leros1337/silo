import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const envelopeVectors = JSON.parse(readFileSync("../proto/vectors/envelope.json", "utf8"));
const relayVectors = readFileSync("../proto/vectors/relay.json", "utf8");
const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const p8 = privateKey.export({ type: "pkcs8", format: "pem" }) as string;

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        // Public mode (no DESKTOPS); private mode is tested with env overrides.
        bindings: {
          APNS_KEY_P8: p8,
          APNS_KEY_ID: "KEYID12345",
          APNS_TEAM_ID: "TEAMID1234",
          APNS_TOPIC: "dev.silo.test, dev.silo.other",
          TEST_DEVICES: JSON.stringify(envelopeVectors.devices),
          TEST_RELAY_VECTORS: relayVectors,
        },
      },
    }),
  ],
  test: { include: ["test/**/*.test.ts"] },
});
