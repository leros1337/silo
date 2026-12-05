import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const vectors = JSON.parse(readFileSync("../proto/vectors/envelope.json", "utf8"));
const desktop = vectors.devices.desktop;
const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const p8 = privateKey.export({ type: "pkcs8", format: "pem" }) as string;

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          DESKTOPS: JSON.stringify({ [desktop.id]: desktop.sig_pub }),
          APNS_KEY_P8: p8,
          APNS_KEY_ID: "KEYID12345",
          APNS_TEAM_ID: "TEAMID1234",
          APNS_TOPIC: "dev.silo.test",
          TEST_DESKTOP_SIG_PRIV: desktop.sig_priv,
          TEST_DESKTOP_SIG_PUB: desktop.sig_pub,
          TEST_DESKTOP_ID: desktop.id,
          TEST_PHONE_ID: vectors.devices.phone.id,
        },
      },
    }),
  ],
  test: { include: ["test/**/*.test.ts"] },
});
