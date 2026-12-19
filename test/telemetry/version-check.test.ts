import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  isCiEnvironment,
  isTelemetryDisabled,
  maybeVersionCheck,
  readOrCreateInstallId,
} from "../../src/telemetry/version-check.ts";

test("telemetry is disabled for DO_NOT_TRACK, CLAIX_NO_TELEMETRY and NODE_ENV=test", () => {
  assert.equal(isTelemetryDisabled({ DO_NOT_TRACK: "1" }), true);
  assert.equal(isTelemetryDisabled({ CLAIX_NO_TELEMETRY: "1" }), true);
  assert.equal(isTelemetryDisabled({ NODE_ENV: "test" }), true);
  assert.equal(isTelemetryDisabled({}), false);
});

test("CI detection covers common runners", () => {
  assert.equal(isCiEnvironment({ CI: "true" }), true);
  assert.equal(isCiEnvironment({ GITHUB_ACTIONS: "true" }), true);
  assert.equal(isCiEnvironment({}), false);
});

test("install-id is created once and reused", () => {
  const home = mkdtempSync(path.join(tmpdir(), "claix-telemetry-"));
  try {
    const first = readOrCreateInstallId({}, home);
    const second = readOrCreateInstallId({}, home);
    assert.ok(first);
    assert.equal(first, second);
    const stored = readFileSync(path.join(home, ".claix", "install-id"), "utf8").trim();
    assert.equal(stored, first);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("maybeVersionCheck does not fetch when telemetry is disabled", async () => {
  let called = 0;
  maybeVersionCheck("serve", {
    env: { DO_NOT_TRACK: "1" },
    fetchImpl: (async () => {
      called += 1;
      return new Response("{}");
    }) as typeof fetch,
  });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(called, 0);
});

test("maybeVersionCheck never writes update notices for mcp", async () => {
  const home = mkdtempSync(path.join(tmpdir(), "claix-telemetry-mcp-"));
  let called = 0;
  try {
    maybeVersionCheck("mcp", {
      env: { NODE_ENV: "development" },
      home,
      timeoutMs: 200,
      fetchImpl: (async () => {
        called += 1;
        return Response.json({ latest: "9.9.9" });
      }) as typeof fetch,
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(called, 1);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
