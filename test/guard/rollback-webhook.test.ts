import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { loadRollbackDefaults } from "../../src/guard/rollback/config.ts";
import {
  parseRollbackWebhookUrl,
  postRollbackWebhook,
  signRollbackWebhook,
  verifyRollbackWebhook,
} from "../../src/guard/rollback/webhook.ts";

test("webhook URL accepts https and loopback http only", () => {
  assert.ok(parseRollbackWebhookUrl("https://hooks.example.com/claix"));
  assert.ok(parseRollbackWebhookUrl("http://localhost:5678/hook"));
  assert.ok(parseRollbackWebhookUrl("http://127.0.0.1:3000/rb"));
  assert.equal(parseRollbackWebhookUrl("http://evil.example.com/hook"), null);
  assert.equal(parseRollbackWebhookUrl("ftp://hooks.example.com/x"), null);
});

test("HMAC signature round-trips", () => {
  const body = JSON.stringify({ decision_id: "x", log_id: "x" });
  const sig = signRollbackWebhook("secret-value", "1700000000", body);
  assert.equal(verifyRollbackWebhook("secret-value", "1700000000", body, `sha256=${sig}`, { now: 1_700_000_000_000 }), true);
  assert.equal(verifyRollbackWebhook("secret-value", "1700000000", body, `sha256=${sig}ff`, { now: 1_700_000_000_000 }), false);
});

test("postRollbackWebhook posts decision_id/log_id and SQL, signed", async () => {
  const calls: { url: string; init: RequestInit }[] = [];
  const fakeFetch: typeof fetch = async (input, init) => {
    calls.push({ url: String(input), init: init ?? {} });
    return new Response(null, { status: 204 });
  };
  const result = await postRollbackWebhook(
    {
      mode: "local_and_push",
      url: "https://hooks.example.com/claix",
      secret: "test-secret-value",
      secretEnv: "CLAIX_ROLLBACK_WEBHOOK_SECRET",
    },
    {
      decisionId: "11111111-2222-3333-4444-555555555555",
      artifact: { sql: "INSERT INTO t(id) VALUES (1);", scope: "rows", rowCount: 1 },
      capturedAt: "2026-12-12T12:00:00.000Z",
      expiresAt: "2026-12-19T12:00:00.000Z",
      dialect: "postgres",
      operation: "delete",
      table: "public.orders",
      statementHash: "stmt-hash",
      expectedRowCount: 1,
      pksHash: "pks-hash",
      tenant: "acme",
      actor: "agent-1",
    },
    { fetch: fakeFetch, now: 1_700_000_000_000 },
  );
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(calls.length, 1);
  const body = String(calls[0].init.body);
  const json = JSON.parse(body) as Record<string, unknown>;
  assert.equal(json.event, "guard.rollback.created");
  assert.equal(json.decision_id, "11111111-2222-3333-4444-555555555555");
  assert.equal(json.log_id, json.decision_id);
  assert.equal(json.rollback_sql, "INSERT INTO t(id) VALUES (1);");
  assert.equal(json.operation, "delete");
  assert.equal(json.statement_hash, "stmt-hash");
  assert.equal(json.expected_row_count, 1);
  assert.equal(json.pks_hash, "pks-hash");
  assert.equal(json.tenant, "acme");
  assert.equal(json.actor, "agent-1");
  assert.equal(json.rollback_scope, "rows");
  const headers = calls[0].init.headers as Record<string, string>;
  assert.match(headers["x-claix-signature"], /^sha256=[0-9a-f]+$/);
  assert.equal(
    verifyRollbackWebhook("test-secret-value", headers["x-claix-timestamp"], body, headers["x-claix-signature"], { now: 1_700_000_000_000 }),
    true,
  );
});

test("rollback.yaml loads webhook settings", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-wh-cfg-"));
  try {
    writeFileSync(path.join(dir, "rollback.yaml"), `
rollback:
  enabled: true
  webhook:
    mode: push_only
    url: https://hooks.example.com/rb
    secret_env: MY_RB_SECRET
`);
    const issues: { file: string; message: string }[] = [];
    const cfg = loadRollbackDefaults(dir, issues);
    assert.deepEqual(issues, []);
    assert.equal(cfg.webhook.mode, "push_only");
    assert.equal(cfg.webhook.url, "https://hooks.example.com/rb");
    assert.equal(cfg.webhook.secretEnv, "MY_RB_SECRET");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("invalid webhook url becomes a config issue", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-wh-bad-"));
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, "rollback.yaml"), `
rollback:
  webhook:
    mode: local_and_push
    url: http://intranet.local/hook
`);
    const issues: { file: string; message: string }[] = [];
    loadRollbackDefaults(dir, issues);
    assert.ok(issues.some((issue) => /webhook\.url/.test(issue.message)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
