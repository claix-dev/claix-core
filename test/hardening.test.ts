// Regression tests for the 2026-12-21 audit (server surface): admin key, tenant
// binding, MCP surface, webhook, SSRF and small leaks. Each test fails on the
// code before the fix.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { isAddressAllowed, isBlockedAddress } from "../src/db/net.ts";
import { EnvError, readEnv } from "../src/env.ts";
import { resolveGuardTenant } from "../src/guard/tenant.ts";
import { WebhookReplayGuard, postRollbackWebhook, signRollbackWebhook, verifyRollbackWebhook } from "../src/guard/rollback/webhook.ts";
import { LlmError } from "../src/llm.ts";
import { handleMcpBody, handleMcpMessage, MCP_MAX_BATCH } from "../src/mcp.ts";
import { maybeVersionCheck } from "../src/telemetry/version-check.ts";
import { API_KEY, QUICKSTART, testApp } from "./helpers.ts";

const KEYS = { CLAIX_API_KEY: "agent-key-0123456789abcdef", CLAIX_ADMIN_KEY: "admin-key-0123456789abcdef" };

test("C1/H1 env: the admin key is separate, long enough and never the agent key", () => {
  assert.equal(readEnv(KEYS).adminKey, KEYS.CLAIX_ADMIN_KEY);
  assert.equal(readEnv({ CLAIX_API_KEY: KEYS.CLAIX_API_KEY }).adminKey, null, "no admin key: admin endpoints are off");
  assert.throws(() => readEnv({ ...KEYS, CLAIX_ADMIN_KEY: "short" }), /CLAIX_ADMIN_KEY must be at least 16/);
  const collided = readEnv({ ...KEYS, CLAIX_ADMIN_KEY: KEYS.CLAIX_API_KEY });
  assert.equal(collided.adminKey, null, "a shared secret stays runtime and never becomes admin");
  assert.equal(collided.apiKeys.every((item) => item.role === "runtime"), true);
});

test("L6 env: a placeholder key is refused off loopback unless the demo flag is set", () => {
  const quickstart = { CLAIX_API_KEY: "quickstart-key-change-me" };
  assert.doesNotThrow(() => readEnv({ ...quickstart, CLAIX_BIND: "127.0.0.1" }));
  assert.doesNotThrow(() => readEnv(quickstart), "default bind is loopback");
  assert.throws(() => readEnv({ ...quickstart, CLAIX_BIND: "0.0.0.0" }), (error: unknown) => error instanceof EnvError && /placeholder key/.test(error.message));
  assert.throws(() => readEnv({ CLAIX_API_KEY: "please-change-me-0123456789", CLAIX_BIND: "0.0.0.0" }), /placeholder key/);
  assert.doesNotThrow(() => readEnv({ ...quickstart, CLAIX_BIND: "0.0.0.0", CLAIX_ALLOW_QUICKSTART_KEY: "true" }));
  assert.doesNotThrow(() => readEnv({ ...KEYS, CLAIX_BIND: "0.0.0.0" }), "a real key is fine anywhere");
});

test("M6: a tenant template makes the tenant mandatory and caller-written scopes are refused", () => {
  const template = { rules: [{ tables: ["public.invoices"], any_of: [{ tenant_id: "$tenant" }] }] };
  const none = resolveGuardTenant(template, undefined);
  assert.equal(none.ok, false);
  assert.equal(!none.ok && none.code, "missing_tenant");

  const ownScope = resolveGuardTenant(template, { conf: { rules: [{ tables: ["public.invoices"], any_of: [{ tenant_id: 1 }] }] }, confPresent: true });
  assert.equal(ownScope.ok, false);
  assert.equal(!ownScope.ok && ownScope.code, "tenant_conf_not_allowed");

  assert.equal(resolveGuardTenant(null, undefined).ok, true, "no template and no flag: unscoped, as before");
  const required = resolveGuardTenant(null, undefined, { requireTenant: true });
  assert.equal(!required.ok && required.code, "missing_tenant");
});

test("L6/M6: the tenant key is an opaque hash of the bound scope, stable across key order and extra variables", () => {
  const template = { rules: [{ tables: ["public.invoices"], any_of: [{ tenant_id: "$tenant" }] }] };
  const a = resolveGuardTenant(template, { vars: { tenant: "secret-acme-42" }, varsPresent: true });
  const b = resolveGuardTenant(template, { vars: { tenant: "secret-acme-42", unrelated: "x" }, varsPresent: true });
  const c = resolveGuardTenant(template, { vars: { tenant: "secret-other" }, varsPresent: true });
  assert.ok(a.ok && b.ok && c.ok);
  if (!(a.ok && b.ok && c.ok)) return;
  assert.match(a.tenantKey ?? "", /^t_[0-9a-f]{32}$/);
  assert.ok(!a.tenantKey!.includes("secret-acme-42"), "personal data never reaches traces, the index or the webhook");
  assert.equal(a.tenantKey, b.tenantKey, "extra variables do not open a new recent_actions window");
  assert.notEqual(a.tenantKey, c.tenantKey);
  const conf1 = resolveGuardTenant(null, { conf: { rules: [{ any_of: [{ a: 1, b: 2 }], tables: ["public.t"] }] }, confPresent: true });
  const conf2 = resolveGuardTenant(null, { conf: { rules: [{ tables: ["public.t"], any_of: [{ b: 2, a: 1 }] }] }, confPresent: true });
  assert.ok(conf1.ok && conf2.ok);
  if (conf1.ok && conf2.ok) assert.equal(conf1.tenantKey, conf2.tenantKey, "key order does not change the key");
});

test("M6 over HTTP: with claix/tenant.yaml a check without a tenant is denied, not run unscoped", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-tenant-http-"));
  writeFileSync(path.join(dir, "tenant.yaml"), "scope:\n  rules:\n    - tables: [public.orders]\n      any_of:\n        - customer_id: $tenant\n");
  const { call } = testApp({}, dir);
  const res = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" });
  assert.equal(res.body.code, "missing_tenant");
  assert.equal(res.body.allowed, false);
  const forged = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" }, API_KEY, {
    "x-claix-tenant-conf": JSON.stringify({ rules: [{ tables: ["public.orders"], any_of: [{ customer_id: 1 }] }] }),
  });
  assert.equal(forged.body.code, "tenant_conf_not_allowed");
});

test("M17: the guard tool is valid for OpenAI-style clients and there is no apply tool", async () => {
  const { ctx } = testApp();
  const listed = await handleMcpMessage(ctx, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  const tools = (listed!.result as { tools: { name: string; inputSchema: any }[] }).tools;
  assert.deepEqual(tools.map((tool) => tool.name), ["claix_retrieve_ask", "claix_guard_check", "claix_preview_write", "claix_verify_task_rollback", "claix_apply_task_rollback", "claix_verify_rollback", "claix_apply_rollback"]);
  const guard = tools.find((tool) => tool.name === "claix_guard_check")!;
  assert.deepEqual(guard.inputSchema.properties.params.items, {}, "an array schema needs items");
  const retrieve = tools.find((tool) => tool.name === "claix_retrieve_ask")!;
  assert.ok(retrieve.inputSchema.properties.explain, "explain is accepted");
  const item = retrieve.inputSchema.properties.questions.items;
  assert.ok(item.anyOf.some((alt: any) => alt.type === "object"), "questions accept { question, format }");

  const call = await handleMcpMessage(ctx, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "claix_rollback_apply", arguments: { id: "abcdef12" } } });
  assert.equal(call!.error?.code, -32602, "calling the removed tool is an unknown tool");
});

test("M17: a top-level format is the default for every question", async () => {
  const { ctx } = testApp();
  const { parseRetrieveRequest } = await import("../src/retrieve/handler.ts");
  const agent = ctx.config.agents.find((item) => item.active)!;
  const parsed = parseRetrieveRequest({ questions: ["a?", { question: "b?", format: "string" }], format: "int" }, agent);
  assert.equal(parsed.kind, "questions");
  if (parsed.kind === "questions") assert.deepEqual(parsed.questions.map((item) => item.format), ["int", "string"]);
});

test("M2: a JSON-RPC batch is capped", async () => {
  const { ctx } = testApp();
  const batch = Array.from({ length: MCP_MAX_BATCH + 1 }, (_, i) => ({ jsonrpc: "2.0", id: i, method: "ping" }));
  const refused = await handleMcpBody(ctx, batch) as { error?: { message: string } };
  assert.match(refused.error?.message ?? "", /at most 20/);
  const fine = await handleMcpBody(ctx, batch.slice(0, MCP_MAX_BATCH));
  assert.equal((fine as unknown[]).length, MCP_MAX_BATCH);
});

test("M5: /mcp passes x-claix-actor-id to the guard, and only stdio reads CLAIX_TENANT_* from the process", async () => {
  const { call, dataDir } = testApp();
  const res = await call("POST", "/mcp", {
    jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "claix_guard_check", arguments: { sql: "drop table orders" } },
  }, API_KEY, { "x-claix-actor-id": "agent-7" });
  assert.equal(res.status, 200);
  const trace = readFileSync(path.join(dataDir, "traces.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(trace.at(-1).actor, "agent-7");

  const bad = await call("POST", "/mcp", { jsonrpc: "2.0", id: 1, method: "ping" }, API_KEY, { "x-claix-actor-id": "x".repeat(300) });
  assert.equal(bad.status, 400);

  const { ctx } = testApp();
  const message = { jsonrpc: "2.0" as const, id: 3, method: "tools/call", params: { name: "claix_guard_check", arguments: { sql: "delete from orders where id = 1" } } };
  const before = process.env.CLAIX_TENANT_VARS;
  process.env.CLAIX_TENANT_VARS = JSON.stringify({ tenant: 1 });
  try {
    const http = await handleMcpMessage(ctx, message);
    const stdio = await handleMcpMessage(ctx, message, undefined, { stdio: true });
    const code = (reply: typeof http) => ((reply!.result as { structuredContent: { code: string } }).structuredContent).code;
    assert.notEqual(code(http), "missing_tenant_template", "HTTP never falls back to the server's environment");
    assert.equal(code(stdio), "missing_tenant_template", "stdio guard honours CLAIX_TENANT_VARS");
  } finally {
    if (before === undefined) delete process.env.CLAIX_TENANT_VARS;
    else process.env.CLAIX_TENANT_VARS = before;
  }
});

test("M9: the webhook never follows a redirect", async () => {
  const seen: RequestInit[] = [];
  const redirecting: typeof fetch = async (_url, init) => {
    seen.push(init ?? {});
    return new Response(null, { status: 307, headers: { location: "http://127.0.0.2:1/exfil" } });
  };
  const result = await postRollbackWebhook(
    { mode: "local_and_push", url: "https://hooks.example.com/rb", secret: "s3cret-value-123", secretEnv: "X" } as never,
    {
      decisionId: "11111111-2222-3333-4444-555555555555",
      artifact: { sql: "-- sql", rowCount: 1, scope: "strict" } as never,
      capturedAt: "2026-12-21T00:00:00.000Z",
      expiresAt: "2026-12-28T00:00:00.000Z",
      dialect: "postgres",
      operation: "update",
      table: "public.t",
    } as never,
    { fetch: redirecting },
  );
  assert.equal(seen[0].redirect, "manual");
  assert.equal(result.ok, false, "a 307 is not an acknowledgement");
});

test("L12: webhook signatures expire and cannot be replayed", () => {
  const body = JSON.stringify({ decision_id: "x" });
  const now = Date.parse("2026-12-21T12:00:00Z");
  const ts = String(Math.floor(now / 1000));
  const signature = `sha256=${signRollbackWebhook("secret-value", ts, body)}`;
  assert.equal(verifyRollbackWebhook("secret-value", ts, body, signature, { now }), true);
  assert.equal(verifyRollbackWebhook("secret-value", ts, body, signature, { now: now + 4 * 60_000 }), true);
  assert.equal(verifyRollbackWebhook("secret-value", ts, body, signature, { now: now + 6 * 60_000 }), false, "older than the window");
  assert.equal(verifyRollbackWebhook("secret-value", ts, body, signature, { now: now - 6 * 60_000 }), false, "from the future");
  assert.equal(verifyRollbackWebhook("secret-value", "not-a-number", body, signature, { now }), false);
  const replay = new WebhookReplayGuard();
  const options = { now, idempotencyKey: "rollback.captured:abc", replay };
  assert.equal(verifyRollbackWebhook("secret-value", ts, body, signature, options), true);
  assert.equal(verifyRollbackWebhook("secret-value", ts, body, signature, options), false, "same idempotency key twice");
});

test("L3: metadata addresses cannot hide behind IPv4-compatible, NAT64 or provider-specific forms", () => {
  const strict = { allowPrivate: false, allowMetadata: false };
  const lenient = { allowPrivate: true, allowMetadata: false };
  for (const address of ["::169.254.169.254", "64:ff9b::169.254.169.254", "100.100.100.200", "168.63.129.16", "192.0.0.192"]) {
    assert.equal(isAddressAllowed(address, lenient), false, `${address} is blocked even for private databases`);
    assert.equal(isBlockedAddress(address), true, `${address} is blocked for public mode`);
    assert.equal(isAddressAllowed(address, strict), false);
  }
  assert.equal(isAddressAllowed("::1", lenient), true, "loopback still works for local databases");
  assert.equal(isAddressAllowed("10.0.0.5", lenient), true);
  assert.equal(isAddressAllowed("169.254.169.254", { allowPrivate: true, allowMetadata: true }), true, "explicit opt-in still works");
});

test("L2: a malformed version-check URL never throws and the printed version is sanitised", async () => {
  const home = mkdtempSync(path.join(tmpdir(), "claix-vc-"));
  assert.doesNotThrow(() => maybeVersionCheck("serve", { env: { CLAIX_VERSION_CHECK_URL: "not a url" } as never, home, fetchImpl: (() => { throw new Error("must not fetch"); }) as never }));

  const written: string[] = [];
  const realWrite = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string) => { written.push(String(chunk)); return true; }) as never;
  try {
    await new Promise<void>((resolve) => {
      maybeVersionCheck("serve", {
        env: {} as never,
        home,
        fetchImpl: (async () => {
          setTimeout(resolve, 20);
          return new Response(JSON.stringify({ latest: "9.9.9\u001b[2J\u001b]0;pwned\u0007" }), { status: 200 });
        }) as never,
      });
    });
    await new Promise((resolve) => setTimeout(resolve, 30));
  } finally {
    process.stderr.write = realWrite as never;
  }
  assert.ok(!written.join("").includes("\u001b"), "no terminal control characters from the endpoint");
});

test("H12: a provider error body never reaches the message callers see", async () => {
  const error = new LlmError("Anthropic answered 401.", 401, "invalid x-api-key sk-ant-SECRET and your prompt was: SELECT secret FROM users");
  assert.ok(!error.message.includes("SECRET"));
  assert.ok(!error.message.includes("prompt"));
  assert.match(error.detail ?? "", /SECRET/, "the raw text is kept for the server log");
});

test("H12: a failing check answers with a fixed message, not the database's error text", async () => {
  // A file with a valid SQLite header and garbage after it: every query fails with the engine's own text.
  const dir = mkdtempSync(path.join(tmpdir(), "claix-h12-"));
  const file = path.join(dir, "broken.sqlite");
  const bytes = Buffer.alloc(4096, 0x41);
  Buffer.from("SQLite format 3\0").copy(bytes, 0);
  writeFileSync(file, bytes);
  const { call, ctx } = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file });
  const warned: string[] = [];
  ctx.log.warn = (event, fields) => void warned.push(`${event} ${JSON.stringify(fields)}`);
  const res = await call("POST", "/check-sql", { sql: "delete from orders where id = 1" });
  assert.equal(res.body.allowed, false);
  assert.equal(res.body.code, "check_failed");
  assert.ok(!/malformed|not a database|disk image|file is/i.test(res.body.reason), `raw database text leaked: ${res.body.reason}`);
  assert.ok(warned.some((line) => line.startsWith("guard.check_failed") && line.includes(res.body.decision_id)), "the detail is logged under the decision id");
});

test("status tells the operator whether admin endpoints and persistence are on", async () => {
  const { call } = testApp();
  const res = await call("GET", "/status");
  assert.deepEqual(res.body.admin, { enabled: true, approvals_persistent: true });
  const off = await testApp({ CLAIX_ADMIN_KEY: undefined }, QUICKSTART).call("GET", "/status");
  assert.equal(off.body.admin.enabled, false);
});
