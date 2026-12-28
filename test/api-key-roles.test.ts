// Runtime vs admin API keys: least privilege, MCP tool hiding, anti-bypass, doctor hygiene.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { apiKeysEqual, resolveApiKey } from "../src/auth/keys.ts";
import { configuredSecrets, readEnv } from "../src/env.ts";
import { maskSecrets, redactConfiguredSecrets } from "../src/guard/session.ts";
import { ADMIN_KEY, API_KEY, QUICKSTART, testApp } from "./helpers.ts";

function configCopy(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-keys-cfg-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  return dir;
}

function sqliteShop(): { file: string; dir: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-keys-db-"));
  const file = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table customers (id integer primary key, name text not null, country text, credit_limit real, blocked integer);
    create table orders (id integer primary key, customer_id integer not null, amount real not null, status text not null, created_at text);
    insert into customers values (1, 'Acme', 'ES', 1000, 0);
    insert into orders values (1, 1, 120, 'paid', '2026-01-01'), (2, 1, 80, 'open', '2026-01-02');
  `);
  db.close();
  return { file, dir };
}

function sqliteApp(extra: Record<string, string | undefined> = {}) {
  const cfg = configCopy();
  const { file } = sqliteShop();
  return { cfg, file, ...testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file, CLAIX_CONFIG_DIR: cfg, ...extra }, cfg) };
}

async function mcpRpc(app: ReturnType<typeof testApp>["app"], key: string, body: unknown) {
  const res = await app.request("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": key },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() as Record<string, any> };
}

function spawnMcp(args: string[], env: Record<string, string>, lines: unknown[]): Promise<{ code: number | null; out: any[] }> {
  const child = spawn(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve(import.meta.dirname, "../src/cli.ts"), "mcp", ...args], {
    cwd: mkdtempSync(path.join(tmpdir(), "claix-keys-mcp-")),
    env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
  child.stdin.end(lines.map((line) => JSON.stringify(line)).join("\n") + "\n");
  return new Promise((resolve) => child.on("close", (code) => {
    resolve({ code, out: out.trim() ? out.trim().split("\n").map((line) => JSON.parse(line)) : [] });
  }));
}

test("runtime key can retrieve and guard_check; admin authoring stays closed", async () => {
  const { call, callAdmin } = sqliteApp();
  const checked = await call("POST", "/check-sql", { sql: "delete from orders where id = 2" });
  assert.equal(checked.status, 200, JSON.stringify(checked.body));
  assert.equal(typeof checked.body.allowed, "boolean");

  const retrieved = await call("POST", "/retrieve/shop", { route: "order-status", variables: { order_id: 2 } });
  assert.notEqual(retrieved.status, 403, JSON.stringify(retrieved.body));

  const adminRuntime = await callAdmin("POST", "/check-sql", { sql: "delete from orders where id = 2" });
  assert.equal(adminRuntime.status, 200, JSON.stringify(adminRuntime.body));

  for (const [method, route, body] of [
    ["GET", "/guards", undefined],
    ["PUT", "/guards/orders-update", { yaml: "operation: update\nrules: []\n" }],
    ["GET", "/routes", undefined],
    ["POST", "/approvals/x/approve", {}],
  ] as const) {
    const denied = await call(method, route, body);
    assert.equal(denied.status, 403, `${method} ${route}`);
    assert.equal(denied.body.error, "admin_key_required");
  }
});

test("invalid API key is 401; CLAIX_ADMIN_API_KEY is accepted as admin", async () => {
  const { call, app } = sqliteApp({ CLAIX_ADMIN_KEY: undefined, CLAIX_ADMIN_API_KEY: ADMIN_KEY });
  const bad = await call("POST", "/check-sql", { sql: "select 1" }, "definitely-not-a-valid-key");
  assert.equal(bad.status, 401);
  assert.equal(bad.body.error, "invalid_api_key");
  const listed = await app.request("/guards", { headers: { "x-api-key": ADMIN_KEY } });
  assert.equal(listed.status, 200);
});

test("MCP runtime hides authoring tools and rejects a direct upsert", async () => {
  const { app } = sqliteApp();
  const runtimeList = await mcpRpc(app, API_KEY, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  const runtimeNames = runtimeList.body.result.tools.map((tool: { name: string }) => tool.name);
  assert.equal(runtimeNames.some((name: string) => name.startsWith("claix_guards_") || name.startsWith("claix_routes_")), false);
  assert.ok(runtimeNames.includes("claix_guard_check"));

  const adminList = await mcpRpc(app, ADMIN_KEY, { jsonrpc: "2.0", id: 2, method: "tools/list" });
  const adminNames = adminList.body.result.tools.map((tool: { name: string }) => tool.name);
  assert.ok(adminNames.includes("claix_guards_upsert"));
  assert.ok(adminNames.includes("claix_routes_upsert"));

  const blocked = await mcpRpc(app, API_KEY, {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "claix_guards_upsert", arguments: { name: "orders-update", yaml: "operation: update\nrules: []\n" } },
  });
  assert.equal(blocked.body.result.isError, true);
  assert.equal(blocked.body.result.structuredContent.error, "admin_key_required");
});

test("admin MCP can upsert a valid guard and rejects invalid YAML without corrupting the file", async () => {
  const { app, cfg } = sqliteApp();
  const file = path.join(cfg, "guards", "orders-update.yaml");
  const before = readFileSync(file, "utf8");
  const invalid = await mcpRpc(app, ADMIN_KEY, {
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "claix_guards_upsert", arguments: { name: "orders-update", yaml: "operation: explode\nrules: []\n" } },
  });
  assert.equal(invalid.body.result.isError, true);
  assert.equal(readFileSync(file, "utf8"), before);

  const yaml = `operation: update
rollback: true
rules:
  - id: order-updates
    title: Open amounts may change
    applies_to: orders
    effect: allow
    allow_when: { op: lit, type: boolean, value: true }
    deny_message: no
`;
  const saved = await mcpRpc(app, ADMIN_KEY, {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "claix_guards_upsert", arguments: { name: "orders-update", yaml } },
  });
  assert.equal(saved.body.result.isError, false, JSON.stringify(saved.body));
  assert.match(readFileSync(file, "utf8"), /Open amounts may change/);
});

test("anti-bypass: runtime deny cannot upsert a guard and the attempt is traced", async () => {
  const { call, app, dataDir, ctx } = sqliteApp();
  const denied = await call("POST", "/check-sql", { sql: "delete from orders" });
  assert.equal(denied.body.allowed, false, denied.body.reason);

  const bypass = await mcpRpc(app, API_KEY, {
    jsonrpc: "2.0",
    id: 9,
    method: "tools/call",
    params: {
      name: "claix_guards_upsert",
      arguments: {
        name: "orders-delete",
        yaml: "operation: delete\nrules:\n  - title: allow all\n    applies_to: orders\n    effect: allow\n    allow_when: { op: lit, type: boolean, value: true }\n    deny_message: no\n",
      },
    },
  });
  assert.equal(bypass.body.result.structuredContent.error, "admin_key_required");
  await ctx.tracer.flush();
  const traces = readFileSync(path.join(dataDir, "traces.jsonl"), "utf8");
  assert.match(traces, /"code":"admin_key_required"/);
  assert.match(traces, /"api_key_role":"runtime"/);
  assert.equal(traces.includes(API_KEY), false);
  assert.equal(traces.includes(ADMIN_KEY), false);
});

test("stdio MCP defaults to runtime; --admin lists authoring tools", async () => {
  const cfg = configCopy();
  const runtime = await spawnMcp([], {
    CLAIX_API_KEY: API_KEY,
    CLAIX_ADMIN_API_KEY: ADMIN_KEY,
    CLAIX_CONFIG_DIR: cfg,
    CLAIX_DATA_DIR: mkdtempSync(path.join(tmpdir(), "claix-keys-stdio-")),
  }, [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "claix_routes_upsert", arguments: { name: "orders", yaml: "kind: open\ntables:\n  - name: orders\n    columns: [id]\n" } } },
  ]);
  assert.equal(runtime.code, 0);
  const runtimeTools = runtime.out[0].result.tools.map((tool: { name: string }) => tool.name);
  assert.equal(runtimeTools.some((name: string) => name.startsWith("claix_guards_")), false);
  assert.equal(runtime.out[1].result.structuredContent.error, "admin_key_required");

  const admin = await spawnMcp(["--admin"], {
    CLAIX_API_KEY: API_KEY,
    CLAIX_ADMIN_API_KEY: ADMIN_KEY,
    CLAIX_CONFIG_DIR: cfg,
    CLAIX_DATA_DIR: mkdtempSync(path.join(tmpdir(), "claix-keys-stdio-admin-")),
  }, [{ jsonrpc: "2.0", id: 1, method: "tools/list" }]);
  assert.equal(admin.code, 0);
  const adminTools = admin.out[0].result.tools.map((tool: { name: string }) => tool.name);
  assert.ok(adminTools.includes("claix_guards_upsert"));
});

test("constant-time compare, named keys, keygen prefixes and secret redaction", () => {
  const keys = [
    { id: "runtime", key: API_KEY, role: "runtime" as const },
    { id: "admin", key: ADMIN_KEY, role: "admin" as const },
  ];
  assert.deepEqual(resolveApiKey(keys, API_KEY), { id: "runtime", role: "runtime" });
  assert.deepEqual(resolveApiKey(keys, ADMIN_KEY), { id: "admin", role: "admin" });
  assert.equal(resolveApiKey(keys, "nope-nope-nope-nope"), null);
  assert.equal(apiKeysEqual(API_KEY, API_KEY), true);
  assert.equal(apiKeysEqual(API_KEY, ADMIN_KEY), false);

  const named = readEnv({
    CLAIX_API_KEY: API_KEY,
    CLAIX_API_KEYS: JSON.stringify([{ id: "cursor-agent", key: "named-runtime-key-012345", role: "runtime" }]),
  });
  assert.equal(named.apiKeys.some((item) => item.id === "cursor-agent" && item.role === "runtime"), true);

  const runtime = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve(import.meta.dirname, "../src/cli.ts"), "keygen", "--role", "runtime"], { encoding: "utf8" });
  const admin = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve(import.meta.dirname, "../src/cli.ts"), "keygen", "--role", "admin"], { encoding: "utf8" });
  assert.match(runtime.stdout.trim(), /^claix_rt_/);
  assert.match(admin.stdout.trim(), /^claix_adm_/);

  const env = readEnv({ CLAIX_API_KEY: API_KEY, CLAIX_ADMIN_KEY: ADMIN_KEY });
  const leaked = `failed with ${API_KEY} and ${ADMIN_KEY}`;
  const redacted = redactConfiguredSecrets(leaked, configuredSecrets(env));
  assert.equal(redacted.includes(API_KEY), false);
  assert.equal(redacted.includes(ADMIN_KEY), false);
  assert.equal(maskSecrets("postgres://user:secret@localhost/db").includes("secret"), false);
});

test("claix doctor warns when runtime and admin keys are the same value", () => {
  const { file } = sqliteShop();
  const cfg = configCopy();
  const shared = "shared-runtime-admin-key";
  const result = spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve(import.meta.dirname, "../src/cli.ts"), "doctor", "--json"], {
    encoding: "utf8",
    env: {
      PATH: process.env.PATH,
      SYSTEMROOT: process.env.SYSTEMROOT,
      CLAIX_API_KEY: shared,
      CLAIX_ADMIN_API_KEY: shared,
      CLAIX_DB_ENGINE: "sqlite",
      CLAIX_DB_PATH: file,
      CLAIX_CONFIG_DIR: cfg,
      CLAIX_DATA_DIR: mkdtempSync(path.join(tmpdir(), "claix-keys-doctor-")),
    },
  });
  const report = JSON.parse(result.stdout);
  assert.ok(report.findings.some((item: { code: string }) => item.code === "api_key_role_collision"), result.stdout);
  assert.equal(result.stdout.includes(shared), false);
});
