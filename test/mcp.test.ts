import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { API_KEY, QUICKSTART, testApp } from "./helpers.ts";

const { app } = testApp();

async function rpc(body: unknown, init: { key?: string | null; method?: string; raw?: string } = {}) {
  const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json, text/event-stream" };
  if (init.key !== null) headers.authorization = `Bearer ${init.key ?? API_KEY}`;
  const res = await app.request("/mcp", { method: init.method ?? "POST", headers, body: init.method === "GET" ? undefined : init.raw ?? JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
}

test("mcp: initialize negotiates a protocol version and names the server", async () => {
  const known = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
  assert.equal(known.status, 200);
  assert.equal(known.body.result.protocolVersion, "2025-06-18");
  assert.equal(known.body.result.serverInfo.name, "claix-core");
  assert.ok(known.body.result.capabilities.tools);
  const future = await rpc({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2099-01-01" } });
  assert.equal(future.body.result.protocolVersion, "2025-11-25");
});

test("mcp: tools/list exposes both tools with agents and their fixed routes", async () => {
  const { body } = await rpc({ jsonrpc: "2.0", id: "a", method: "tools/list" });
  const names = body.result.tools.map((tool: any) => tool.name);
  assert.deepEqual(names, ["claix_retrieve_ask", "claix_guard_check", "claix_preview_write", "claix_verify_task_rollback", "claix_apply_task_rollback", "claix_verify_rollback", "claix_apply_rollback"]);
  for (const name of names) assert.match(name, /^[a-zA-Z0-9_-]{1,64}$/, "valid for every model provider");
  const retrieve = body.result.tools[0];
  assert.deepEqual(retrieve.inputSchema.properties.agent.enum.sort(), ["acme-portal", "shop"]);
  assert.match(retrieve.description, /order-status\(order_id\)/);
  assert.match(retrieve.description, /untrusted stored data/);
});

test("mcp: tool errors come back as tool results, protocol errors as JSON-RPC errors", async () => {
  const noDb = await rpc({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "claix_retrieve_ask", arguments: { agent: "shop", route: "order-status", variables: { order_id: 3 } } } });
  assert.equal(noDb.body.result.isError, true);
  assert.equal(noDb.body.result.structuredContent.error, "database_not_configured");

  const unknownAgent = await rpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "claix_retrieve_ask", arguments: { agent: "nobody", question: "hi" } } });
  assert.equal(unknownAgent.body.result.isError, true);

  const noSql = await rpc({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "claix_guard_check", arguments: {} } });
  assert.equal(noSql.body.result.isError, true);

  assert.equal((await rpc({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "drop_db" } })).body.error.code, -32602);
  assert.equal((await rpc({ jsonrpc: "2.0", id: 7, method: "resources/list" })).body.error.code, -32601);
  assert.equal((await rpc({ id: 8, method: "ping" })).body.error.code, -32600);
  assert.equal((await rpc(null, { raw: "{not json" })).body.error.code, -32700);
});

test("mcp: a cold start with no database and no config still lists tools", async () => {
  const child = spawn(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve(import.meta.dirname, "../src/cli.ts"), "mcp"], {
    cwd: mkdtempSync(path.join(tmpdir(), "claix-cold-")),
    env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, DATABASE_URL: "" },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
  child.stdin.end([
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "claix_guard_check", arguments: { sql: "delete from orders" } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "claix_retrieve_ask", arguments: { agent: "shop", question: "status" } } }),
  ].join("\n") + "\n");
  const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
  assert.equal(code, 0);
  const lines = out.trim().split("\n").map((line) => JSON.parse(line));
  assert.equal(lines[0].result.serverInfo.name, "claix-core");
  assert.deepEqual(lines[1].result.tools.map((tool: { name: string }) => tool.name), ["claix_retrieve_ask", "claix_guard_check", "claix_preview_write", "claix_verify_task_rollback", "claix_apply_task_rollback", "claix_verify_rollback", "claix_apply_rollback"]);
  assert.equal(lines[2].result.isError, false);
  assert.equal(lines[2].result.structuredContent.allowed, false);
  assert.equal(lines[3].result.isError, true);
  assert.equal(lines[3].result.structuredContent.error, "agent_not_found");
});

test("mcp: `claix mcp` speaks the same protocol over stdio and keeps stdout clean", async () => {
  const child = spawn(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve(import.meta.dirname, "../src/cli.ts"), "mcp"], {
    cwd: mkdtempSync(path.join(tmpdir(), "claix-stdio-")),
    env: { PATH: process.env.PATH, SYSTEMROOT: process.env.SYSTEMROOT, CLAIX_CONFIG_DIR: QUICKSTART, CLAIX_DATA_DIR: mkdtempSync(path.join(tmpdir(), "claix-stdio-data-")) },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } })}\n`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  child.stdin.write("{oops\n");
  child.stdin.end(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
  const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
  assert.equal(code, 0);
  const lines = out.trim().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(lines.map((line) => line.id), [1, null, 2], "every stdout line is a JSON-RPC response");
  assert.equal(lines[1].error.code, -32700);
  assert.equal(lines[2].result.tools.length, 7);
});

test("mcp: notifications get 202, batches are answered, GET is refused, the key is required", async () => {
  const note = await rpc({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(note.status, 202);
  assert.equal(note.body, null);

  const batch = await rpc([{ jsonrpc: "2.0", id: 1, method: "ping" }, { jsonrpc: "2.0", method: "notifications/initialized" }, { jsonrpc: "2.0", id: 2, method: "ping" }]);
  assert.deepEqual(batch.body.map((item: any) => item.id), [1, 2]);

  const get = await rpc(null, { method: "GET" });
  assert.equal(get.status, 405);
  assert.equal(get.headers.get("allow"), "POST");

  assert.equal((await rpc({ jsonrpc: "2.0", id: 1, method: "ping" }, { key: null })).status, 401);
});
