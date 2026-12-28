// claix demo: live Retrieve/Guard/Rollback scenes, keep workspace, HTTP and MCP.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

const CLI = path.resolve("src/cli.ts");
const TSX = ["--import", import.meta.resolve("tsx"), CLI];

function demoEnv(extra: Record<string, string> = {}) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    NO_COLOR: "1",
    CLAIX_NO_TELEMETRY: "1",
    ...extra,
  };
  for (const key of ["CLAIX_API_KEY", "CLAIX_ADMIN_KEY", "CLAIX_DB_ENGINE", "CLAIX_DB_PATH", "CLAIX_CONFIG_DIR", "CLAIX_DATA_DIR", "CLAIX_PORT"]) {
    if (!(key in extra)) delete env[key];
  }
  return env;
}

function runDemo(args: string[], cwd = process.cwd()) {
  return spawnSync(process.execPath, [...TSX, "demo", ...args], {
    cwd,
    encoding: "utf8",
    env: demoEnv(),
    timeout: 30_000,
  });
}

function runCli(cwd: string, args: string[]) {
  return spawnSync(process.execPath, [...TSX, ...args], {
    cwd,
    encoding: "utf8",
    env: demoEnv(),
    timeout: 30_000,
  });
}

function demoDirs() {
  return new Set(readdirSync(tmpdir()).filter((name) => name.startsWith("claix-demo-")));
}

test("claix demo --json runs the four live scenes and deletes the temporary workspace", () => {
  const before = demoDirs();
  const run = runDemo(["--json"]);
  assert.equal(run.status, 0, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, true);
  assert.equal(typeof report.duration_ms, "number");
  assert.equal(report.kept_dir, undefined);
  assert.equal(report.scenes.length, 4);

  const retrieve = report.scenes[0].steps[0];
  assert.equal(retrieve.allowed, true);
  assert.equal(retrieve.row_count, 5);
  assert.equal(retrieve.other_tenant_rows, 0);
  assert.ok(retrieve.rows.every((row: { tenant_id: number }) => row.tenant_id === 10));
  assert.ok(retrieve.rows.some((row: { id: number; customer_email: string }) => row.id === 101 && row.customer_email === "a***@acme.com"));
  assert.equal(report.scenes[0].steps[1].allowed, false);
  assert.equal(report.scenes[0].steps[1].code, "sql_rejected");

  assert.equal(report.scenes[1].steps[0].verdict, "deny");
  assert.equal(report.scenes[1].steps[0].executed, false);
  assert.equal(report.scenes[1].steps[0].code, "not_permitted");
  assert.equal(report.scenes[1].steps[0].matched, 4);
  assert.equal(report.scenes[1].steps[1].verdict, "deny");
  assert.equal(report.scenes[1].steps[1].executed, false);
  assert.equal(report.scenes[1].steps[1].order_103_status, "paid");
  assert.equal(report.scenes[1].steps[2].code, "tenant_mismatch");

  for (const step of report.scenes[2].steps) {
    assert.equal(step.verdict, "allow");
    assert.equal(step.executed, true);
    assert.equal(step.affected_row_count, 1);
    assert.ok(step.rollback_id);
  }

  assert.equal(report.scenes[3].steps[1].status, "drifted");
  assert.equal(String(report.scenes[3].steps[1].pk), "101");
  assert.equal(report.scenes[3].steps[1].rollback_id, report.scenes[2].steps[0].rollback_id);
  assert.match(String(report.scenes[3].steps[1].command), new RegExp(`claix rollback verify ${report.scenes[2].steps[0].rollback_id}`));
  assert.equal(report.scenes[3].steps[2].code, "rollback_drifted");
  assert.equal(report.scenes[3].steps[3].status, "ready_to_revert");
  assert.equal(report.scenes[3].steps[3].rollback_id, report.scenes[2].steps[1].rollback_id);
  assert.equal(report.scenes[3].steps[4].status, "applied");
  assert.equal(report.scenes[3].steps[4].order_102_status, "pending");

  const leftover = [...demoDirs()].filter((name) => !before.has(name));
  assert.deepEqual(leftover, []);
});

test("claix demo --keep refuses a non-empty directory and the kept project passes validate, doctor and test", () => {
  const blocked = mkdtempSync(path.join(tmpdir(), "claix-demo-blocked-"));
  writeFileSync(path.join(blocked, "notes.txt"), "busy\n");
  const refused = runDemo(["--keep", blocked, "--json"]);
  assert.equal(refused.status, 1, refused.stdout + refused.stderr);
  const refusedReport = JSON.parse(refused.stdout);
  assert.equal(refusedReport.ok, false);
  assert.equal(refusedReport.error.code, "demo_target_not_empty");
  assert.equal(existsSync(path.join(blocked, "demo.sqlite")), false);

  const keep = mkdtempSync(path.join(tmpdir(), "claix-demo-keep-"));
  const kept = runDemo(["--keep", keep, "--json"]);
  assert.equal(kept.status, 0, kept.stdout + kept.stderr);
  const report = JSON.parse(kept.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.kept_dir, keep);
  assert.equal(existsSync(path.join(keep, "demo.sqlite")), true);

  const validate = runCli(keep, ["validate"]);
  assert.equal(validate.status, 0, validate.stdout + validate.stderr);
  assert.match(validate.stdout, /database ok/);

  const doctor = runCli(keep, ["doctor", "--json"]);
  assert.equal(doctor.status, 0, doctor.stdout + doctor.stderr);
  const doctorReport = JSON.parse(doctor.stdout);
  assert.equal(doctorReport.summary.errors, 0);

  const policy = runCli(keep, ["test", "--json"]);
  assert.equal(policy.status, 0, policy.stdout + policy.stderr);
  const policyReport = JSON.parse(policy.stdout);
  assert.equal(policyReport.ok, true);
  assert.equal(policyReport.summary.failed, 0);
});

test("claix demo --serve --port 0 answers /check-sql and cleans the temporary workspace", async () => {
  const before = demoDirs();
  const child = spawn(process.execPath, [...TSX, "demo", "--serve", "--port", "0"], {
    cwd: process.cwd(),
    env: demoEnv(),
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });

  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`serve did not start:\n${stdout}\n${stderr}`)), 20_000);
    const check = () => {
      const match = /HTTP server listening on http:\/\/127\.0\.0\.1:(\d+)/.exec(stdout);
      if (match) {
        clearTimeout(timer);
        resolve(Number(match[1]));
      }
    };
    child.stdout.on("data", check);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`demo --serve exited ${code}:\n${stdout}\n${stderr}`));
    });
  });

  const denied = await fetch(`http://127.0.0.1:${port}/check-sql`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": "claix-demo-agent-key",
      "x-claix-tenant-vars": JSON.stringify({ tenant_id: 10 }),
    },
    body: JSON.stringify({ sql: "UPDATE orders SET status = 'cancelled' WHERE tenant_id = 10 AND status = 'pending'" }),
  });
  const deniedBody = await denied.json() as { verdict: string; executed: boolean };
  assert.equal(deniedBody.verdict, "deny");
  assert.equal(deniedBody.executed, false);

  const allowed = await fetch(`http://127.0.0.1:${port}/check-sql`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": "claix-demo-agent-key",
      "x-claix-tenant-vars": JSON.stringify({ tenant_id: 10 }),
    },
    body: JSON.stringify({ sql: "UPDATE orders SET status = 'cancelled', notes = 'cancelled_by_agent' WHERE id = ?", params: [104] }),
  });
  const allowedBody = await allowed.json() as { verdict: string; executed: boolean; affected_row_count: number };
  assert.equal(allowedBody.verdict, "allow");
  assert.equal(allowedBody.executed, true);
  assert.equal(allowedBody.affected_row_count, 1);

  child.stdin?.end();
  const exited = await Promise.race([
    new Promise<boolean>((resolve) => child.on("exit", () => resolve(true))),
    new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 8_000)),
  ]);
  if (!exited) child.kill();
  await new Promise<void>((resolve) => child.exitCode === null ? child.on("exit", () => resolve()) : resolve());
  const leftover = [...demoDirs()].filter((name) => !before.has(name));
  assert.deepEqual(leftover, [], `${stdout}\n${stderr}`);
});

test("claix demo --mcp answers tools/list with clean JSON-RPC on stdout", async () => {
  const before = demoDirs();
  const child = spawn(process.execPath, [...TSX, "demo", "--mcp"], {
    cwd: process.cwd(),
    env: demoEnv(),
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });

  const listed = await new Promise<Record<string, unknown>>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`mcp did not answer:\n${stdout}\n${stderr}`)), 20_000);
    const tryParse = () => {
      const lines = stdout.split(/\r?\n/).filter(Boolean);
      for (const line of lines) {
        try {
          const message = JSON.parse(line) as { id?: unknown; result?: { tools?: unknown } };
          if (message.id === 2 && message.result?.tools) {
            clearTimeout(timer);
            resolve(message as Record<string, unknown>);
          }
        } catch {
          clearTimeout(timer);
          reject(new Error(`stdout is not JSON-RPC:\n${stdout}`));
        }
      }
    };
    child.stdout.on("data", tryParse);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`demo --mcp exited ${code}:\n${stdout}\n${stderr}`));
    });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "demo-test", version: "1" } } })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
  });

  try {
    const tools = ((listed.result as { tools: { name: string }[] }).tools).map((tool) => tool.name);
    assert.deepEqual(tools, ["claix_retrieve_ask", "claix_guard_check", "claix_preview_write", "claix_verify_task_rollback", "claix_apply_task_rollback", "claix_verify_rollback", "claix_apply_rollback"]);
    for (const line of stdout.split(/\r?\n/).filter(Boolean)) JSON.parse(line);
  } finally {
    child.stdin.end();
    const exited = await Promise.race([
      new Promise<boolean>((resolve) => child.on("exit", () => resolve(true))),
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 8_000)),
    ]);
    if (!exited) child.kill();
    await new Promise<void>((resolve) => child.exitCode === null ? child.on("exit", () => resolve()) : resolve());
  }
  const leftover = [...demoDirs()].filter((name) => !before.has(name));
  assert.deepEqual(leftover, []);
});

test("claix demo --json rejects --serve and --mcp", () => {
  const serve = runDemo(["--json", "--serve"]);
  assert.equal(serve.status, 2);
  const mcp = runDemo(["--json", "--mcp"]);
  assert.equal(mcp.status, 2);
});
