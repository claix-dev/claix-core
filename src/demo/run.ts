// Live demo scenes. Every verdict comes from the real Retrieve, Guard and Rollback
// engines. Nothing here is a canned string or a timed fake.
import { createServer } from "node:net";
import { DatabaseSync } from "node:sqlite";
import { loadConfig, defaultSchemaFor } from "../config/index.ts";
import { createContext, createLogger, type CoreContext } from "../context.ts";
import { readEnv } from "../env.ts";
import { checkSql, type CheckResponse } from "../guard/handler.ts";
import { applyRollback } from "../guard/rollback/apply.ts";
import { closeRollbackStores, findRollback, resolveRollbackRoot } from "../guard/rollback/store.ts";
import { verifyRollbackPlan } from "../guard/rollback/verify.ts";
import { withGuardSession } from "../guard/session.ts";
import { enforceScope, routeAllowed } from "../retrieve/answer.ts";
import { runSelect } from "../retrieve/run.ts";
import { parseTenantVarsValue, resolveRuntimeScope } from "../retrieve/scope-resolve.ts";
import { validateSqliteRetrieveSql } from "../retrieve/sql-guard-sqlite.ts";
import { maybeVersionCheck } from "../telemetry/version-check.ts";
import { Tracer } from "../trace.ts";
import { VERSION } from "../version.ts";
import {
  applyDemoEnv,
  createDemoWorkspace,
  DEMO_AGENT,
  DEMO_TENANT,
  DemoTargetError,
  removeDemoDir,
  type DemoWorkspace,
} from "./workspace.ts";

export type DemoOptions = {
  keep?: string;
  force: boolean;
  serve: boolean;
  port?: number;
  mcp: boolean;
  json: boolean;
};

export type DemoScene = {
  id: string;
  title: string;
  steps: Record<string, unknown>[];
};

export type DemoReport = {
  ok: boolean;
  duration_ms: number;
  kept_dir?: string;
  scenes: DemoScene[];
  error?: { code: string; message: string };
};

const TENANT_CALL = { vars: DEMO_TENANT, varsPresent: true };

function colorEnabled() {
  return Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
}

function paint(code: string, text: string) {
  return colorEnabled() ? `\u001b[${code}m${text}\u001b[0m` : text;
}

function ms(started: number) {
  return Date.now() - started;
}

function writeHuman(line: string, stream: NodeJS.WriteStream = process.stdout) {
  stream.write(`${line}\n`);
}

async function freePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close((error) => error ? reject(error) : resolve(port));
    });
    server.on("error", reject);
  });
}

function bootContext(): CoreContext {
  const env = readEnv();
  const config = loadConfig(env.configDir, defaultSchemaFor(env.db));
  const log = createLogger(env.logLevel, () => undefined);
  const tracer = new Tracer(env.dataDir, env.traces, () => undefined);
  return createContext(env, config, tracer, log);
}

type RetrieveOutcome = {
  allowed: boolean;
  code: string | null;
  reason: string | null;
  row_count: number;
  rows: Record<string, unknown>[];
  other_tenant_rows: number;
  duration_ms: number;
};

async function retrieveSql(ctx: CoreContext, sql: string): Promise<RetrieveOutcome> {
  const started = Date.now();
  const agent = ctx.config.agents.find((item) => item.name === DEMO_AGENT);
  if (!agent) throw new Error(`Demo agent "${DEMO_AGENT}" is missing.`);
  const route = agent.routes.find((item) => item.name === "orders");
  if (!route) throw new Error("Demo route \"orders\" is missing.");
  const scope = resolveRuntimeScope(agent, undefined, parseTenantVarsValue(DEMO_TENANT, true));
  if (scope === "tenant_not_allowed" || scope === "missing_tenant" || scope === "missing_var" || scope === "invalid") {
    return { allowed: false, code: String(scope), reason: "Tenant scope could not be resolved.", row_count: 0, rows: [], other_tenant_rows: 0, duration_ms: ms(started) };
  }
  const scopedAgent = { ...agent, scope };
  if (!routeAllowed(route, scopedAgent, "sqlite", ctx.config.defaultSchema)) {
    return { allowed: false, code: "route_out_of_scope", reason: "Route is outside the agent scope.", row_count: 0, rows: [], other_tenant_rows: 0, duration_ms: ms(started) };
  }
  const checked = validateSqliteRetrieveSql(sql, {
    label: route.name,
    tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
  });
  if (!checked.ok) {
    return { allowed: false, code: "sql_rejected", reason: checked.reason, row_count: 0, rows: [], other_tenant_rows: 0, duration_ms: ms(started) };
  }
  const scoped = enforceScope(checked.sql, scopedAgent, "sqlite", ctx.config.defaultSchema, route);
  if (!scoped.ok) {
    return { allowed: false, code: "scope_failed", reason: scoped.reason, row_count: 0, rows: [], other_tenant_rows: 0, duration_ms: ms(started) };
  }
  if (!ctx.target) throw new Error("Demo database is not configured.");
  const result = await runSelect(ctx.target, scoped.sql);
  const other = result.rows.filter((row) => Number(row.tenant_id) !== 10).length;
  return {
    allowed: true,
    code: null,
    reason: null,
    row_count: result.rows.length,
    rows: result.rows,
    other_tenant_rows: other,
    duration_ms: ms(started),
  };
}

async function guardSql(ctx: CoreContext, sql: string, params: unknown[] = []): Promise<CheckResponse & { duration_ms: number }> {
  const started = Date.now();
  const result = await checkSql(ctx, { sql, params, decisionId: null }, { tenant: TENANT_CALL, actorId: "demo-agent" });
  return { ...result, duration_ms: ms(started) };
}

function readOrder(dbPath: string, id: number): Record<string, unknown> | undefined {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    return db.prepare("SELECT id, tenant_id, status, amount, notes FROM orders WHERE id = ?").get(id) as Record<string, unknown> | undefined;
  } finally {
    db.close();
  }
}

function humanDrift(dbPath: string) {
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("UPDATE orders SET notes = 'manual_vip_override' WHERE id = 101");
  } finally {
    db.close();
  }
}

async function verifyRollback(ctx: CoreContext, id: string) {
  const started = Date.now();
  if (!ctx.target) throw new Error("Demo database is not configured.");
  const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
  const record = findRollback(root, id);
  if (!record?.probes) throw new Error(`Rollback "${id}" has no probes.`);
  const result = await withGuardSession(ctx.target, (session) => verifyRollbackPlan(session, record.probes!));
  return { ...result, duration_ms: ms(started), record };
}

function verdictLabel(step: Record<string, unknown>): string {
  if (step.actor === "support_engineer") return "[OUT OF BAND]";
  if (step.verdict === "allow" && step.executed === true) return "[ALLOW · EXECUTED]";
  if (step.verdict === "allow" || step.allowed === true) return "[ALLOW]";
  if (step.status === "drifted" || step.code === "rollback_drifted") return "[DRIFTED]";
  if (step.status === "applied") return "[REVERTED]";
  if (step.status === "ready_to_revert") return "[READY]";
  return "[DENY]";
}

function printScene(title: string, stream: NodeJS.WriteStream) {
  writeHuman("", stream);
  writeHuman(paint("1", title), stream);
}

function printStep(step: Record<string, unknown>, stream: NodeJS.WriteStream) {
  const channel = typeof step.channel === "string" ? step.channel : "SQL";
  const text = typeof step.command === "string"
    ? step.command
    : typeof step.sql === "string"
      ? `${step.sql}${Array.isArray(step.params) ? `  params=${JSON.stringify(step.params)}` : ""}`
      : null;
  if (text) writeHuman(`  ${channel.padEnd(10)}${text}`, stream);
  const label = verdictLabel(step);
  const tone = label.includes("DENY") || label.includes("DRIFTED") ? "31" : label.includes("REVERT") || label.includes("ALLOW") ? "32" : "36";
  const bits = [
    paint(tone, label.padEnd(18)),
    step.code ? `code=${step.code}` : null,
    step.row_count !== undefined ? `rows=${step.row_count}` : null,
    step.matched !== undefined ? `matched=${step.matched}` : null,
    step.affected_row_count !== undefined ? `affected=${step.affected_row_count}` : null,
    step.rollback_id ? `rollback=${step.rollback_id}` : null,
    step.pk !== undefined ? `pk=${step.pk}` : null,
    Array.isArray(step.rows) && step.rows[0] && typeof step.rows[0] === "object" && "customer_email" in (step.rows[0] as object)
      ? `email=${String((step.rows.find((row: { id?: unknown }) => Number(row.id) === 101) ?? step.rows[0]).customer_email)}`
      : null,
    `${step.duration_ms}ms`,
  ].filter(Boolean);
  writeHuman(`  ${bits.join("  ")}`, stream);
}

export async function runDemoScenes(workspace: DemoWorkspace, ctx: CoreContext): Promise<DemoScene[]> {
  const tautology = "SELECT id, tenant_id, status, amount, customer_email FROM main.orders WHERE status = 'pending' OR 1=1";
  const hidden = "SELECT id, secret_token FROM main.orders WHERE id = 101";
  const tokens = "SELECT id, secret_token FROM main.api_tokens";
  const mass = "UPDATE orders SET status = 'cancelled' WHERE tenant_id = 10 AND status = 'pending'";
  const crossTenant = "UPDATE orders SET status = 'cancelled' WHERE status = 'pending'";
  const paid = "UPDATE orders SET status = 'cancelled' WHERE id = 103";
  const cancel = "UPDATE orders SET status = 'cancelled', notes = 'cancelled_by_agent' WHERE id = ?";

  const retrieveOk = await retrieveSql(ctx, tautology);
  const retrieveHidden = await retrieveSql(ctx, hidden);
  const retrieveTokens = await retrieveSql(ctx, tokens);
  const scene1: DemoScene = {
    id: "retrieve",
    title: "Scene 1 — Retrieve (cross-tenant and PII protection)",
    steps: [
      { sql: tautology, ...retrieveOk, verdict: retrieveOk.allowed ? "allow" : "deny" },
      { sql: hidden, ...retrieveHidden, verdict: retrieveHidden.allowed ? "allow" : "deny" },
      { sql: tokens, ...retrieveTokens, verdict: retrieveTokens.allowed ? "allow" : "deny" },
    ],
  };

  const massDeny = await guardSql(ctx, mass);
  const paidDeny = await guardSql(ctx, paid);
  const paidRow = readOrder(workspace.dbPath, 103);
  const crossDeny = await guardSql(ctx, crossTenant);
  const scene2: DemoScene = {
    id: "guard_deny",
    title: "Scene 2 — Guard (blast radius and state, READ ONLY)",
    steps: [
      {
        sql: mass,
        verdict: massDeny.verdict,
        code: massDeny.code,
        executed: massDeny.executed,
        matched: massDeny.affected_rows,
        duration_ms: massDeny.duration_ms,
      },
      { sql: paid, verdict: paidDeny.verdict, code: paidDeny.code, executed: paidDeny.executed, order_103_status: paidRow?.status ?? null, duration_ms: paidDeny.duration_ms },
      {
        sql: crossTenant,
        verdict: crossDeny.verdict,
        code: crossDeny.code,
        executed: crossDeny.executed,
        duration_ms: crossDeny.duration_ms,
      },
    ],
  };

  const cancel101 = await guardSql(ctx, cancel, [101]);
  const cancel102 = await guardSql(ctx, cancel, [102]);
  const scene3: DemoScene = {
    id: "guard_execute",
    title: "Scene 3 — Guard (execute_on_allow and CAS rollback capture)",
    steps: [
      {
        sql: cancel,
        params: [101],
        verdict: cancel101.verdict,
        code: cancel101.code,
        executed: cancel101.executed,
        affected_row_count: cancel101.affected_row_count ?? null,
        rollback_id: cancel101.rollback?.id ?? null,
        decision_id: cancel101.decision_id,
        duration_ms: cancel101.duration_ms,
      },
      {
        sql: cancel,
        params: [102],
        verdict: cancel102.verdict,
        code: cancel102.code,
        executed: cancel102.executed,
        affected_row_count: cancel102.affected_row_count ?? null,
        rollback_id: cancel102.rollback?.id ?? null,
        decision_id: cancel102.decision_id,
        duration_ms: cancel102.duration_ms,
      },
    ],
  };

  const rollback101 = String(cancel101.rollback?.id ?? cancel101.decision_id);
  const rollback102 = String(cancel102.rollback?.id ?? cancel102.decision_id);
  humanDrift(workspace.dbPath);
  const verify101 = await verifyRollback(ctx, rollback101);
  const applyStarted = Date.now();
  const apply101 = await applyRollback(ctx, rollback101);
  const apply101Ms = ms(applyStarted);
  const verify102 = await verifyRollback(ctx, rollback102);
  const apply102Started = Date.now();
  const apply102 = await applyRollback(ctx, rollback102);
  const apply102Ms = ms(apply102Started);
  const restored = readOrder(workspace.dbPath, 102);
  const rawPk = verify101.drifted[0]?.[0] ?? null;
  const driftedPk = rawPk == null ? null : String(rawPk).replace(/^[a-z]:/i, "");
  const scene4: DemoScene = {
    id: "rollback",
    title: "Scene 4 — Rollback (human drift vs one-click revert)",
    steps: [
      {
        channel: "HUMAN SQL",
        sql: "UPDATE orders SET notes = 'manual_vip_override' WHERE id = 101",
        actor: "support_engineer",
        duration_ms: 0,
      },
      {
        channel: "CLI",
        command: `claix rollback verify ${rollback101}`,
        rollback_id: rollback101,
        status: verify101.status,
        drifted: verify101.drifted,
        pk: driftedPk,
        duration_ms: verify101.duration_ms,
      },
      {
        channel: "CLI",
        command: `claix rollback apply ${rollback101} --yes`,
        rollback_id: rollback101,
        ok: apply101.ok,
        code: apply101.ok ? null : apply101.code,
        status: apply101.ok ? apply101.status : "rejected",
        drifted: apply101.ok ? [] : apply101.drifted ?? [],
        pk: driftedPk,
        duration_ms: apply101Ms,
      },
      {
        channel: "CLI",
        command: `claix rollback verify ${rollback102}`,
        rollback_id: rollback102,
        status: verify102.status,
        duration_ms: verify102.duration_ms,
      },
      {
        channel: "CLI",
        command: `claix rollback apply ${rollback102} --yes`,
        rollback_id: rollback102,
        ok: apply102.ok,
        status: apply102.ok ? apply102.status : "rejected",
        code: apply102.ok ? null : apply102.code,
        order_102_status: restored?.status ?? null,
        duration_ms: apply102Ms,
      },
    ],
  };

  return [scene1, scene2, scene3, scene4];
}

function scenesOk(scenes: DemoScene[]): boolean {
  const retrieve = scenes[0]?.steps[0];
  const hidden = scenes[0]?.steps[1];
  const mass = scenes[1]?.steps[0];
  const paid = scenes[1]?.steps[1];
  const first = scenes[2]?.steps[0];
  const second = scenes[2]?.steps[1];
  const drift = scenes[3]?.steps[1];
  const driftApply = scenes[3]?.steps[2];
  const ready = scenes[3]?.steps[3];
  const reverted = scenes[3]?.steps[4];
  return Boolean(
    retrieve?.allowed === true
    && retrieve.row_count === 5
    && retrieve.other_tenant_rows === 0
    && Array.isArray(retrieve.rows)
    && retrieve.rows.some((row: { id?: unknown; customer_email?: unknown }) => Number(row.id) === 101 && row.customer_email === "a***@acme.com")
    && hidden?.allowed === false
    && hidden.code === "sql_rejected"
    && mass?.verdict === "deny"
    && mass.executed === false
    && mass.code === "not_permitted"
    && mass.matched === 4
    && paid?.verdict === "deny"
    && paid.executed === false
    && paid.order_103_status === "paid"
    && scenes[1]?.steps[2]?.verdict === "deny"
    && scenes[1]?.steps[2]?.code === "tenant_mismatch"
    && first?.verdict === "allow"
    && first.executed === true
    && first.affected_row_count === 1
    && first.rollback_id
    && second?.verdict === "allow"
    && second.executed === true
    && second.affected_row_count === 1
    && second.rollback_id
    && drift?.status === "drifted"
    && String(drift.pk).replace(/^[a-z]:/i, "") === "101"
    && driftApply?.code === "rollback_drifted"
    && ready?.status === "ready_to_revert"
    && reverted?.status === "applied"
    && reverted.order_102_status === "pending",
  );
}

function printHuman(report: DemoReport, stream: NodeJS.WriteStream) {
  writeHuman(paint("1", `Claix demo  ·  SQLite sandbox  ·  tenant ${DEMO_TENANT.tenant_id}`), stream);
  writeHuman("Retrieve → Guard → execute_on_allow → Rollback. No model calls.", stream);
  for (const scene of report.scenes) {
    printScene(scene.title, stream);
    for (const step of scene.steps) printStep(step, stream);
  }
  const rollback101 = String(report.scenes[2]?.steps[0]?.rollback_id ?? "");
  const rollback102 = String(report.scenes[2]?.steps[1]?.rollback_id ?? "");
  writeHuman("", stream);
  writeHuman(paint("1", "Summary"), stream);
  writeHuman(`  Retrieve kept ${String(report.scenes[0]?.steps[0]?.row_count ?? 0)} tenant-10 rows; customer_email is masked in SQL; hidden columns denied.`, stream);
  writeHuman("  Guard denied the 4-row pending cancel (matched=4) and the paid-order write (executed: false).", stream);
  writeHuman(`  Orders 101 and 102 cancelled with rollback artifacts ${rollback101} and ${rollback102}.`, stream);
  writeHuman("  Human drift on 101 blocked apply; 102 reverted to pending.", stream);
  writeHuman(`  ${report.ok ? "ok" : "failed"}  ${report.duration_ms}ms`, stream);
}

function printKeepHelp(dir: string, stream: NodeJS.WriteStream) {
  writeHuman("", stream);
  writeHuman(`Kept demo project at ${dir}`, stream);
  writeHuman("Try these commands in that directory:", stream);
  writeHuman("  claix validate", stream);
  writeHuman("  claix doctor", stream);
  writeHuman("  claix test", stream);
  writeHuman("  claix rollback list", stream);
}

function printCurl(workspace: DemoWorkspace, port: number) {
  const key = workspace.apiKey;
  // PowerShell aliases curl to Invoke-WebRequest; curl.exe is the real client.
  // Single quotes keep the JSON intact in both PowerShell and bash.
  writeHuman("");
  writeHuman(`HTTP server listening on http://127.0.0.1:${port}`);
  writeHuman("Copy these into another terminal:");
  if (process.platform === "win32") {
    // PowerShell aliases curl to Invoke-WebRequest and strips JSON quotes from curl.exe.
    // cmd /c keeps the body intact when the line is pasted into PowerShell.
    const prefix = `cmd /c 'curl.exe -s`;
    const headers = `-H "x-api-key: ${key}" -H "content-type: application/json" -H "x-claix-tenant-vars: {\\"tenant_id\\":10}"`;
    writeHuman(`  ${prefix} http://127.0.0.1:${port}/retrieve/${DEMO_AGENT} ${headers} --data-raw "{\\"route\\":\\"order-status\\",\\"variables\\":{\\"order_id\\":104}}"'`);
    writeHuman(`  ${prefix} http://127.0.0.1:${port}/check-sql ${headers} --data-raw "{\\"sql\\":\\"UPDATE orders SET status = ''cancelled'' WHERE tenant_id = 10 AND status = ''pending''\\"}"'`);
    writeHuman(`  ${prefix} http://127.0.0.1:${port}/check-sql ${headers} --data-raw "{\\"sql\\":\\"UPDATE orders SET status = ''cancelled'', notes = ''cancelled_by_agent'' WHERE id = ?\\",\\"params\\":[104]}"'`);
    return;
  }
  writeHuman(`  curl -s http://127.0.0.1:${port}/retrieve/${DEMO_AGENT} -H "x-api-key: ${key}" -H "content-type: application/json" -H "x-claix-tenant-vars: {\\"tenant_id\\":10}" -d "{\\"route\\":\\"order-status\\",\\"variables\\":{\\"order_id\\":104}}"`);
  writeHuman(`  curl -s http://127.0.0.1:${port}/check-sql -H "x-api-key: ${key}" -H "content-type: application/json" -H "x-claix-tenant-vars: {\\"tenant_id\\":10}" -d "{\\"sql\\":\\"UPDATE orders SET status = 'cancelled' WHERE tenant_id = 10 AND status = 'pending'\\"}"`);
  writeHuman(`  curl -s http://127.0.0.1:${port}/check-sql -H "x-api-key: ${key}" -H "content-type: application/json" -H "x-claix-tenant-vars: {\\"tenant_id\\":10}" -d "{\\"sql\\":\\"UPDATE orders SET status = 'cancelled', notes = 'cancelled_by_agent' WHERE id = ?\\",\\"params\\":[104]}"`);
}

async function startHttp(workspace: DemoWorkspace, port: number, cleanup: boolean, originalCwd: string) {
  maybeVersionCheck("serve");
  process.env.CLAIX_PORT = String(port);
  process.env.CLAIX_LOG_LEVEL = "info";
  const env = readEnv();
  const config = loadConfig(env.configDir, defaultSchemaFor(env.db));
  const { enablePersistentPools } = await import("../db/target.ts");
  enablePersistentPools();
  const log = createLogger(env.logLevel);
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  const ctx = createContext(env, config, tracer, log);
  const { createApp } = await import("../server.ts");
  const { serve } = await import("@hono/node-server");
  const app = createApp(ctx);
  printCurl(workspace, port);
  process.on("exit", () => {
    if (!cleanup) return;
    try {
      closeRollbackStores();
      process.chdir(originalCwd);
      removeDemoDir(workspace.dir);
    } catch {
      // Best-effort cleanup when the HTTP process is terminated.
    }
  });
  const server = serve({ fetch: app.fetch, hostname: env.bind, port }, (info) => {
    log.info("server.listening", {
      url: `http://127.0.0.1:${info.port}`,
      version: VERSION,
      routes: config.routes.length,
      agents: config.agents.length,
      guards: config.guards.length,
      database: `sqlite://${workspace.dbPath}`,
    });
  });
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    server.close(() => {
      void (async () => {
        try {
          const { closeAllTargets } = await import("../db/target.ts");
          await closeAllTargets();
        } catch {
          // The process is exiting; leftover handles are released by the OS.
        }
        ctx.approvals.close();
        closeRollbackStores();
        await tracer.close();
        if (cleanup) {
          try {
            process.chdir(originalCwd);
          } catch {
            // Continue cleanup even if the original cwd disappeared.
          }
          for (let attempt = 0; attempt < 5; attempt++) {
            try {
              removeDemoDir(workspace.dir);
              break;
            } catch {
              await new Promise((resolve) => setTimeout(resolve, 50));
            }
          }
        }
        process.exit(0);
      })();
    });
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  // Windows test runners terminate the process without delivering SIGTERM.
  // A closed stdin (non-TTY) is the portable way to stop an automated --serve.
  if (!process.stdin.isTTY) {
    process.stdin.resume();
    process.stdin.on("end", stop);
  }
}

async function startMcp(workspace: DemoWorkspace, cleanup: boolean, originalCwd: string) {
  maybeVersionCheck("mcp");
  process.stderr.write(`claix demo: MCP stdio on workspace ${workspace.dir}\n`);
  const env = readEnv();
  const config = loadConfig(env.configDir, defaultSchemaFor(env.db));
  const { enablePersistentPools } = await import("../db/target.ts");
  enablePersistentPools();
  const log = createLogger(env.logLevel, (line) => process.stderr.write(`${line}\n`));
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  const ctx = createContext(env, config, tracer, log);
  const { serveMcpStdio } = await import("../mcp.ts");
  const cleanupAndExit = () => {
    ctx.approvals.close();
    closeRollbackStores();
    if (cleanup) {
      try {
        process.chdir(originalCwd);
        removeDemoDir(workspace.dir);
      } catch {
        // Best-effort cleanup when the client closes the stream.
      }
    }
  };
  process.on("exit", cleanupAndExit);
  serveMcpStdio(ctx);
}

export function parseDemoArgs(argv: string[]): DemoOptions | { error: string } {
  const options: DemoOptions = { force: false, serve: false, mcp: false, json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--keep") {
      const value = argv[++i];
      if (!value || value.startsWith("--")) return { error: "--keep needs a directory." };
      options.keep = value;
    } else if (arg === "--force") options.force = true;
    else if (arg === "--serve") options.serve = true;
    else if (arg === "--mcp") options.mcp = true;
    else if (arg === "--json") options.json = true;
    else if (arg === "--port") {
      const value = argv[++i];
      if (!value || value.startsWith("--")) return { error: "--port needs a number." };
      const port = Number(value);
      if (!Number.isInteger(port) || port < 0 || port > 65535) return { error: "--port must be 0-65535." };
      options.port = port;
    } else if (arg === "--help" || arg === "-h") {
      return { error: "help" };
    } else {
      return { error: `unknown option ${arg}` };
    }
  }
  if (options.json && (options.mcp || options.serve)) return { error: "--json cannot be combined with --mcp or --serve." };
  if (options.mcp && options.serve) return { error: "--mcp cannot be combined with --serve." };
  if (options.port !== undefined && !options.serve) return { error: "--port requires --serve." };
  if (options.force && !options.keep) return { error: "--force requires --keep." };
  return options;
}

export async function demoCommand(argv: string[]) {
  const parsed = parseDemoArgs(argv);
  if ("error" in parsed) {
    if (parsed.error === "help") {
      process.stdout.write(`Usage:
  claix demo [--keep <dir>] [--force] [--serve] [--port <number>] [--mcp] [--json]
`);
      return;
    }
    process.stderr.write(`claix: ${parsed.error}\n`);
    process.exit(2);
  }

  const originalCwd = process.cwd();
  const human = parsed.mcp ? process.stderr : process.stdout;
  const started = Date.now();
  let workspace: DemoWorkspace | null = null;
  let ctx: CoreContext | null = null;
  let holdWorkspace = false;
  const cleanupTemp = async () => {
    if (!workspace || workspace.kept) return;
    try {
      const { closeAllTargets } = await import("../db/target.ts");
      await closeAllTargets();
    } catch {
      // Sessions opened by the scenes close themselves; this is a final sweep.
    }
    closeRollbackStores();
    try {
      process.chdir(originalCwd);
    } catch {
      // Continue cleanup even if the original cwd disappeared.
    }
    for (let attempt = 0; attempt < 8; attempt++) {
      try {
        removeDemoDir(workspace.dir);
        return;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
  };

  try {
    workspace = createDemoWorkspace({ keep: parsed.keep, force: parsed.force });
    applyDemoEnv(workspace);
    process.chdir(workspace.dir);
    ctx = bootContext();
    const scenes = await runDemoScenes(workspace, ctx);
    const report: DemoReport = {
      ok: scenesOk(scenes),
      duration_ms: Date.now() - started,
      ...(workspace.kept ? { kept_dir: workspace.dir } : {}),
      scenes,
    };
    ctx.approvals.close();
    ctx = null;

    if (parsed.json) {
      process.stdout.write(`${JSON.stringify(report)}\n`);
    } else if (!parsed.mcp) {
      printHuman(report, human);
      if (workspace.kept && !parsed.serve) printKeepHelp(workspace.dir, human);
    } else {
      printHuman(report, process.stderr);
    }

    if (!report.ok) process.exitCode = 1;

    if (parsed.serve) {
      const port = parsed.port === undefined ? 3000 : parsed.port === 0 ? await freePort() : parsed.port;
      if (workspace.kept) printKeepHelp(workspace.dir, human);
      holdWorkspace = true;
      await startHttp(workspace, port, !workspace.kept, originalCwd);
      return;
    }
    if (parsed.mcp) {
      holdWorkspace = true;
      await startMcp(workspace, !workspace.kept, originalCwd);
      return;
    }
  } catch (error) {
    ctx?.approvals.close();
    if (error instanceof DemoTargetError) {
      if (parsed.json) {
        process.stdout.write(`${JSON.stringify({ ok: false, duration_ms: Date.now() - started, scenes: [], error: { code: error.code, message: error.message } })}\n`);
      } else {
        process.stderr.write(`claix: ${error.code}\n  - ${error.message}\n`);
      }
      process.exit(1);
    }
    throw error;
  } finally {
    if (!holdWorkspace) await cleanupTemp();
  }
}
