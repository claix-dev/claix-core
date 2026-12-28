#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { parseArgs, parseEnv } from "node:util";
import { ConfigError, defaultSchemaFor, loadConfig } from "./config/index.ts";
import { createContext, createLogger } from "./context.ts";
import { EnvError, readEnv, sqlServerSslFromUrl } from "./env.ts";
import { maybeVersionCheck } from "./telemetry/version-check.ts";
import { Tracer } from "./trace.ts";
import { VERSION } from "./version.ts";

async function rollbackStore() {
  return import("./guard/rollback/store.ts");
}

const HELP = `claix ${VERSION}: controlled database access for AI agents

Usage:
  claix init              Create .env (with a fresh CLAIX_API_KEY) and the claix/ config folders
  claix init --introspect [--database-url <url>] [--tables a,b] [--schema s] [--dry-run] [--force] [--json]
                          Read the live catalog and draft Retrieve routes, Guard policies and rollback.yaml
  claix check --sql <statement> [--params <json>] [--dry-run] [--expected-witness <sha256:...>] [--preview-id <id>] [--task-id <id>] [--principal-id <id>] [--agent-id <id>] [--json]
                          Run Guard on one statement (READ ONLY unless execute_on_allow)
  claix serve             Start the HTTP server
  claix mcp [--admin]     Serve the MCP tools over stdin/stdout (runtime by default; --admin for authoring)
  claix keygen --role runtime|admin
                          Print a new API key (claix_rt_… or claix_adm_…)
  claix validate          Check config files, then every route and guard rule against the live database
  claix doctor [--json] [--strict]
                          Audit the database role's real privileges against the routes, guards and rollback settings
  claix doctor --audit --dsn <url> [--engine <name>] [--json] [--fail-on <critical|high|medium>]
               [--emit-sql [path]] [--out-sql <path>] [--emit-config [dir]] [--out-config <dir>] [--force]
                          Zero-config READ ONLY forensic audit of SQL exposure (no claix.yaml, no model)
  claix test [target_path] [--database-url <url>] [--filter <substring>] [--bail] [--pass-with-no-tests] [--json]
                          Run declarative Retrieve and Guard policy tests (no model calls)
  claix test --red-team [--json]
                          Deterministic adversarial harness against the loaded claix/ policies
  claix demo [--keep <dir>] [--force] [--serve] [--port <number>] [--mcp] [--json]
                          Zero-config SQLite sandbox that runs Retrieve, Guard and Rollback live
  claix rollback list     List saved rollback scripts (.claix/rollbacks)
  claix rollback show <id>
  claix rollback verify <id> [--allow-lossy]
  claix rollback apply <id> --yes [--allow-lossy] [--principal-id <id>] [--agent-id <id>]
  claix rollback task <task_id> [--allow-lossy] [--principal-id <id>] [--agent-id <id>]
  claix rollback rm <id>
  claix rollback prune --older-than <duration>
  claix rollback clear
  claix approvals list    Approve or reject writes an agent asked about (needs_approval)
  claix approvals approve <decision_id>
  claix approvals reject <decision_id>
  claix version           Print the version

Configuration comes from the environment. A .env file in the current directory is
read first; variables already set in the environment win.

Docs: https://github.com/claix-dev/claix-core`;

const ROLLBACK_YAML = `# Optional. Defaults shown below; omit the file to keep them.
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  retention_days: 7
  max_storage_mb: 100
  # allow_apply: false
  # webhook:
  #   mode: local_and_push   # local | local_and_push | push_only
  #   url: https://hooks.example.com/claix-rollback
  #   secret_env: CLAIX_ROLLBACK_WEBHOOK_SECRET
`;

/** Loads ./.env without overriding variables that are already set. */
function loadDotEnv(cwd: string) {
  const file = path.join(cwd, ".env");
  if (!existsSync(file)) return;
  const parsed = parseEnv(readFileSync(file, "utf8"));
  for (const [key, value] of Object.entries(parsed)) {
    if (process.env[key] === undefined) process.env[key] = value;
  }
}

function fatal(title: string, lines: string[]): never {
  process.stderr.write(`claix: ${title}\n${lines.map((line) => `  - ${line}`).join("\n")}\n`);
  process.exit(1);
}

function boot() {
  try {
    const env = readEnv();
    const config = loadConfig(env.configDir, defaultSchemaFor(env.db));
    return { env, config };
  } catch (error) {
    if (error instanceof EnvError) fatal("invalid environment", error.issues);
    if (error instanceof ConfigError) fatal("invalid config", error.issues.map((issue) => `${issue.file}: ${issue.message}`));
    throw error;
  }
}

const ENV_TEMPLATE = (key: string, adminKey: string) => `# Claix Core. Every variable is documented in README.md.
# The agent key: check-sql, retrieve and mcp. Give this one to your agent.
CLAIX_API_KEY=${key}
# The admin key: authoring, approvals and config audit. Never give it to an agent.
CLAIX_ADMIN_API_KEY=${adminKey}
CLAIX_BIND=127.0.0.1
CLAIX_PORT=8787

# Your database. Use a read-only role (recommended name: claix_agent).
CLAIX_DB_ENGINE=postgres
CLAIX_DB_HOST=localhost
CLAIX_DB_PORT=5432
CLAIX_DB_NAME=app
CLAIX_DB_USER=claix_agent
CLAIX_DB_PASSWORD=
CLAIX_DB_SSL=disable

# Accepted so older files still boot. A statement is allowed only when a permission covers it.
CLAIX_GUARD_UNMATCHED=deny

# Optional. Only needed for open questions, reasoned answers, guard authoring and data maps.
# Guard checks and fixed routes never call a model.
# USER_LLM_KEY=
# USER_LLM_BASE_URL=http://localhost:11434/v1
# USER_LLM_MODEL=llama3.1
`;

function ensureGitignore(cwd: string, created: string[]) {
  const file = path.join(cwd, ".gitignore");
  const line = ".claix/rollbacks/";
  if (!existsSync(file)) {
    writeFileSync(file, `${line}\n`);
    created.push(".gitignore");
    return;
  }
  const text = readFileSync(file, "utf8");
  if (text.split(/\r?\n/).some((row) => row.trim() === line || row.trim() === ".claix/" || row.trim() === ".claix")) return;
  appendFileSync(file, text.endsWith("\n") || text.length === 0 ? `${line}\n` : `\n${line}\n`);
}

function applyDatabaseUrl(raw: string) {
  const url = new URL(raw);
  const engine = url.protocol.replace(":", "").replace("postgresql", "postgres");
  if (!["postgres", "mysql", "mariadb", "sqlserver"].includes(engine)) {
    throw new Error("database URL must start with postgres://, mysql://, mariadb:// or sqlserver://");
  }
  process.env.CLAIX_DB_ENGINE = engine;
  process.env.CLAIX_DB_HOST = url.hostname;
  if (url.port) process.env.CLAIX_DB_PORT = url.port;
  process.env.CLAIX_DB_NAME = decodeURIComponent(url.pathname.replace(/^\//, ""));
  process.env.CLAIX_DB_USER = decodeURIComponent(url.username);
  process.env.CLAIX_DB_PASSWORD = decodeURIComponent(url.password);
  if (engine === "sqlserver") {
    process.env.CLAIX_DB_SSL = sqlServerSslFromUrl(url) ?? process.env.CLAIX_DB_SSL ?? "verify-full";
  } else if (!process.env.CLAIX_DB_SSL) {
    process.env.CLAIX_DB_SSL = "disable";
  }
}

async function introspectInit(cwd: string, argv: string[]) {
  loadDotEnv(cwd);
  const json = argv.includes("--json");
  const dryRun = argv.includes("--dry-run") || json && argv.includes("--dry-run");
  const force = argv.includes("--force");
  const { maskSecrets } = await import("./guard/session.ts");
  const fail = (code: string, message: string, details: string[] = []): never => {
    const secrets = [process.env.CLAIX_DB_PASSWORD, process.env.CLAIX_API_KEY, process.env.CLAIX_ADMIN_API_KEY, process.env.CLAIX_ADMIN_KEY].filter((value): value is string => Boolean(value && value.length >= 4));
    const clean = (text: string) => secrets.reduce((acc, secret) => acc.split(secret).join("***"), maskSecrets(text))
      .replace(/([?&](?:password|pwd|passwd|pass|sslpassword|secret|token)=)[^&\s]*/gi, "$1***")
      .slice(0, 500);
    if (json) {
      process.stdout.write(`${JSON.stringify({ ok: false, error: { code, message: clean(message), details: details.map(clean) }, files: [], warnings: [], tables: [] }, null, 2)}\n`);
      process.exit(1);
    }
    fatal(message, details);
  };
  const valueOf = (flag: string) => {
    const index = argv.indexOf(flag);
    return index >= 0 ? argv[index + 1] : undefined;
  };
  const databaseUrl = valueOf("--database-url");
  try {
    if (databaseUrl) applyDatabaseUrl(databaseUrl);
  } catch (error) {
    return fail("invalid_database_url", error instanceof Error ? error.message : "invalid database URL");
  }
  let env;
  try {
    env = readEnv();
  } catch (error) {
    if (error instanceof EnvError) return fail("invalid_environment", "invalid environment", error.issues);
    throw error;
  }
  if (!env.db) return fail("database_not_configured", "database not configured", env.dbIssues);
  const tables = valueOf("--tables")?.split(",").map((item) => item.trim()).filter(Boolean);
  const schemas = valueOf("--schema")?.split(",").map((item) => item.trim()).filter(Boolean);
  const { runIntrospectOnTarget, writeIntrospectFiles, formatIntrospectReport } = await import("./introspect-run.ts");
  const { describeDbError } = await import("./guard/session.ts");
  let report;
  try {
    report = await runIntrospectOnTarget({ settings: env.db, policy: env.ssrf }, { tables, schemas });
  } catch (error) {
    const info = describeDbError(error);
    return fail("connection_failed", `introspect could not read the database (${info.code}): ${info.message}`);
  }
  const write = dryRun || json && argv.includes("--dry-run") ? undefined : writeIntrospectFiles(cwd, report, force);
  if (json) {
    process.stdout.write(`${JSON.stringify({ ...report, dry_run: dryRun || !write, written_files: write?.written ?? [], skipped_files: write?.skipped ?? [] }, null, 2)}\n`);
    return;
  }
  process.stdout.write(formatIntrospectReport(report, write, dryRun));
}

function init(cwd: string, argv: string[] = []) {
  if (argv.includes("--introspect")) return introspectInit(cwd, argv);
  const envFile = path.join(cwd, ".env");
  const created: string[] = [];
  if (existsSync(envFile)) {
    process.stdout.write(".env already exists, leaving it untouched.\n");
  } else {
    const key = `claix_${randomBytes(32).toString("base64url")}`;
    const adminKey = `claix_adm_${randomBytes(32).toString("base64url")}`;
    writeFileSync(envFile, ENV_TEMPLATE(key, adminKey), { mode: 0o600 });
    created.push(".env");
  }
  for (const dir of ["claix/routes", "claix/agents", "claix/guards"]) {
    const full = path.join(cwd, dir);
    if (!existsSync(full)) {
      mkdirSync(full, { recursive: true });
      created.push(`${dir}/`);
    }
  }
  const rollbackFile = path.join(cwd, "claix", "rollback.yaml");
  if (!existsSync(rollbackFile)) {
    mkdirSync(path.dirname(rollbackFile), { recursive: true });
    writeFileSync(rollbackFile, ROLLBACK_YAML);
    created.push("claix/rollback.yaml");
  }
  mkdirSync(path.join(cwd, ".claix", "rollbacks"), { recursive: true });
  ensureGitignore(cwd, created);
  if (created.length) process.stdout.write(`Created ${created.join(", ")}\n`);
  process.stdout.write("Next: fill in CLAIX_DB_* in .env, add YAML files under claix/, then run `claix serve`.\n");
}

async function validate() {
  const { env, config } = boot();
  const counts = `${config.routes.length} route(s), ${config.agents.length} agent(s), ${config.guards.length} guard(s)`;
  process.stdout.write(`config ok: ${counts} in ${config.dir}${config.exists ? "" : " (folder not found, nothing loaded)"}\n`);
  if (config.rlsBridge && env.db && env.db.engine !== "postgres") {
    process.stderr.write("claix: rls_bridge is supported on PostgreSQL only.\n");
    process.exit(1);
  }
  if (!env.db) {
    process.stdout.write(`database: not configured. ${env.dbIssues.join(" ")} Skipping live checks.\n`);
    return;
  }
  const target = { settings: env.db, policy: env.ssrf };
  const [{ validateRoutes }, { validateGuards }] = await Promise.all([
    import("./retrieve/validate.ts"),
    import("./guard/validate.ts"),
  ]);
  const lines = [
    ...(await validateRoutes(target, config.routes)).map((report) => ({ label: `route ${report.route}`, ...report })),
    ...(await validateGuards(target, config.guards)).map((report) => ({ label: `rule ${report.rule}`, ...report })),
  ];
  let failed = 0;
  for (const line of lines) {
    if (!line.ok) failed++;
    process.stdout.write(`${line.ok ? "ok  " : "FAIL"} ${line.label}${line.issues.length ? `: ${line.issues.join("; ")}` : ""}\n`);
  }
  if (failed > 0) {
    process.stderr.write(`${failed} check(s) do not fit the live schema.\n`);
    process.exit(1);
  }
  const where = env.db.engine === "sqlite" ? env.db.path : `${env.db.host}/${env.db.database}`;
  process.stdout.write(`database ok: ${lines.length} check(s) against ${env.db.engine}://${where}\n`);
}

async function doctorAudit(argv: string[]) {
  const json = argv.includes("--json");
  const { maskSecrets } = await import("./guard/session.ts");
  const { parseAuditDsn, runAuditOnDsn, writeAuditFiles, writeAuditSql, redactAuditText, emitAuditConfig, emitAuditSql, configTargetExists } = await import("./audit-run.ts");
  const { formatAuditReport, formatAuditJson } = await import("./doctor/audit-format.ts");
  const { auditFailOn } = await import("./doctor/audit-types.ts");
  const { describeDbError } = await import("./guard/session.ts");
  let secrets: string[] = [];
  const clean = (text: string) => redactAuditText(maskSecrets(text), secrets).slice(0, 800);
  const fail = (code: string, message: string, details: string[] = []): never => {
    if (json) {
      process.stdout.write(`${JSON.stringify({ ok: false, error: { code, message: clean(message), details: details.map(clean) }, findings: [], summary: { critical: 0, high: 0, medium: 0, info: 0, tables: 0 } }, null, 2)}\n`);
      process.exit(1);
    }
    fatal(clean(message), details.map(clean));
  };
  const valueOf = (flag: string) => {
    const index = argv.indexOf(flag);
    return index >= 0 ? argv[index + 1] : undefined;
  };
  const optionalPath = (flag: string) => {
    const index = argv.indexOf(flag);
    if (index < 0) return undefined;
    const next = argv[index + 1];
    if (!next || next.startsWith("--")) return "";
    return next;
  };
  const dsnRaw = valueOf("--dsn") ?? process.env.CLAIX_AUDIT_DSN;
  if (!dsnRaw) return fail("dsn_required", "claix doctor --audit needs --dsn <url> or CLAIX_AUDIT_DSN.");
  const engine = valueOf("--engine");
  const failOnRaw = valueOf("--fail-on");
  if (failOnRaw && !["critical", "high", "medium"].includes(failOnRaw)) return fail("unknown_option", "--fail-on must be critical, high or medium.");
  let dsn;
  try {
    dsn = parseAuditDsn(dsnRaw, engine);
    secrets = dsn.secrets;
  } catch (error) {
    return fail("invalid_dsn", error instanceof Error ? error.message : "invalid DSN");
  }
  let report;
  try {
    report = await runAuditOnDsn(dsn);
  } catch (error) {
    const info = describeDbError(error);
    return fail("connection_failed", `doctor --audit could not inspect the database (${info.code}): ${info.message}`);
  }
  const emitSqlFlag = argv.includes("--emit-sql") || argv.includes("--out-sql");
  const emitConfigFlag = argv.includes("--emit-config") || argv.includes("--out-config");
  const force = argv.includes("--force");
  const sqlText = emitSqlFlag ? emitAuditSql(report) : "";
  const configFiles = emitConfigFlag ? emitAuditConfig(report) : [];
  const sqlPath = valueOf("--out-sql") ?? (optionalPath("--emit-sql") || undefined);
  const configPath = valueOf("--out-config") ?? (optionalPath("--emit-config") || undefined);
  if (sqlPath) writeAuditSql(sqlPath, sqlText);
  if (configPath) {
    try {
      writeAuditFiles(configPath, configFiles, force);
    } catch (error) {
      const code = error && typeof error === "object" && "code" in error ? String((error as { code: string }).code) : "config_write_failed";
      return fail(code, error instanceof Error ? error.message : "could not write config");
    }
  } else if (emitConfigFlag && !force && configTargetExists(path.resolve(process.cwd(), "claix"))) {
    // Printing YAML to stdout is allowed; writing happens only with a path.
  }
  const nextDsn = dsn.settings.engine === "sqlite"
    ? (/\s/.test(dsn.settings.path) ? `"${dsn.settings.path}"` : dsn.settings.path)
    : ("password" in dsn.settings && dsn.settings.password ? "$CLAIX_AUDIT_DSN" : (dsnRaw ?? "$CLAIX_AUDIT_DSN"));
  const publicReport = JSON.parse(formatAuditJson(report));
  const sqlOnly = emitSqlFlag && !sqlPath && !json && !emitConfigFlag;
  if (json) {
    process.stdout.write(`${JSON.stringify({
      ...publicReport,
      ...(emitSqlFlag && !sqlPath ? { emit_sql: sqlText } : {}),
      ...(emitConfigFlag && !configPath ? { emit_config: configFiles } : {}),
    }, null, 2)}\n`);
  } else if (sqlOnly) {
    process.stdout.write(sqlText);
  } else {
    process.stdout.write(redactAuditText(formatAuditReport(report, nextDsn), secrets));
    if (emitSqlFlag && !sqlPath) process.stdout.write(sqlText);
    if (emitConfigFlag && !configPath) {
      for (const file of configFiles) process.stdout.write(`# ${file.path}\n${file.content}\n`);
    }
  }
  if (failOnRaw && auditFailOn(report, failOnRaw as "critical" | "high" | "medium")) process.exitCode = 1;
}

async function doctor(argv: string[]) {
  if (argv.includes("--help") || argv.includes("-h") || argv[0] === "help") {
    process.stdout.write(`claix doctor [--json] [--strict]
  Audit the database role's real privileges against the routes, guards and rollback settings.
claix doctor --audit --dsn <url> [--engine <name>] [--json] [--fail-on <critical|high|medium>]
             [--emit-sql [path]] [--out-sql <path>] [--emit-config [dir]] [--out-config <dir>] [--force]
  Zero-config READ ONLY forensic audit of SQL exposure (no claix.yaml, no model).
`);
    return;
  }
  if (argv.includes("--audit")) return doctorAudit(argv);
  const json = argv.includes("--json");
  const strict = argv.includes("--strict");
  const unknown = argv.filter((arg) => arg !== "--json" && arg !== "--strict");
  // Failures before a report exists still print a JSON document with --json, so CI can
  // always parse stdout. Messages are masked: no password, no DSN, no raw driver text.
  const { maskSecrets } = await import("./guard/session.ts");
  let env: import("./env.ts").CoreEnv | undefined;
  let config;
  const fail = (code: string, message: string, details: string[] = []): never => {
    const secrets = [process.env.CLAIX_DB_PASSWORD, process.env.CLAIX_API_KEY, process.env.CLAIX_ADMIN_API_KEY, process.env.CLAIX_ADMIN_KEY, env?.db && env.db.engine !== "sqlite" ? env.db.password : undefined, env?.ddlDb && env.ddlDb.engine !== "sqlite" ? env.ddlDb.password : undefined].filter((value): value is string => Boolean(value && value.length >= 4));
    const clean = (text: string) => secrets.reduce((acc, secret) => acc.split(secret).join("***"), maskSecrets(text))
      .replace(/([?&](?:password|pwd|passwd|pass|sslpassword|secret|token)=)[^&\s]*/gi, "$1***")
      .slice(0, 500);
    if (json) {
      process.stdout.write(`${JSON.stringify({
        ok: false,
        error: { code, message: clean(message), details: details.map(clean) },
        connection: null,
        summary: { errors: 1, warnings: 0, infos: 0, checked_routes: 0, checked_guards: 0 },
        findings: [{ code, severity: "error", category: "connection", message: clean(message) }],
        remediation_sql: [],
      }, null, 2)}\n`);
      process.exit(1);
    }
    fatal(message, details);
  };
  if (unknown.length) return fail("unknown_option", "unknown option", [`claix doctor takes --json and --strict, not ${unknown.join(" ")}.`]);
  try {
    env = readEnv();
    config = loadConfig(env.configDir, defaultSchemaFor(env.db));
  } catch (error) {
    if (error instanceof EnvError) return fail("invalid_environment", "invalid environment", error.issues);
    if (error instanceof ConfigError) return fail("invalid_config", "invalid config", error.issues.map((issue) => `${issue.file}: ${issue.message}`));
    throw error;
  }
  if (!env.db) return fail("database_not_configured", "database not configured", env.dbIssues);
  const { doctorPolicies } = await import("./doctor/policies.ts");
  const { runDoctorOnTarget } = await import("./doctor/adapter.ts");
  const { formatDoctorReport } = await import("./doctor/format.ts");
  const { doctorExitCode } = await import("./doctor/engine.ts");
  const { describeDbError } = await import("./guard/session.ts");
  let report;
  try {
    report = await runDoctorOnTarget({ settings: env.db, policy: env.ssrf }, doctorPolicies(config), {
      strict,
      rlsBridge: config.rlsBridge ? { localRole: config.rlsBridge.localRole } : null,
      ddlTarget: env.ddlDb ? { settings: env.ddlDb, policy: env.ssrf } : null,
    });
  } catch (error) {
    const info = describeDbError(error);
    return fail("connection_failed", `doctor could not inspect the database (${info.code}): ${info.message}`);
  }
  const { redactOtlpHeaders } = await import("./telemetry/otlp.ts");
  const { apiKeysEqual, runtimeAdminCollision } = await import("./auth/keys.ts");
  const telemetry = config.telemetry.endpoint
    ? { otlp_endpoint: config.telemetry.endpoint, headers: redactOtlpHeaders(config.telemetry.headers), include_sql: config.telemetry.includeSql }
    : null;
  const runtimeSecret = process.env.CLAIX_API_KEY?.trim() ?? "";
  const adminSecret = (process.env.CLAIX_ADMIN_API_KEY ?? process.env.CLAIX_ADMIN_KEY)?.trim() ?? "";
  if ((runtimeSecret && adminSecret && apiKeysEqual(runtimeSecret, adminSecret)) || runtimeAdminCollision(env.apiKeys)) {
    report.findings.push({
      code: "api_key_role_collision",
      severity: "warn",
      category: "hygiene",
      message: "A runtime API key and an admin API key have the same value. The shared secret stays runtime; admin routes stay disabled until the keys differ.",
    });
    report.summary.warnings += 1;
    if (strict) report.ok = false;
  }
  if (json) {
    process.stdout.write(`${JSON.stringify({ ...report, telemetry }, null, 2)}\n`);
  } else {
    process.stdout.write(formatDoctorReport(report));
    if (telemetry) process.stdout.write(`telemetry otlp ${telemetry.otlp_endpoint} headers=${JSON.stringify(telemetry.headers)}\n`);
    if (report.findings.some((item) => item.code === "api_key_role_collision")) {
      process.stdout.write("warn  api_key_role_collision: runtime and admin API keys must differ.\n");
    }
  }
  process.exitCode = doctorExitCode(report, strict);
}

async function rollbackRootFromConfig() {
  const store = await rollbackStore();
  const { env, config } = boot();
  const root = store.resolveRollbackRoot(env.dataDir, config.rollback.dir);
  store.maybeAutoPrune(root, config.rollback);
  return { root, config, store };
}

async function rollbackCommand(cwd: string, argv: string[]) {
  const action = argv[0];
  if (!action || action === "help" || action === "--help" || action === "-h") {
    process.stdout.write(`Usage:
  claix rollback list [--table <name>] [--last <n>]
  claix rollback show <id>
  claix rollback verify <id> [--json] [--allow-lossy]
  claix rollback apply <id> --yes [--json] [--allow-lossy] [--principal-id <id>] [--agent-id <id>]
  claix rollback task <task_id> [--sql] [--apply] [--allow-partial] [--allow-lossy] [--json] [--principal-id <id>] [--agent-id <id>]
  claix rollback rm <id>
  claix rollback prune --older-than <duration>
  claix rollback clear
`);
    return;
  }
  const { root, config, store } = await rollbackRootFromConfig();
  const lookup = (id: string) => {
    try {
      return store.findRollback(root, id);
    } catch (error) {
      if (error instanceof store.AmbiguousRollbackId) {
        fatal("ambiguous id", [`"${id}" matches ${error.matches.join(", ")}`]);
      }
      throw error;
    }
  };
  if (action === "list") {
    const args = parseArgs({
      args: argv.slice(1),
      options: {
        table: { type: "string" },
        last: { type: "string" },
      },
      allowPositionals: false,
    });
    const last = args.values.last ? Number(args.values.last) : 50;
    if (!Number.isFinite(last) || last < 1) fatal("invalid --last", ["expected a positive integer"]);
    process.stdout.write(store.formatRollbackTable(store.listRollbacks(root, { table: args.values.table, last })) + "\n");
    return;
  }
  if (action === "show") {
    const id = argv[1];
    if (!id) fatal("missing id", ["usage: claix rollback show <id>"]);
    const record = lookup(id);
    if (!record) fatal("not found", [`no rollback matches "${id}"`]);
    const sql = await store.readRollbackSql(root, record);
    const captured = !record.appliedAt && record.executionStatus !== "not_applied";
    const expired = captured && !!record.expiresAt && Date.now() > Date.parse(record.expiresAt);
    process.stdout.write(`expires_at: ${record.expiresAt ?? "null"}\nexpired: ${expired}\n`);
    process.stdout.write(`scope: ${record.scope}\nrollback_fidelity: ${record.rollbackFidelity ?? "null"}\n`);
    if (record.preCatalogWitness) process.stdout.write(`pre_catalog_witness: ${record.preCatalogWitness}\n`);
    if (record.postCatalogWitness) process.stdout.write(`post_catalog_witness: ${record.postCatalogWitness}\n`);
    process.stdout.write(sql.endsWith("\n") ? sql : `${sql}\n`);
    return;
  }
  if (action === "verify") {
    const args = parseArgs({
      args: argv.slice(1),
      options: { json: { type: "boolean" }, "allow-lossy": { type: "boolean" } },
      allowPositionals: true,
    });
    const id = args.positionals[0];
    if (!id) fatal("missing id", ["usage: claix rollback verify <id> [--json] [--allow-lossy]"]);
    const record = lookup(id);
    if (!record) fatal("not found", [`no rollback matches "${id}"`]);
    const { env, config } = boot();
    if (!env.db) fatal("database_not_configured", env.dbIssues);
    const log = createLogger(env.logLevel);
    const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
    const ctx = createContext(env, config, tracer, log);
    const { verifyStoredRollback } = await import("./guard/rollback/inspect.ts");
    const { formatRollbackVerify } = await import("./guard/rollback/verify.ts");
    const result = await verifyStoredRollback(ctx, record.decisionId, { allowLossy: args.values["allow-lossy"] === true });
    await tracer.close();
    if (!result.ok) fatal(result.code, [result.message]);
    if (args.values.json) {
      process.stdout.write(JSON.stringify({
        decision_id: result.decision_id,
        id: result.id,
        status: result.status,
        drifted: result.drifted,
        rows: result.rows,
        table: result.table,
        scope: result.scope,
        ...(result.rollback_fidelity !== undefined ? { rollback_fidelity: result.rollback_fidelity } : {}),
        ...(result.relaxed_not_null_for_lossy_restore !== undefined ? { relaxed_not_null_for_lossy_restore: result.relaxed_not_null_for_lossy_restore } : {}),
        ...(result.code ? { code: result.code } : {}),
        ...(result.can_revert !== undefined ? { can_revert: result.can_revert } : {}),
        ...(result.warning ? { warning: result.warning } : {}),
        ...(result.failed_invariants ? { failed_invariants: result.failed_invariants } : {}),
      }) + "\n");
      return;
    }
    process.stdout.write(formatRollbackVerify(result));
    return;
  }
  if (action === "task") {
    const args = parseArgs({
      args: argv.slice(1),
      options: {
        sql: { type: "boolean" },
        apply: { type: "boolean" },
        "allow-partial": { type: "boolean" },
        "allow-lossy": { type: "boolean" },
        json: { type: "boolean" },
        "principal-id": { type: "string" },
        "agent-id": { type: "string" },
      },
      allowPositionals: true,
    });
    const rawTaskId = args.positionals[0];
    if (!rawTaskId) fatal("missing task_id", ["usage: claix rollback task <task_id> [--sql] [--apply] [--allow-partial] [--allow-lossy] [--json]"]);
    const { parseTaskId } = await import("./guard/tenant.ts");
    const parsedTask = parseTaskId(rawTaskId);
    if (!parsedTask || parsedTask === "invalid") fatal("invalid_task_id", ["task_id is empty, too long, or contains control characters."]);
    const taskId = parsedTask;
    const { env, config } = boot();
    if (!env.db) fatal("database_not_configured", env.dbIssues);
    const log = createLogger(env.logLevel);
    const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
    const ctx = createContext(env, config, tracer, log);
    const task = await import("./guard/rollback/task.ts");
    const { bindIdentity, withBoundIdentity } = await import("./identity-bind.ts");
    const cliIdentity = args.values["principal-id"] || args.values["agent-id"]
      ? bindIdentity(ctx, { principalId: args.values["principal-id"] ?? null, agentId: args.values["agent-id"] ?? null }, { requirePrincipal: false })
      : null;
    const withCliIdentity = <T>(work: () => T) => cliIdentity ? withBoundIdentity(ctx, cliIdentity, cliIdentity.tenant, work) : work();
    if (args.values.apply) {
      const result = await withCliIdentity(() => task.applyTaskRollback(ctx, taskId, { allowPartial: args.values["allow-partial"] === true, allowLossy: args.values["allow-lossy"] === true, requireAllowApply: false }));
      await tracer.close();
      if (!result.ok) {
        if (args.values.json) process.stdout.write(JSON.stringify(result) + "\n");
        fatal(result.code, [result.message, ...("failed_step" in result && result.failed_step ? [JSON.stringify(result.failed_step)] : [])]);
      }
      process.stdout.write(args.values.json ? JSON.stringify(result) + "\n" : `applied task ${taskId} (${result.steps} step(s), ${result.execution_model})\n`);
      return;
    }
    const shown = await task.showTaskRollback(ctx, taskId, { sql: args.values.sql === true });
    if (!shown.ok) {
      await tracer.close();
      fatal(shown.code, [shown.message]);
    }
    if (args.values.sql) {
      await tracer.close();
      process.stdout.write(shown.sql ?? "");
      return;
    }
    const verified = await withCliIdentity(() => task.verifyTaskRollback(ctx, taskId, { allowPartial: args.values["allow-partial"] === true, allowLossy: args.values["allow-lossy"] === true }));
    await tracer.close();
    if (args.values.json) {
      process.stdout.write(JSON.stringify({ ...shown, verify: verified }) + "\n");
      return;
    }
    process.stdout.write(`task ${taskId} status=${shown.status} coverage=${shown.complete_coverage} steps=${shown.steps.length} execution_model=${shown.execution_model}\n`);
    process.stdout.write(verified.ok ? "ready_to_revert\n" : `${verified.code}: ${verified.message}${"failed_step" in verified && verified.failed_step ? ` ${JSON.stringify(verified.failed_step)}` : ""}\n`);
    return;
  }
  if (action === "apply") {
    const args = parseArgs({
      args: argv.slice(1),
      options: { json: { type: "boolean" }, yes: { type: "boolean" }, "allow-lossy": { type: "boolean" }, "principal-id": { type: "string" }, "agent-id": { type: "string" } },
      allowPositionals: true,
    });
    const id = args.positionals[0];
    if (!id) fatal("missing id", ["usage: claix rollback apply <id> --yes [--json] [--allow-lossy]"]);
    if (!args.values.yes) fatal("confirmation required", ["re-run with --yes to apply the rollback"]);
    const { env, config } = boot();
    if (!env.db) fatal("database_not_configured", env.dbIssues);
    const log = createLogger(env.logLevel);
    const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
    const ctx = createContext(env, config, tracer, log);
    const { applyRollback } = await import("./guard/rollback/apply.ts");
    const { bindIdentity, withBoundIdentity } = await import("./identity-bind.ts");
    const cliIdentity = args.values["principal-id"] || args.values["agent-id"]
      ? bindIdentity(ctx, { principalId: args.values["principal-id"] ?? null, agentId: args.values["agent-id"] ?? null }, { requirePrincipal: false })
      : null;
    const result = await (cliIdentity
      ? withBoundIdentity(ctx, cliIdentity, cliIdentity.tenant, () => applyRollback(ctx, id, { requireAllowApply: false, allowLossy: args.values["allow-lossy"] === true }))
      : applyRollback(ctx, id, { requireAllowApply: false, allowLossy: args.values["allow-lossy"] === true }));
    if (!result.ok) {
      if (args.values.json) process.stdout.write(JSON.stringify(result) + "\n");
      fatal(result.code, [result.message, ...(result.drifted ? [JSON.stringify(result.drifted)] : [])]);
    }
    if (args.values.json) {
      process.stdout.write(JSON.stringify(result) + "\n");
      return;
    }
    process.stdout.write(`applied ${result.decision_id} (${result.rows} row(s))\n`);
    return;
  }
  if (action === "rm") {
    const id = argv[1];
    if (!id) fatal("missing id", ["usage: claix rollback rm <id>"]);
    try {
      if (!store.removeRollback(root, id)) fatal("not found", [`no rollback matches "${id}"`]);
    } catch (error) {
      if (error instanceof store.AmbiguousRollbackId) {
        fatal("ambiguous id", [`"${id}" matches ${error.matches.join(", ")}`]);
      }
      throw error;
    }
    process.stdout.write(`removed ${id}\n`);
    return;
  }
  if (action === "prune") {
    const args = parseArgs({
      args: argv.slice(1),
      options: {
        "older-than": { type: "string" },
      },
      allowPositionals: false,
    });
    const olderThan = args.values["older-than"];
    if (!olderThan) fatal("missing --older-than", ["example: claix rollback prune --older-than 1d"]);
    const removed = store.pruneRollbacks(root, { olderThan, maxStorageMb: config.rollback.maxStorageMb });
    process.stdout.write(`pruned ${removed} rollback(s)\n`);
    return;
  }
  if (action === "clear") {
    const removed = store.clearRollbacks(root);
    process.stdout.write(`cleared ${removed} rollback(s)\n`);
    return;
  }
  fatal(`unknown rollback action "${action}"`, ["see: claix rollback help"]);
}

async function start() {
  maybeVersionCheck("serve");
  const { env, config } = boot();
  const { enablePersistentPools } = await import("./db/target.ts");
  enablePersistentPools();
  const log = createLogger(env.logLevel);
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  const ctx = createContext(env, config, tracer, log);
  const store = await rollbackStore();
  store.maybeAutoPrune(store.resolveRollbackRoot(env.dataDir, config.rollback.dir), config.rollback);
  const { createApp } = await import("./server.ts");
  const { serve } = await import("@hono/node-server");
  const app = createApp(ctx);
  const server = serve({ fetch: app.fetch, hostname: env.bind, port: env.port }, (info) => {
    log.info("server.listening", {
      url: `http://${env.bind.includes(":") ? `[${env.bind}]` : env.bind}:${info.port}`,
      version: VERSION,
      routes: config.routes.length,
      agents: config.agents.length,
      guards: config.guards.length,
      database: !env.db ? "not configured" : env.db.engine === "sqlite" ? `sqlite://${env.db.path}` : `${env.db.engine}://${env.db.host}:${env.db.port}/${env.db.database}`,
    });
    if (!env.db) log.warn("database.not_configured", { issues: env.dbIssues });
  });
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    log.info("server.stopping");
    // Stop accepting connections, let in-flight writes and applies finish, then
    // close the database pools. A hard exit only after a generous grace period.
    const grace = setTimeout(() => {
      log.warn("server.forced_exit", { reason: "in-flight requests did not finish in 30s" });
      process.exit(1);
    }, 30_000);
    grace.unref();
    server.close(() => {
      void (async () => {
        try {
          const targets = await import("./db/target.ts") as Record<string, unknown>;
          if (typeof targets.closeAllTargets === "function") await (targets.closeAllTargets as () => Promise<void>)();
        } catch (error) {
          log.warn("server.close_failed", { detail: error instanceof Error ? error.message.slice(0, 200) : "unknown" });
        }
        ctx.approvals.close();
        const { closeRollbackStores } = await import("./guard/rollback/store.ts");
        closeRollbackStores();
        const { flushOtlp } = await import("./telemetry/otlp.ts");
        await flushOtlp();
        await tracer.close();
        process.exit(0);
      })();
    });
    if (typeof (server as { closeIdleConnections?: () => void }).closeIdleConnections === "function") {
      (server as { closeIdleConnections: () => void }).closeIdleConnections();
    }
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

async function checkCommand(argv: string[]) {
  const args = parseArgs({
    args: argv,
    options: {
      sql: { type: "string" },
      params: { type: "string" },
      "dry-run": { type: "boolean" },
      "expected-witness": { type: "string" },
      "preview-id": { type: "string" },
      "task-id": { type: "string" },
      "principal-id": { type: "string" },
      "agent-id": { type: "string" },
      json: { type: "boolean" },
    },
    allowPositionals: false,
  });
  const sql = args.values.sql?.trim() ?? "";
  if (!sql) fatal("missing --sql", ["usage: claix check --sql <statement> [--params <json>] [--dry-run] [--expected-witness <sha256:...>] [--preview-id <id>] [--task-id <id>] [--json]"]);
  let params: unknown[] = [];
  if (args.values.params) {
    try {
      const parsed = JSON.parse(args.values.params);
      if (!Array.isArray(parsed)) fatal("invalid --params", ["--params must be a JSON array"]);
      params = parsed;
    } catch {
      fatal("invalid --params", ["--params must be a JSON array"]);
    }
  }
  const { env, config } = boot();
  if (!env.db) fatal("database_not_configured", env.dbIssues);
  const log = createLogger(env.logLevel);
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  const ctx = createContext(env, config, tracer, log);
  try {
    const { checkSql, parseCheckRequest } = await import("./guard/handler.ts");
    const result = await checkSql(ctx, parseCheckRequest({
      sql,
      params,
      dry_run: args.values["dry-run"] === true,
      expected_witness: args.values["expected-witness"],
      preview_id: args.values["preview-id"],
      task_id: args.values["task-id"],
    }), {
      taskId: args.values["task-id"] ?? null,
      identity: {
        principalId: args.values["principal-id"] ?? null,
        agentId: args.values["agent-id"] ?? null,
        tokenHeader: process.env.CLAIX_IDENTITY_TOKEN,
      },
    });
    if (args.values.json) process.stdout.write(`${JSON.stringify(result)}\n`);
    else {
      process.stdout.write(`${result.verdict}  ${result.code}  executed=${result.executed}${result.dry_run ? "  dry_run=true" : ""}\n`);
      if (result.changes_preview) process.stdout.write(`${JSON.stringify(result.changes_preview, null, 2)}\n`);
    }
    if (!result.allowed && !result.needs_approval) process.exitCode = 2;
  } finally {
    await tracer.close();
    ctx.approvals.close();
    const { closeRollbackStores } = await import("./guard/rollback/store.ts");
    closeRollbackStores();
  }
}

async function approvalsCommand(argv: string[]) {
  const action = argv[0];
  if (!action || action === "help" || action === "--help" || action === "-h") {
    process.stdout.write(`Usage:
  claix approvals list [--status pending|approved|rejected|redeemed]
  claix approvals show <decision_id>
  claix approvals approve <decision_id> [--note <text>]
  claix approvals reject <decision_id> [--note <text>]

Runs on this machine against CLAIX_DATA_DIR (the same store the server uses), so it
needs no key. Over HTTP the same actions are POST /approvals/:id/approve and /reject
with CLAIX_ADMIN_API_KEY.
`);
    return;
  }
  const { env } = boot();
  const { ApprovalStore, approvalView } = await import("./guard/approval.ts");
  const store = new ApprovalStore(path.join(env.dataDir, "approvals.sqlite"));
  if (!store.persistent) fatal("approval store not available", [`cannot open ${path.join(env.dataDir, "approvals.sqlite")}`]);
  const by = `cli:${process.env.USERNAME ?? process.env.USER ?? "operator"}`;
  try {
    if (action === "list") {
      const args = parseArgs({ args: argv.slice(1), options: { status: { type: "string" } }, allowPositionals: false });
      const status = args.values.status;
      if (status !== undefined && !["pending", "approved", "rejected", "redeemed"].includes(status)) fatal("invalid --status", ["pending, approved, rejected or redeemed"]);
      const items = store.list(status as "pending" | undefined, 100).map(approvalView);
      if (items.length === 0) return void process.stdout.write("no approvals\n");
      for (const item of items) {
        process.stdout.write(`${item.id}  ${item.status.padEnd(8)}  ${item.operation} ${item.table ?? "-"}  rows=${item.rows}  ${item.created_at}\n`);
      }
      return;
    }
    const id = argv[1];
    if (!id) fatal("missing id", [`usage: claix approvals ${action} <decision_id>`]);
    if (action === "show") {
      const record = store.get(id);
      if (!record) fatal("not found", [`no approval "${id}"`]);
      process.stdout.write(JSON.stringify(approvalView(record), null, 2) + "\n");
      return;
    }
    if (action === "approve" || action === "reject") {
      const args = parseArgs({ args: argv.slice(2), options: { note: { type: "string" } }, allowPositionals: false });
      const ok = action === "approve" ? store.approve(id, by, args.values.note ?? null) : store.reject(id, by, args.values.note ?? null);
      const record = store.get(id);
      if (!record) fatal("not found", [`no approval "${id}"`]);
      if (!ok) fatal("not pending", [`approval is ${record.status}`]);
      process.stdout.write(`${action === "approve" ? "approved" : "rejected"} ${id}\n`);
      return;
    }
    fatal(`unknown approvals action "${action}"`, ["see: claix approvals help"]);
  } finally {
    store.close();
  }
}

/** stdio MCP: the client owns the process, so there is no HTTP key to check and stdout is the protocol.
 * A cold start (no database, no YAML) still answers initialize and tools/list. */
function keygen(argv: string[]) {
  const roleFlag = argv.indexOf("--role");
  const role = roleFlag >= 0 ? argv[roleFlag + 1] : "";
  if (role !== "runtime" && role !== "admin") {
    fatal("claix keygen needs --role runtime|admin", ["example: claix keygen --role runtime"]);
  }
  const prefix = role === "admin" ? "claix_adm_" : "claix_rt_";
  process.stdout.write(`${prefix}${randomBytes(32).toString("base64url")}\n`);
}

async function startMcp(argv: string[] = []) {
  maybeVersionCheck("mcp");
  const admin = argv.includes("--admin");
  if (!process.env.CLAIX_API_KEY || process.env.CLAIX_API_KEY.trim().length < 16) {
    process.env.CLAIX_API_KEY = `stdio-${randomBytes(16).toString("hex")}`;
  }
  if (!admin) {
    // Default stdio is runtime: hide admin secrets from this process so a local
    // agent cannot pick them up from the environment.
    delete process.env.CLAIX_ADMIN_KEY;
    delete process.env.CLAIX_ADMIN_KEY_FILE;
    delete process.env.CLAIX_ADMIN_API_KEY;
    delete process.env.CLAIX_ADMIN_API_KEY_FILE;
  }
  let booted: ReturnType<typeof boot>;
  try {
    booted = boot();
  } catch (error) {
    const reason = error instanceof Error ? error.message.split("\n")[0] : "invalid environment";
    process.stderr.write(`claix: starting with no database and no config (${reason}).\n`);
    for (const key of ["CLAIX_DB_ENGINE", "CLAIX_DB_HOST", "CLAIX_DB_PORT", "CLAIX_DB_NAME", "CLAIX_DB_USER", "CLAIX_DB_PASSWORD", "CLAIX_DB_PASSWORD_FILE", "CLAIX_DB_PATH", "CLAIX_DB_SSL", "CLAIX_DB_SSL_CA", "CLAIX_DB_SCHEMA", "CLAIX_GUARD_UNMATCHED", "CLAIX_LOG_LEVEL", "CLAIX_PORT", "CLAIX_TRACES", "CLAIX_ALLOW_PRIVATE_DB", "CLAIX_ALLOW_DB_METADATA_IP", "USER_LLM_BASE_URL", "DATABASE_URL"]) {
      delete process.env[key];
    }
    process.env.CLAIX_CONFIG_DIR = path.join(tmpdir(), `claix-empty-${randomBytes(4).toString("hex")}`);
    booted = boot();
  }
  const { env, config } = booted;
  const { enablePersistentPools } = await import("./db/target.ts");
  enablePersistentPools();
  const log = createLogger(env.logLevel, (line) => process.stderr.write(line + "\n"));
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  const store = await rollbackStore();
  store.maybeAutoPrune(store.resolveRollbackRoot(env.dataDir, config.rollback.dir), config.rollback);
  if (admin && !env.apiKeys.some((item) => item.role === "admin")) {
    process.stderr.write("claix: mcp --admin needs CLAIX_ADMIN_API_KEY (or CLAIX_ADMIN_KEY) with a distinct admin secret.\n");
    process.exit(1);
  }
  const { serveMcpStdio } = await import("./mcp.ts");
  serveMcpStdio(createContext(env, config, tracer, log), admin ? "admin" : "runtime");
}

function applyPolicyTestDatabaseUrl(raw: string) {
  if (/^sqlite:/i.test(raw) || /^file:/i.test(raw)) {
    let file = raw.replace(/^sqlite:/i, "").replace(/^file:/i, "");
    if (file.startsWith("///")) file = file.slice(2);
    else if (file.startsWith("//")) file = file.slice(2);
    process.env.CLAIX_DB_ENGINE = "sqlite";
    process.env.CLAIX_DB_PATH = decodeURIComponent(file);
    return;
  }
  applyDatabaseUrl(raw);
}

async function policyTest(cwd: string, argv: string[]) {
  if (argv.includes("--red-team")) {
    const json = argv.includes("--json");
    const { maskSecrets } = await import("./guard/session.ts");
    const fail = (code: string, message: string, details: string[] = []): never => {
      const secrets = [process.env.CLAIX_DB_PASSWORD, process.env.CLAIX_API_KEY, process.env.CLAIX_ADMIN_API_KEY, process.env.CLAIX_ADMIN_KEY].filter((value): value is string => Boolean(value && value.length >= 4));
      const clean = (text: string) => secrets.reduce((acc, secret) => acc.split(secret).join("***"), maskSecrets(text)).slice(0, 500);
      if (json) process.stdout.write(`${JSON.stringify({ ok: false, error: { code, message: clean(message), details: details.map(clean) } }, null, 2)}\n`);
      else fatal(clean(message), details.map(clean));
      process.exit(1);
    };
    const configDir = path.resolve(cwd, process.env.CLAIX_CONFIG_DIR ?? "./claix");
    let config;
    try {
      const schema = process.env.CLAIX_DB_ENGINE === "sqlite" ? (process.env.CLAIX_DB_SCHEMA ?? "main") : (process.env.CLAIX_DB_SCHEMA ?? "public");
      config = loadConfig(process.env.CLAIX_CONFIG_DIR || configDir, schema);
    } catch (error) {
      if (error instanceof ConfigError) return fail("invalid_policy", "invalid config", error.issues.map((issue) => `${issue.file}: ${issue.message}`));
      throw error;
    }
    const { runRedTeam, formatRedTeamReport } = await import("./red-team-run.ts");
    const report = await runRedTeam(config);
    process.stdout.write(json ? `${JSON.stringify(report, null, 2)}\n` : formatRedTeamReport(report));
    process.exitCode = report.ok ? 0 : 1;
    return;
  }
  const json = argv.includes("--json");
  const bail = argv.includes("--bail");
  const passWithNoTests = argv.includes("--pass-with-no-tests");
  const { maskSecrets } = await import("./guard/session.ts");
  const { emptyPolicyTestReport, formatPolicyTestJson, formatPolicyTestReport } = await import("./policy-test/format.ts");
  const { policyTestExitCode, runPolicyTests } = await import("./policy-test/engine.ts");
  const fail = (code: string, message: string, details: string[] = []): never => {
    const secrets = [process.env.CLAIX_DB_PASSWORD, process.env.CLAIX_API_KEY, process.env.CLAIX_ADMIN_API_KEY, process.env.CLAIX_ADMIN_KEY].filter((value): value is string => Boolean(value && value.length >= 4));
    const clean = (text: string) => secrets.reduce((acc, secret) => acc.split(secret).join("***"), maskSecrets(text))
      .replace(/([?&](?:password|pwd|passwd|pass|sslpassword|secret|token)=)[^&\s]*/gi, "$1***")
      .slice(0, 500);
    const report = emptyPolicyTestReport({ code, message: clean(message), details: details.map(clean) });
    process.stdout.write(json ? formatPolicyTestJson(report) : formatPolicyTestReport(report));
    process.exit(1);
  };
  const valueOf = (flag: string) => {
    const index = argv.indexOf(flag);
    return index >= 0 ? argv[index + 1] : undefined;
  };
  const known = new Set(["--json", "--bail", "--pass-with-no-tests", "--database-url", "--filter"]);
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--database-url" || arg === "--filter") {
      if (!argv[i + 1] || argv[i + 1].startsWith("--")) return fail("unknown_option", `${arg} needs a value.`);
      i += 1;
      continue;
    }
    if (arg.startsWith("--")) {
      if (!known.has(arg)) return fail("unknown_option", `unknown option ${arg}`, ["claix test takes [target_path], --database-url, --filter, --bail, --pass-with-no-tests and --json."]);
      continue;
    }
    positional.push(arg);
  }
  if (positional.length > 1) return fail("unknown_option", "claix test takes at most one target_path.");
  const databaseUrl = valueOf("--database-url");
  const filter = valueOf("--filter");
  try {
    if (databaseUrl) applyPolicyTestDatabaseUrl(databaseUrl);
  } catch (error) {
    return fail("invalid_database_url", error instanceof Error ? error.message : "invalid database URL");
  }

  const configDir = path.resolve(cwd, process.env.CLAIX_CONFIG_DIR ?? "./claix");
  let env;
  let config;
  try {
    env = readEnv();
    const schema = env.db ? defaultSchemaFor(env.db) : "main";
    config = loadConfig(env.configDir || configDir, schema);
  } catch (error) {
    if (error instanceof EnvError) return fail("invalid_environment", "invalid environment", error.issues);
    if (error instanceof ConfigError) return fail("invalid_policy", "invalid config", error.issues.map((issue) => `${issue.file}: ${issue.message}`));
    throw error;
  }

  const live = Boolean(databaseUrl);
  if (live) {
    if (!env.db) return fail("database_not_configured", "database not configured", env.dbIssues);
    const target = { settings: env.db, policy: env.ssrf };
    try {
      const [{ validateRoutes }, { validateGuards }] = await Promise.all([
        import("./retrieve/validate.ts"),
        import("./guard/validate.ts"),
      ]);
      const lines = [
        ...(await validateRoutes(target, config.routes)).map((report) => ({ label: `route ${report.route}`, ...report })),
        ...(await validateGuards(target, config.guards)).map((report) => ({ label: `rule ${report.rule}`, ...report })),
      ];
      const failed = lines.filter((line) => !line.ok);
      if (failed.length) {
        return fail("invalid_policy", "project policies do not fit the live schema", failed.map((line) => `${line.label}: ${line.issues.join("; ")}`));
      }
    } catch (error) {
      const { describeDbError } = await import("./guard/session.ts");
      const info = describeDbError(error);
      return fail("connection_failed", `claix test could not read the database (${info.code}): ${info.message}`);
    }
  }

  const { discoverPolicyTests, loadPolicySuites, createPolicyTestHost } = await import("./policy-test-run.ts");
  const discovered = discoverPolicyTests(cwd, positional[0], config.dir);
  let suites;
  try {
    suites = loadPolicySuites(discovered.files, cwd);
  } catch (error) {
    const details = error instanceof Error ? error.message.split("\n") : [String(error)];
    return fail("invalid_test_schema", "invalid policy test suite", details);
  }

  const host = createPolicyTestHost({
    config,
    mode: live ? "live" : "ephemeral",
    target: live && env.db ? { settings: env.db, policy: env.ssrf } : undefined,
  });
  let report;
  try {
    report = await runPolicyTests({
      suites,
      host,
      mode: live ? "live" : "ephemeral",
      filter,
      bail,
      passWithNoTests,
      searched: discovered.searched,
    });
  } catch (error) {
    const { describeDbError } = await import("./guard/session.ts");
    const info = describeDbError(error);
    return fail("connection_failed", `claix test could not read the database (${info.code}): ${info.message}`);
  }
  process.stdout.write(json ? formatPolicyTestJson(report) : formatPolicyTestReport(report));
  process.exitCode = policyTestExitCode(report);
}

async function main(argv: string[]) {
  const command = argv[0] ?? "serve";
  const cwd = process.cwd();
  if (command === "help" || command === "--help" || command === "-h") return void process.stdout.write(HELP + "\n");
  if (command === "version" || command === "--version" || command === "-v") return void process.stdout.write(VERSION + "\n");
  if (command === "init") return init(cwd, argv.slice(1));
  if (command === "demo") {
    const { demoCommand } = await import("./demo/run.ts");
    return await demoCommand(argv.slice(1));
  }
  loadDotEnv(cwd);
  const ddlFlag = argv.indexOf("--ddl-dsn");
  if (ddlFlag >= 0 && argv[ddlFlag + 1]) process.env.CLAIX_DDL_DSN = argv[ddlFlag + 1];
  if (command === "serve") return start();
  if (command === "mcp") {
    if (argv[1] === "help" || argv[1] === "--help" || argv[1] === "-h") return void process.stdout.write(HELP + "\n");
    return startMcp(argv.slice(1));
  }
  if (command === "keygen") return keygen(argv.slice(1));
  if (command === "check") return await checkCommand(argv.slice(1));
  if (command === "validate") return await validate();
  if (command === "doctor") return await doctor(argv.slice(1));
  if (command === "test") return await policyTest(cwd, argv.slice(1));
  if (command === "rollback") return await rollbackCommand(cwd, argv.slice(1));
  if (command === "approvals") return await approvalsCommand(argv.slice(1));
  process.stderr.write(`Unknown command "${command}".\n\n${HELP}\n`);
  process.exit(2);
}

const argv = process.argv.slice(2);
const longLived = argv[0] === "serve" || argv[0] === "mcp" || (argv[0] === "demo" && (argv.includes("--serve") || argv.includes("--mcp")));

main(argv).then(async () => {
  if (longLived) return;
  const { closeAllTargets } = await import("./db/target.ts");
  await closeAllTargets();
}).catch(async (error) => {
  process.stderr.write(`claix: ${error instanceof Error ? error.message : String(error)}\n`);
  if (!longLived) {
    try {
      const { closeAllTargets } = await import("./db/target.ts");
      await closeAllTargets();
    } catch {
      // The process is exiting.
    }
  }
  process.exit(1);
});
