#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { parseEnv } from "node:util";
import { serve } from "@hono/node-server";
import { ConfigError, defaultSchemaFor, loadConfig } from "./config/index.ts";
import { createContext, createLogger } from "./context.ts";
import { EnvError, readEnv } from "./env.ts";
import { validateGuards } from "./guard/validate.ts";
import { validateRoutes } from "./retrieve/validate.ts";
import { serveMcpStdio } from "./mcp.ts";
import { createApp } from "./server.ts";
import { Tracer } from "./trace.ts";
import { VERSION } from "./version.ts";

const HELP = `claix ${VERSION}: controlled database access for AI agents

Usage:
  claix init              Create .env (with a fresh CLAIX_API_KEY) and the claix/ config folders
  claix serve             Start the HTTP server
  claix mcp               Serve the MCP tools over stdin/stdout (for clients that launch a process)
  claix validate          Check config files, then every route and guard rule against the live database
  claix version           Print the version

Configuration comes from the environment. A .env file in the current directory is
read first; variables already set in the environment win.

Docs: https://github.com/claix-dev/claix-core`;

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

const ENV_TEMPLATE = (key: string) => `# Claix Core. Every variable is documented in README.md.
CLAIX_API_KEY=${key}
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

# Optional. Only needed for open questions, razonada answers, guard authoring and data maps.
# Guard checks and fixed routes never call a model.
# USER_LLM_KEY=
# USER_LLM_BASE_URL=http://localhost:11434/v1
# USER_LLM_MODEL=llama3.1
`;

function init(cwd: string) {
  const envFile = path.join(cwd, ".env");
  const created: string[] = [];
  if (existsSync(envFile)) {
    process.stdout.write(".env already exists, leaving it untouched.\n");
  } else {
    const key = `claix_${randomBytes(32).toString("base64url")}`;
    writeFileSync(envFile, ENV_TEMPLATE(key), { mode: 0o600 });
    created.push(".env");
  }
  for (const dir of ["claix/routes", "claix/agents", "claix/guards"]) {
    const full = path.join(cwd, dir);
    if (!existsSync(full)) {
      mkdirSync(full, { recursive: true });
      created.push(`${dir}/`);
    }
  }
  if (created.length) process.stdout.write(`Created ${created.join(", ")}\n`);
  process.stdout.write("Next: fill in CLAIX_DB_* in .env, add YAML files under claix/, then run `claix serve`.\n");
}

async function validate() {
  const { env, config } = boot();
  const counts = `${config.routes.length} route(s), ${config.agents.length} agent(s), ${config.guards.length} guard(s)`;
  process.stdout.write(`config ok: ${counts} in ${config.dir}${config.exists ? "" : " (folder not found, nothing loaded)"}\n`);
  if (!env.db) {
    process.stdout.write(`database: not configured. ${env.dbIssues.join(" ")} Skipping live checks.\n`);
    return;
  }
  const target = { settings: env.db, policy: env.ssrf };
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

function start() {
  const { env, config } = boot();
  const log = createLogger(env.logLevel);
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  const ctx = createContext(env, config, tracer, log);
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
  const stop = () => {
    log.info("server.stopping");
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5_000).unref();
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

/** stdio MCP: the client owns the process, so there is no HTTP key to check and stdout is the protocol.
 * A cold start (no database, no YAML) still answers initialize and tools/list. */
function startMcp() {
  if (!process.env.CLAIX_API_KEY || process.env.CLAIX_API_KEY.trim().length < 16) {
    process.env.CLAIX_API_KEY = `stdio-${randomBytes(16).toString("hex")}`;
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
  const log = createLogger(env.logLevel, (line) => process.stderr.write(line + "\n"));
  const tracer = new Tracer(env.dataDir, env.traces, (message) => log.warn("trace", { message }));
  serveMcpStdio(createContext(env, config, tracer, log));
}

async function main(argv: string[]) {
  const command = argv[0] ?? "serve";
  const cwd = process.cwd();
  if (command === "help" || command === "--help" || command === "-h") return void process.stdout.write(HELP + "\n");
  if (command === "version" || command === "--version" || command === "-v") return void process.stdout.write(VERSION + "\n");
  if (command === "init") return init(cwd);
  loadDotEnv(cwd);
  if (command === "serve") return start();
  if (command === "mcp") return startMcp();
  if (command === "validate") return await validate();
  process.stderr.write(`Unknown command "${command}".\n\n${HELP}\n`);
  process.exit(2);
}

main(process.argv.slice(2)).catch((error) => {
  process.stderr.write(`claix: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
