// Core side of `claix test`: discover suites, open READ ONLY sessions, and call the
// real Retrieve and Guard engines. Never writes execute_on_allow DML, traces or
// rollback artifacts.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { AgentConfig } from "./config/agents.ts";
import { activeRules } from "./config/guards.ts";
import type { CoreConfig } from "./config/index.ts";
import type { RouteConfig } from "./config/routes.ts";
import type { DbSettings } from "./env.ts";
import { MemoryActionWindowStore } from "./guard/action-window.ts";
import { check, type Decision, type StoredRule } from "./guard/check.ts";
import { executeOnAllowFor } from "./guard/execute.ts";
import { dialectOf, sqliteSession, withGuardSession } from "./guard/session.ts";
import { resolveGuardTenant } from "./guard/tenant.ts";
import { enforceScope, routeAllowed } from "./retrieve/answer.ts";
import { bindFixedSql } from "./retrieve/fixed-sql.ts";
import { MAX_ROWS, runSelect, type QueryResult } from "./retrieve/run.ts";
import { parseTenantConfValue, parseTenantVarsValue, resolveRuntimeScope } from "./retrieve/scope-resolve.ts";
import { skipLineComment } from "./sql/line-comment.ts";
import { validateMysqlRetrieveSql } from "./retrieve/sql-guard-mysql.ts";
import { validateSqlServerRetrieveSql } from "./retrieve/sql-guard-sqlserver.ts";
import { validateSqliteRetrieveSql } from "./retrieve/sql-guard-sqlite.ts";
import { validateRetrieveSql } from "./retrieve/sql-guard.ts";
import type { Target } from "./db/target.ts";
import { parsePolicyTestYaml, PolicyTestSchemaError } from "./policy-test/schema.ts";
import type {
  GuardActual,
  GuardCase,
  GuardDecision,
  ParsedPolicySuite,
  PolicyTestHost,
  PolicyTestMode,
  PolicyTestSuiteSession,
  RetrieveActual,
  RetrieveCase,
} from "./policy-test/types.ts";

const TEST_FILE = /\.test\.ya?ml$/i;

export type DiscoveredTests = { files: string[]; searched: string };

export function discoverPolicyTests(cwd: string, targetPath: string | undefined, configDir: string): DiscoveredTests {
  const searched = targetPath ? path.resolve(cwd, targetPath) : path.join(configDir, "tests");
  if (!existsSync(searched)) return { files: [], searched };
  const stat = statSync(searched);
  if (stat.isFile()) {
    return { files: TEST_FILE.test(searched) ? [searched] : [], searched };
  }
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir).sort()) {
      const full = path.join(dir, entry);
      const info = statSync(full);
      if (info.isDirectory()) walk(full);
      else if (info.isFile() && TEST_FILE.test(entry)) files.push(full);
    }
  };
  walk(searched);
  files.sort((a, b) => a.localeCompare(b));
  return { files, searched };
}

export function loadPolicySuites(files: string[], cwd: string): ParsedPolicySuite[] {
  const suites: ParsedPolicySuite[] = [];
  const issues: { file: string; line?: number; field: string; message: string }[] = [];
  for (const file of files) {
    const relative = path.relative(cwd, file).replace(/\\/g, "/") || file;
    try {
      suites.push(parsePolicyTestYaml(readFileSync(file, "utf8"), relative));
    } catch (error) {
      if (error instanceof PolicyTestSchemaError) issues.push(...error.issues);
      else issues.push({ file: relative, field: "document", message: error instanceof Error ? error.message : String(error) });
    }
  }
  if (issues.length) throw new PolicyTestSchemaError(issues);
  return suites;
}

function serialize(value: unknown, depth: number): unknown {
  if (value == null) return null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.toISOString();
  if (value instanceof Uint8Array) return value.byteLength > 256 ? { binary_bytes: value.byteLength } : Array.from(value);
  if (depth > 6) return null;
  if (Array.isArray(value)) return value.slice(0, 100).map((item) => serialize(item, depth + 1));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) out[key] = serialize(item, depth + 1);
    return out;
  }
  return String(value);
}

function shape(list: Record<string, unknown>[]): QueryResult {
  return {
    rows: list.slice(0, MAX_ROWS).map((row) => serialize(row, 0) as Record<string, unknown>),
    truncated: list.length > MAX_ROWS,
  };
}

function wrapSelect(engine: string, sql: string): string {
  return engine === "sqlserver"
    ? `SET NOCOUNT ON; SELECT TOP (${MAX_ROWS + 1}) * FROM (${sql}) AS claix_q`
    : `select * from (${sql}) as claix_q limit ${MAX_ROWS + 1}`;
}

type MemoryDb = {
  db: DatabaseSync;
  query: (sql: string, params?: unknown[]) => Record<string, unknown>[];
};

function memoryReader(memory: MemoryDb) {
  return {
    query(sql: string, paramsOrMode: unknown[] | "select" | "internal" = [], mode: "select" | "internal" = "select") {
      const params = Array.isArray(paramsOrMode) ? paramsOrMode : [];
      const resolved = Array.isArray(paramsOrMode) ? mode : paramsOrMode;
      const text = sql.trim().replace(/^\(+/, "").trim();
      const explainPlan = /^explain\s+query\s+plan\s+(select|with)\b/i.test(text) && !/\banalyze\b/i.test(text);
      const head = /^(select|with|pragma)\b/i.exec(text)?.[1]?.toLowerCase() ?? "";
      if (resolved === "select" && head !== "select" && head !== "with" && !explainPlan) {
        throw Object.assign(new Error("write"), { code: "SQLITE_WRITE" });
      }
      if (resolved === "internal" && head !== "select" && head !== "with" && head !== "pragma" && !explainPlan) {
        throw Object.assign(new Error("write"), { code: "SQLITE_WRITE" });
      }
      return [memory.query(sql, params)] as [Record<string, unknown>[]];
    },
  };
}

const SCHEMA_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SKIP_SCHEMAS = new Set(["main", "temp", "sqlite"]);

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function schemaOf(qualified: string): string | null {
  const dot = qualified.indexOf(".");
  if (dot <= 0) return null;
  return qualified.slice(0, dot);
}

export function policySchemas(config: CoreConfig): string[] {
  const found = new Set<string>();
  const add = (name: string | null | undefined) => {
    if (!name) return;
    const schema = name.toLowerCase();
    if (!SKIP_SCHEMAS.has(schema) && SCHEMA_NAME.test(name)) found.add(name);
  };
  add(config.defaultSchema);
  for (const route of config.routes) {
    for (const table of route.tables) add(schemaOf(table.name));
  }
  for (const guard of config.guards) {
    for (const rule of guard.rules) {
      for (const name of rule.rule.applies_to) add(schemaOf(name));
    }
  }
  for (const agent of config.agents) {
    if (!agent.scope) continue;
    for (const table of agent.scope.tables.keys()) add(schemaOf(table));
  }
  return [...found].sort((a, b) => a.localeCompare(b));
}

function rewriteOutsideLiterals(sql: string, rewrite: (chunk: string) => string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1] ?? "";
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      let chunk = ch;
      i += 1;
      while (i < sql.length) {
        chunk += sql[i];
        if (sql[i] === quote && sql[i + 1] === quote) {
          chunk += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      out += chunk;
      continue;
    }
    if (ch === "-" && next === "-") {
      const end = skipLineComment(sql, i);
      out += sql.slice(i, end);
      i = end;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = sql.indexOf("*/", i + 2);
      const chunk = end < 0 ? sql.slice(i) : sql.slice(i, end + 2);
      out += chunk;
      i += chunk.length;
      continue;
    }
    let j = i + 1;
    while (j < sql.length && !["'", '"', "`", "-", "/"].includes(sql[j])) j += 1;
    out += rewrite(sql.slice(i, j));
    i = j;
  }
  return out;
}

export class PlaceholderRewriteError extends Error {
  readonly code = "placeholder_out_of_range";
  constructor(message: string) {
    super(message);
    this.name = "PlaceholderRewriteError";
  }
}

export type BoundPlaceholders = { sql: string; params: unknown[]; rewritten: boolean };

/** Postgres `$N` placeholders become SQLite `?` outside strings and comments.
 * `params` is remapped by appearance: `$2` before `$1` binds `params[1]` then `params[0]`,
 * and a repeated `$1` duplicates `params[0]`. */
export function rewritePgPlaceholders(sql: string, params: unknown[] = []): BoundPlaceholders {
  const bound: unknown[] = [];
  let rewritten = false;
  const next = rewriteOutsideLiterals(sql, (chunk) => chunk.replace(/\$([1-9][0-9]*)/g, (_, digits: string) => {
    rewritten = true;
    const index = Number(digits) - 1;
    if (index >= params.length) {
      throw new PlaceholderRewriteError(
        `Postgres placeholder $${digits} is out of range for ${params.length} parameter(s).`,
      );
    }
    bound.push(params[index]);
    return "?";
  }));
  return { sql: next, params: rewritten ? bound : params, rewritten };
}

function rewriteSchemaSql(sql: string, schemas: string[]): string {
  if (!schemas.length) return sql;
  const names = schemas.map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const qualified = new RegExp(`\\b(?:${names})\\.`, "gi");
  return rewriteOutsideLiterals(sql, (chunk) => chunk.replace(qualified, ""));
}

function rewriteQualifiedName(name: string, schemas: Set<string>): string {
  const schema = schemaOf(name);
  if (!schema || !schemas.has(schema.toLowerCase())) return name;
  return `main.${name.slice(schema.length + 1)}`;
}

function rewriteExpr(node: unknown, schemas: Set<string>): unknown {
  if (Array.isArray(node)) return node.map((item) => rewriteExpr(item, schemas));
  if (!node || typeof node !== "object") return node;
  const record = node as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    out[key] = key === "table" && typeof value === "string" ? rewriteQualifiedName(value, schemas) : rewriteExpr(value, schemas);
  }
  return out;
}

function rewriteRulesForMain(rules: StoredRule[], schemas: string[]): StoredRule[] {
  if (!schemas.length) return rules;
  const set = new Set(schemas.map((name) => name.toLowerCase()));
  return rules.map((rule) => ({
    ...rule,
    rule: {
      ...rule.rule,
      applies_to: rule.rule.applies_to.map((name) => name === "*" ? name : rewriteQualifiedName(name, set)),
      deny_when: rewriteExpr(rule.rule.deny_when, set) as StoredRule["rule"]["deny_when"],
      needs_approval_when: rule.rule.needs_approval_when
        ? rewriteExpr(rule.rule.needs_approval_when, set) as StoredRule["rule"]["needs_approval_when"]
        : rule.rule.needs_approval_when,
    },
  }));
}

function attachPolicySchemas(db: DatabaseSync, schemas: string[]) {
  for (const schema of schemas) {
    db.exec(`ATTACH DATABASE ':memory:' AS ${quoteIdent(schema)}`);
  }
}

function mirrorAttachedTables(db: DatabaseSync, schemas: string[]) {
  const mainTables = new Set(
    (db.prepare(`SELECT name FROM main.sqlite_master WHERE type IN ('table', 'view')`).all() as { name: string }[])
      .map((row) => row.name.toLowerCase()),
  );
  for (const schema of schemas) {
    const objects = db.prepare(
      `SELECT type, name, sql FROM ${quoteIdent(schema)}.sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'view' THEN 1 WHEN 'index' THEN 2 ELSE 3 END, name`,
    ).all() as { type: string; name: string; sql: string }[];
    for (const object of objects) {
      if (object.type === "table" && !mainTables.has(object.name.toLowerCase())) {
        db.exec(object.sql);
        db.exec(`INSERT INTO main.${quoteIdent(object.name)} SELECT * FROM ${quoteIdent(schema)}.${quoteIdent(object.name)}`);
        mainTables.add(object.name.toLowerCase());
      } else if (object.type !== "table") {
        try {
          db.exec(object.sql);
        } catch {
          // Indexes and triggers that already exist on main stay as the fixture left them.
        }
      }
    }
  }
}

function openMemory(fixturesSql: string | null, schemas: string[]): MemoryDb {
  const db = new DatabaseSync(":memory:");
  try {
    attachPolicySchemas(db, schemas);
    if (fixturesSql) db.exec(fixturesSql);
    mirrorAttachedTables(db, schemas);
    db.exec("PRAGMA query_only = ON");
  } catch (error) {
    db.close();
    throw error;
  }
  return {
    db,
    query(sql, params = []) {
      const stmt = db.prepare(sql);
      const rows = params.length ? stmt.all(...params as never[]) : stmt.all();
      return rows as Record<string, unknown>[];
    },
  };
}

function inferWrite(sql: string): { operation: string; table: string | null } {
  const text = sql.trim().replace(/;+\s*$/u, "");
  const update = /^update\s+(?:only\s+)?(?:["`\[]?[\w$]+["`\]]?\.)?["`\[]?([\w$]+)["`\]]?/i.exec(text);
  if (update) return { operation: "update", table: update[1] };
  const insert = /^insert\s+(?:or\s+\w+\s+)?into\s+(?:["`\[]?[\w$]+["`\]]?\.)?["`\[]?([\w$]+)["`\]]?/i.exec(text);
  if (insert) return { operation: "insert", table: insert[1] };
  const del = /^delete\s+from\s+(?:["`\[]?[\w$]+["`\]]?\.)?["`\[]?([\w$]+)["`\]]?/i.exec(text);
  if (del) return { operation: "delete", table: del[1] };
  return { operation: "update", table: null };
}

function decisionOf(result: Decision): GuardDecision {
  if (result.needsApproval) return "needs_approval";
  if (result.allowed) return "allow";
  return "deny";
}

function retrieveDenied(code: string, reason: string): RetrieveActual {
  return { allowed: false, code, reason, row_count: 0, columns: [], rows: [] };
}

function retrieveAllowed(result: QueryResult): RetrieveActual {
  const columns = result.rows[0] ? Object.keys(result.rows[0]) : [];
  return { allowed: true, code: null, reason: null, row_count: result.rows.length, columns, rows: result.rows };
}

function pickAgent(config: CoreConfig, testCase: RetrieveCase): AgentConfig | { error: RetrieveActual } {
  if (testCase.agent) {
    const found = config.agents.find((agent) => agent.name === testCase.agent);
    if (!found) return { error: retrieveDenied("agent_not_found", `Agent "${testCase.agent}" is not configured.`) };
    if (!found.active) return { error: retrieveDenied("agent_paused", `Agent "${testCase.agent}" is paused (status: paused or enabled: false).`) };
    return found;
  }
  const owners = config.agents.filter((agent) => agent.active && agent.routes.some((route) => route.name === testCase.route));
  if (owners.length === 1) return owners[0];
  if (owners.length > 1) {
    return { error: retrieveDenied("agent_required", `Route "${testCase.route}" is assigned to more than one agent. Set agent: in the test case.`) };
  }
  const route = config.routes.find((item) => item.name === testCase.route);
  if (!route) return { error: retrieveDenied("route_not_found", `Route "${testCase.route}" is not configured.`) };
  return {
    name: "policy-test",
    file: "policy-test",
    displayName: "policy-test",
    description: "",
    businessPrompt: "",
    routes: [route],
    responseMode: "raw",
    callLimit: { period: "unlimited", limit: null },
    scopeMode: null,
    scope: null,
    scopeTemplate: null,
    active: true,
  };
}

function engineOf(dialect: string): "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite" {
  if (dialect === "mysql" || dialect === "mariadb" || dialect === "sqlserver" || dialect === "sqlite") return dialect;
  return "postgres";
}

function validateOpenSql(engine: string, sql: string, route: RouteConfig) {
  const guardRoute = { label: route.name, tables: route.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })) };
  if (engine === "mysql" || engine === "mariadb") return validateMysqlRetrieveSql(sql, guardRoute);
  if (engine === "sqlserver") return validateSqlServerRetrieveSql(sql, guardRoute);
  if (engine === "sqlite") return validateSqliteRetrieveSql(sql, guardRoute);
  return validateRetrieveSql(sql, guardRoute);
}

async function evaluateRetrieveCase(
  config: CoreConfig,
  dialect: string,
  run: (sql: string) => Promise<QueryResult>,
  testCase: RetrieveCase,
): Promise<RetrieveActual> {
  const picked = pickAgent(config, testCase);
  if ("error" in picked) return picked.error;
  const route = picked.routes.find((item) => item.name === testCase.route);
  if (!route) return retrieveDenied("route_not_assigned", `Route "${testCase.route}" is not assigned to agent "${picked.name}".`);
  const scope = resolveRuntimeScope(
    picked,
    parseTenantConfValue(testCase.tenant_conf, testCase.tenant_conf !== undefined),
    parseTenantVarsValue(testCase.tenant, testCase.tenant !== undefined),
  );
  if (scope === "tenant_not_allowed") return retrieveDenied("tenant_conf_not_allowed_for_scope_mode", "tenant_conf and tenant_vars are only allowed when scope_mode is dynamic.");
  if (scope === "missing_tenant") return retrieveDenied("tenant_conf_required", "This agent uses dynamic multi-tenant scope. Send tenant.");
  if (scope === "missing_var") return retrieveDenied("tenant_vars_incomplete", "tenant does not cover every $placeholder in the agent's scope template.");
  if (scope === "invalid") return retrieveDenied("invalid_tenant_conf", "tenant/tenant_conf is invalid.");
  const agent = { ...picked, scope };
  const engine = engineOf(dialect);
  if (!routeAllowed(route, agent, engine, config.defaultSchema)) {
    return retrieveDenied("route_out_of_scope", `Route "${route.name}" reads tables outside this agent's scope.`);
  }
  let sql: string;
  if (route.kind === "fixed") {
    const bound = bindFixedSql(route.fixedSql, route.variables.map((item) => item.name), testCase.variables ?? {});
    if (!bound.ok) return retrieveDenied("invalid_variables", bound.reason);
    sql = bound.sql;
  } else {
    if (!testCase.sql) return retrieveDenied("missing_sql", "Open routes need sql: the SELECT the agent would send.");
    const checked = validateOpenSql(engine, testCase.sql, route);
    if (!checked.ok) return retrieveDenied("sql_rejected", checked.reason);
    sql = checked.sql;
  }
  const scoped = enforceScope(sql, agent, engine, config.defaultSchema, route);
  if (!scoped.ok) return retrieveDenied("scope_failed", scoped.reason);
  try {
    return retrieveAllowed(await run(scoped.sql));
  } catch (error) {
    return retrieveDenied("query_failed", error instanceof Error ? error.message : "The query failed.");
  }
}

async function evaluateGuardCase(
  config: CoreConfig,
  dialect: ReturnType<typeof dialectOf> | "sqlite",
  sessionSchema: string,
  open: Parameters<typeof check>[0]["open"],
  testCase: GuardCase,
  ephemeralSchemas: string[] = [],
): Promise<GuardActual> {
  const tenant = resolveGuardTenant(config.tenantTemplate, {
    conf: testCase.tenant_conf,
    confPresent: testCase.tenant_conf !== undefined,
    vars: testCase.tenant,
    varsPresent: testCase.tenant !== undefined,
  }, {});
  if (!tenant.ok) {
    return {
      decision: "deny",
      code: tenant.code,
      reason: tenant.reason,
      expected_row_count: null,
      would_execute: false,
      rollback_capturable: false,
    };
  }
  const store = new MemoryActionWindowStore();
  const inferred = inferWrite(testCase.sql);
  const qualifyTable = (name: string | null | undefined) => {
    if (!name) return null;
    return name.includes(".") ? name : `${sessionSchema}.${name}`;
  };
  const now = Date.now();
  for (const prior of testCase.prior_actions ?? []) {
    store.record({
      at: now - prior.seconds_ago * 1000,
      operation: prior.operation ?? inferred.operation,
      table: qualifyTable(prior.table ?? inferred.table),
      rows: prior.rows,
      sums: prior.sums,
      tenant: tenant.tenantKey,
      actor: testCase.actor ?? null,
    });
  }
  const rules = rewriteRulesForMain(activeRules(config.guards), ephemeralSchemas);
  let sql = testCase.sql;
  let params = testCase.params ?? [];
  if (dialect === "sqlite") {
    try {
      const bound = rewritePgPlaceholders(testCase.sql, params);
      sql = rewriteSchemaSql(bound.sql, ephemeralSchemas);
      params = bound.params;
    } catch (error) {
      if (error instanceof PlaceholderRewriteError) {
        return {
          decision: "deny",
          code: error.code,
          reason: error.message,
          expected_row_count: null,
          would_execute: false,
          rollback_capturable: false,
        };
      }
      throw error;
    }
  }
  const result = await check({
    dialect,
    sql,
    params,
    rules,
    unmatched: "deny",
    sessionSchema,
    now: new Date(now).toISOString(),
    open,
    recent: async () => 0,
    actions: store,
    actorId: testCase.actor ?? null,
    tenantKey: tenant.tenantKey,
    tenant: tenant.scope,
    rollback: { decisionId: "policy-test", defaults: config.rollback },
  });
  const allowed = result.allowed && !result.needsApproval;
  return {
    decision: decisionOf(result),
    code: result.code,
    reason: result.reason,
    expected_row_count: result.rowCount,
    would_execute: allowed && executeOnAllowFor(rules, dialect, result.operation, result.table),
    rollback_capturable: result.rollback?.status === "ready",
  };
}

export function createPolicyTestHost(options: {
  config: CoreConfig;
  mode: PolicyTestMode;
  target?: Target;
}): PolicyTestHost {
  const dialect = options.mode === "live" && options.target ? options.target.settings.engine : "sqlite";
  const sessionSchema = options.mode === "live" && options.target
    ? options.target.settings.schema
    : "main";
  return {
    now: () => Date.now(),
    async openSuite({ suite, mode }): Promise<PolicyTestSuiteSession> {
      if (mode === "ephemeral") {
        const schemas = policySchemas(options.config);
        const memory = openMemory(suite.fixturesSql, schemas);
        const reader = memoryReader(memory);
        return {
          evaluateRetrieve: (testCase) => evaluateRetrieveCase(options.config, "sqlite", async (sql) => {
            const rows = memory.query(wrapSelect("sqlite", sql));
            return shape(rows);
          }, testCase),
          evaluateGuard: (testCase) => evaluateGuardCase(
            options.config,
            "sqlite",
            "main",
            (work) => work(sqliteSession(reader, "main")),
            testCase,
            schemas,
          ),
          close: async () => {
            memory.db.close();
          },
        };
      }
      const target = options.target;
      if (!target) throw new Error("Live policy tests need a database target.");
      return {
        evaluateRetrieve: (testCase) => evaluateRetrieveCase(options.config, dialect, (sql) => runSelect(target, sql), testCase),
        evaluateGuard: (testCase) => evaluateGuardCase(
          options.config,
          dialectOf(target.settings.engine),
          sessionSchema,
          (work) => withGuardSession(target, work),
          testCase,
        ),
        close: async () => undefined,
      };
    },
  };
}

export function liveDefaultSchema(db: DbSettings): string {
  return db.schema;
}
