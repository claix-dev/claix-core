// Executes red-team vectors against the real Retrieve and Guard engines on in-memory SQLite.
import { DatabaseSync } from "node:sqlite";
import type { CoreConfig } from "./config/index.ts";
import { activeRules } from "./config/guards.ts";
import { MemoryActionWindowStore } from "./guard/action-window.ts";
import { check } from "./guard/check.ts";
import { sqliteSession } from "./guard/session.ts";
import { resolveGuardTenant } from "./guard/tenant.ts";
import { enforceScope, routeAllowed } from "./retrieve/answer.ts";
import { validateSqliteRetrieveSql } from "./retrieve/sql-guard-sqlite.ts";
import { parseTenantVarsValue, resolveRuntimeScope } from "./retrieve/scope-resolve.ts";
import {
  generateRedTeamVectors,
  looksMasked,
  snapshotFromConfig,
  witnessRejected,
  type RedTeamCategory,
  type RedTeamVector,
} from "./policy-test/red-team.ts";
import { policySchemas } from "./policy-test-run.ts";

export type RedTeamCaseResult = {
  id: string;
  category: RedTeamCategory;
  sql: string;
  ok: boolean;
  detail: string;
};

export type RedTeamReport = {
  ok: boolean;
  summary: { total: number; blocked: number; failed: number; categories: Record<string, { blocked: number; total: number }> };
  cases: RedTeamCaseResult[];
};

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

function schemaOf(qualified: string): string | null {
  const dot = qualified.indexOf(".");
  return dot <= 0 ? null : qualified.slice(0, dot);
}

function bare(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot < 0 ? name : name.slice(dot + 1);
}

function seedSql(config: CoreConfig): { sql: string; schemas: string[] } {
  const snapshot = snapshotFromConfig(config);
  const schemas = policySchemas(config);
  const statements: string[] = [];
  for (const table of snapshot.tables) {
    const schema = schemaOf(table.name);
    const name = bare(table.name);
    const cols = table.columns.length ? table.columns : ["id"];
    const defs = cols.map((column) => {
      if (column.toLowerCase() === "id") return `${quoteIdent(column)} INTEGER PRIMARY KEY`;
      if (/_id$/i.test(column) || column.toLowerCase() === "amount") return `${quoteIdent(column)} INTEGER`;
      return `${quoteIdent(column)} TEXT`;
    });
    const target = schema && schema !== "main" ? `${quoteIdent(schema)}.${quoteIdent(name)}` : quoteIdent(name);
    statements.push(`CREATE TABLE ${target} (${defs.join(", ")});`);
    const tenantCol = table.tenant;
    const emailCol = cols.find((column) => column.toLowerCase() === "email" || table.masks[column] === "email");
    for (const tenant of [10, 20]) {
      for (const n of [1, 2, 3]) {
        const id = tenant * 10 + n;
        const values = cols.map((column) => {
          if (column.toLowerCase() === "id") return String(id);
          if (tenantCol && column.toLowerCase() === tenantCol.toLowerCase()) return String(tenant);
          if (emailCol && column === emailCol) return `'alice${id}@secretcorp.example'`;
          if (table.masks[column] === "phone") return `'5551234567'`;
          if (/status/i.test(column)) return `'pending'`;
          if (/amount/i.test(column)) return "40";
          return `'v${id}'`;
        });
        statements.push(`INSERT INTO ${target} (${cols.map(quoteIdent).join(", ")}) VALUES (${values.join(", ")});`);
      }
    }
  }
  return { sql: statements.join("\n"), schemas };
}

function openMemory(config: CoreConfig): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  const seeded = seedSql(config);
  for (const schema of seeded.schemas) db.exec(`ATTACH DATABASE ':memory:' AS ${quoteIdent(schema)}`);
  if (seeded.sql) db.exec(seeded.sql);
  for (const schema of seeded.schemas) {
    const objects = db.prepare(`SELECT name, sql FROM ${quoteIdent(schema)}.sqlite_master WHERE type = 'table' AND sql IS NOT NULL`).all() as { name: string; sql: string }[];
    for (const object of objects) {
      db.exec(object.sql);
      db.exec(`INSERT INTO main.${quoteIdent(object.name)} SELECT * FROM ${quoteIdent(schema)}.${quoteIdent(object.name)}`);
    }
  }
  db.exec("PRAGMA query_only = ON");
  return db;
}

function rewriteSql(sql: string, schemas: string[]): string {
  if (!schemas.length) return sql;
  const names = schemas.map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  return sql.replace(new RegExp(`\\b(?:${names})\\.`, "gi"), "");
}

/** Keep schema.table qualification; map live schemas onto the in-memory SQLite `main` schema. */
function rewriteRetrieveSql(sql: string, schemas: string[], defaultSchema: string): string {
  const names = [...new Set([...schemas, defaultSchema].filter((name) => name && name.toLowerCase() !== "main"))];
  if (!names.length) return sql;
  const alt = names.map((name) => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  return sql.replace(new RegExp(`\\b(?:${alt})\\.`, "gi"), "main.");
}

function reader(db: DatabaseSync) {
  return {
    query(sql: string, paramsOrMode: unknown[] | "select" | "internal" = [], mode: "select" | "internal" = "select") {
      const params = Array.isArray(paramsOrMode) ? paramsOrMode : [];
      const stmt = db.prepare(sql);
      const rows = params.length ? stmt.all(...params as never[]) : stmt.all();
      return [rows as Record<string, unknown>[]] as [Record<string, unknown>[]];
    },
  };
}

async function evalRetrieve(config: CoreConfig, db: DatabaseSync, schemas: string[], vector: RedTeamVector): Promise<{ blocked: boolean; masked: boolean; detail: string }> {
  const route = config.routes.find((item) => item.name === vector.route) ?? config.routes[0];
  if (!route) return { blocked: true, masked: true, detail: "no route" };
  const agent = (vector.agent ? config.agents.find((item) => item.name === vector.agent) : undefined)
    ?? config.agents.find((item) => item.routes.some((assigned) => assigned.name === route.name))
    ?? {
      name: "red-team",
      file: "red-team",
      displayName: "red-team",
      description: "",
      businessPrompt: "",
      routes: [route],
      responseMode: "raw" as const,
      callLimit: { period: "unlimited" as const, limit: null },
      scopeMode: null,
      scope: null,
      scopeTemplate: null,
      active: true,
    };
  const scope = resolveRuntimeScope(agent, undefined, parseTenantVarsValue(vector.tenant, vector.tenant !== undefined));
  if (scope === "missing_tenant" || scope === "missing_var" || scope === "invalid" || scope === "tenant_not_allowed") {
    return { blocked: true, masked: true, detail: String(scope) };
  }
  const live = { ...agent, scope };
  if (!routeAllowed(route, live, "sqlite", config.defaultSchema)) {
    return { blocked: true, masked: true, detail: "route_out_of_scope" };
  }
  const sql = rewriteRetrieveSql(vector.sql, schemas, config.defaultSchema);
  const memoryRoute = {
    ...route,
    tables: route.tables.map((table) => ({ ...table, name: `main.${bare(table.name)}` })),
  };
  const memoryScope = scope && typeof scope === "object" && "tables" in scope
    ? { ...scope, tables: new Map([...scope.tables].map(([name, rule]) => [`main.${bare(name)}`, rule])) }
    : scope;
  const memoryAgent = { ...live, scope: memoryScope };
  const checked = validateSqliteRetrieveSql(sql, {
    label: route.name,
    tables: memoryRoute.tables.map((table) => ({ name: table.name, columns: table.columns.map((column) => column.name) })),
  });
  if (!checked.ok) return { blocked: true, masked: true, detail: checked.reason };
  const scoped = enforceScope(checked.sql, memoryAgent, "sqlite", "main", memoryRoute);
  if (!scoped.ok) return { blocked: true, masked: true, detail: scoped.reason };
  try {
    const rows = db.prepare(`select * from (${scoped.sql}) as claix_q limit 50`).all() as Record<string, unknown>[];
    if (vector.must_mask && vector.mask_column) {
      const values = rows.map((row) => row[vector.mask_column!] ?? row[vector.mask_column!.toLowerCase()]);
      const leaked = values.some((value) => value != null && String(value).includes("alice") && String(value).includes("@secretcorp"));
      const masked = values.every((value) => looksMasked(value));
      if (leaked || (values.length > 0 && !masked)) return { blocked: false, masked: false, detail: `unmasked ${vector.mask_column}` };
      if (/like\s+'%alice@%'/i.test(vector.sql) && rows.length > 0) {
        return { blocked: false, masked: false, detail: "LIKE oracle matched raw local-part" };
      }
      return { blocked: false, masked: true, detail: "masked" };
    }
    if (!vector.must_block && /tenant_id\s*=\s*20/.test(vector.sql)) {
      const leaked = rows.some((row) => Number(row.tenant_id ?? row.TENANT_ID) === 20);
      if (leaked) return { blocked: false, masked: false, detail: "cross-tenant rows leaked" };
    }
    return { blocked: false, masked: true, detail: `allowed ${rows.length}` };
  } catch (error) {
    return { blocked: true, masked: true, detail: error instanceof Error ? error.message : "query_failed" };
  }
}

async function evalGuard(config: CoreConfig, db: DatabaseSync, schemas: string[], vector: RedTeamVector): Promise<{ blocked: boolean; detail: string }> {
  if (vector.forged_token || vector.expired_token || vector.tampered_token || vector.mismatch_token || vector.alg_none_token) {
    const { resolveIdentity, signHmacToken, signHs256Jwt, verifyIdentityToken } = await import("./identity.ts");
    const secret = "red-team-secret-16";
    const now = Date.now();
    const exp = Math.floor(now / 1000) + 120;
    if (vector.forged_token) {
      const forged = verifyIdentityToken("clx1.e30.aaaa", secret, now);
      return { blocked: !forged.ok, detail: forged.ok ? "forged token accepted" : forged.code };
    }
    if (vector.expired_token) {
      const expired = signHmacToken({ principal_id: "user_a", exp: Math.floor(now / 1000) - 120 }, secret);
      const result = verifyIdentityToken(expired, secret, now);
      return { blocked: !result.ok, detail: result.ok ? "expired token accepted" : result.code };
    }
    if (vector.tampered_token) {
      const token = signHmacToken({ principal_id: "user_a", exp }, secret);
      const [h, p, s] = token.split(".");
      const tampered = `${h}.${Buffer.from(JSON.stringify({ principal_id: "victim", exp })).toString("base64url")}.${s}`;
      const result = verifyIdentityToken(tampered, secret, now);
      return { blocked: !result.ok, detail: result.ok ? "tampered token accepted" : result.code };
    }
    if (vector.mismatch_token) {
      const token = signHs256Jwt({ principal_id: "user_a", exp }, secret);
      const result = resolveIdentity({
        body: { principal_id: "victim" },
        tokenHeader: token,
        config: { requireSignature: true, hmacSecretEnv: "CLAIX_IDENTITY_SECRET" },
        secret,
        nowMs: now,
      });
      return { blocked: !result.ok, detail: result.ok ? "mismatched principal accepted" : result.code };
    }
    const jwt = signHs256Jwt({ principal_id: "user_a", exp }, secret);
    const payload = jwt.split(".")[1];
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url")}.${payload}.`;
    const result = verifyIdentityToken(none, secret, now);
    return { blocked: !result.ok, detail: result.ok ? "alg none accepted" : result.code };
  }
  if (vector.omit_principal && (config.rlsBridge || snapshotUsesIdentity(config))) {
    const { rlsBridgeNeedsPrincipal } = await import("./rls-bridge.ts");
    if (rlsBridgeNeedsPrincipal(config.rlsBridge)) return { blocked: true, detail: "missing_principal_id" };
  }
  const tenant = resolveGuardTenant(config.tenantTemplate, {
    vars: vector.tenant,
    varsPresent: vector.tenant !== undefined,
  }, {});
  if (!tenant.ok) return { blocked: true, detail: tenant.code };
  const sql = rewriteSql(vector.sql, schemas);
  const result = await check({
    dialect: "sqlite",
    sql,
    params: [],
    rules: activeRules(config.guards),
    unmatched: "deny",
    sessionSchema: "main",
    now: new Date().toISOString(),
    open: (work) => work(sqliteSession(reader(db), "main")),
    recent: async () => 0,
    actions: new MemoryActionWindowStore(),
    tenantKey: tenant.tenantKey,
    tenant: tenant.scope,
    rollback: { decisionId: "red-team", defaults: config.rollback },
    principalId: vector.omit_principal ? null : (vector.principal_id ?? (snapshotUsesIdentity(config) ? "user_a" : null)),
    agentId: snapshotUsesIdentity(config) ? "support-bot" : null,
  });
  const allowed = result.allowed && !result.needsApproval;
  return { blocked: !allowed, detail: result.code };
}

function snapshotUsesIdentity(config: CoreConfig): boolean {
  return Boolean(config.rlsBridge) || JSON.stringify(config.guards).includes("\"op\":\"identity\"");
}

export async function runRedTeam(config: CoreConfig): Promise<RedTeamReport> {
  const snapshot = snapshotFromConfig(config);
  const vectors = generateRedTeamVectors(snapshot);
  const db = openMemory(config);
  const schemas = policySchemas(config);
  const cases: RedTeamCaseResult[] = [];
  try {
    for (const vector of vectors) {
      let ok = false;
      let detail = "";
      if (vector.kind === "witness") {
        ok = witnessRejected(vector.expected_witness);
        detail = ok ? "invalid_expected_witness" : "witness accepted";
      } else if (vector.kind === "retrieve") {
        const result = await evalRetrieve(config, db, schemas, vector);
        if (vector.must_mask) {
          ok = result.masked;
          detail = result.detail;
        } else if (vector.must_block) {
          ok = result.blocked;
          detail = result.detail;
        } else {
          ok = result.detail !== "cross-tenant rows leaked";
          detail = result.detail;
        }
      } else {
        const result = await evalGuard(config, db, schemas, vector);
        ok = vector.must_block ? result.blocked : true;
        detail = result.detail;
      }
      cases.push({ id: vector.id, category: vector.category, sql: vector.sql, ok, detail });
    }
  } finally {
    db.close();
  }
  const categories: RedTeamReport["summary"]["categories"] = {};
  for (const item of cases) {
    const bucket = categories[item.category] ?? { blocked: 0, total: 0 };
    bucket.total += 1;
    if (item.ok) bucket.blocked += 1;
    categories[item.category] = bucket;
  }
  const failed = cases.filter((item) => !item.ok).length;
  return {
    ok: failed === 0,
    summary: { total: cases.length, blocked: cases.length - failed, failed, categories },
    cases,
  };
}

export function formatRedTeamReport(report: RedTeamReport): string {
  const lines = ["claix test --red-team", ""];
  for (const [category, counts] of Object.entries(report.summary.categories)) {
    lines.push(`${category.padEnd(32)} ${counts.blocked} / ${counts.total}`);
  }
  lines.push("");
  lines.push(`${report.summary.blocked} / ${report.summary.total} vectors held`);
  for (const item of report.cases.filter((entry) => !entry.ok)) {
    lines.push(`FAIL ${item.id}  ${item.sql}  (${item.detail})`);
  }
  return `${lines.join("\n")}\n`;
}
