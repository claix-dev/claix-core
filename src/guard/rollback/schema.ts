// READ ONLY verify and 1-click apply for sealed managed DDL artifacts.
// Verify never writes. Apply runs statements[] on resolveDdlTarget() without rls_bridge ROLE.
import type { CoreContext } from "../../context.ts";
import { HttpError } from "../../http.ts";
import { invalidateCatalogTarget } from "../../catalog/cache.ts";
import {
  withMysqlWrite,
  withPostgresDdlWrite,
  withSqliteWrite,
  withSqlServerWrite,
  type Target,
} from "../../db/target.ts";
import { pgParam, sqlServerBound, sqliteBound } from "../../db/params.ts";
import { dialectOf, maskSecrets, withGuardSession } from "../session.ts";
import { isDbPermissionError, DB_PERMISSION_DENIED } from "../execute.ts";
import {
  catalogWitnessHash,
  defaultSchemaForEngine,
  type CatalogEngine,
  type CatalogRef,
} from "../ddl/catalog-witness.ts";
import { readCatalogSnapshot, type CatalogQuery } from "../ddl/catalog-read.ts";
import type { CatalogProbe } from "../ddl/inverse.ts";
import { stripConcurrently } from "../ddl/split-sql.ts";
import { DEFAULT_DDL_LOCK_TIMEOUT_MS, isManagedDdl } from "../statements.ts";
import { isExpired } from "./age.ts";
import {
  claimRollbackApply,
  findRollback,
  markRollbackApplied,
  readRollbackArchive,
  resolveRollbackRoot,
  unclaimRollbackApply,
  type RollbackRecord,
} from "./store.ts";
import { RollbackApplyRefused } from "./types.ts";

export type SchemaVerifyOk = {
  ok: true;
  id: string;
  decision_id: string;
  status: "ready_to_revert" | "applied" | "not_applied" | "expired" | "drifted";
  drifted: string[];
  rows: number;
  table: string;
  scope: string;
  rollback_fidelity: "full" | "schema_only" | null;
  relaxed_not_null_for_lossy_restore: boolean;
  code?: string;
  can_revert?: boolean;
  warning?: string;
};

export type SchemaApplyOk = {
  ok: true;
  decision_id: string;
  id: string;
  status: "applied";
  rows: number;
  scope: "schema";
  rollback_fidelity: "full" | "schema_only" | null;
  relaxed_not_null_for_lossy_restore: boolean;
};

export type SchemaFail = {
  ok: false;
  status: number;
  code: string;
  message: string;
  drifted?: string[];
};

type ProbeHit = { probe: CatalogProbe; detail: string };

export function schemaEngineOf(target: Target): CatalogEngine {
  return target.settings.engine;
}

export function schemaDefaultName(target: Target): string {
  return defaultSchemaForEngine(schemaEngineOf(target), target.settings.schema ?? "");
}

export function parseSchemaJson<T>(raw: string | null, fallback: T): T {
  return parseJson(raw, fallback);
}

function engineOf(target: Target): CatalogEngine {
  return schemaEngineOf(target);
}

function defaultSchema(target: Target): string {
  return schemaDefaultName(target);
}

function parseJson<T>(raw: string | null, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function quote(engine: CatalogEngine, name: string): string {
  if (engine === "mysql" || engine === "mariadb") return `\`${name.replace(/`/g, "``")}\``;
  if (engine === "sqlserver") return `[${name.replace(/]/g, "]]")}]`;
  return `"${name.replace(/"/g, "\"\"")}"`;
}

function qn(engine: CatalogEngine, schema: string, name: string): string {
  if (!schema || engine === "sqlite" || engine === "mysql" || engine === "mariadb") return quote(engine, name);
  return `${quote(engine, schema)}.${quote(engine, name)}`;
}

export function schemaLockError(error: unknown): boolean {
  return isLockError(error);
}

function isLockError(error: unknown): boolean {
  const code = String((error as { code?: unknown; errno?: unknown })?.code ?? "");
  const errno = String((error as { errno?: unknown })?.errno ?? "");
  const errcode = Number((error as { errcode?: unknown })?.errcode);
  const message = error instanceof Error ? error.message : String(error ?? "");
  return code === "55P03" || code === "ER_LOCK_WAIT_TIMEOUT" || errno === "1205" || code === "1205"
    || code === "SQL_1222" || errno === "1222" || errcode === 5 || errcode === 6
    || /lock timeout|canceling statement due to lock timeout|Lock wait timeout|SQLITE_BUSY|database is locked/i.test(message);
}

export function isSchemaRollback(record: RollbackRecord): boolean {
  return record.scope === "schema" || record.scope === "schema_lossy";
}

export function schemaArtifactSealed(record: RollbackRecord): boolean {
  return record.integrity === "ok"
    && record.preimageVerified
    && Boolean(record.postCatalogWitness)
    && record.executionStatus !== "pending"
    && record.executionStatus !== "not_applied";
}

export async function liveSchemaWitness(
  engine: CatalogEngine,
  query: CatalogQuery,
  record: RollbackRecord,
  fingerprint: string | null,
  principalId: string | null,
  defaultSchemaName: string,
): Promise<{ hash: string; objects: Awaited<ReturnType<typeof readCatalogSnapshot>>["objects"] }> {
  const affected = parseJson<{ schema: string; name: string; kind: string }[]>(record.affectedObjectsJson, []);
  const refs: CatalogRef[] = affected.map((item) => ({ schema: item.schema || defaultSchemaName, name: item.name, kind: item.kind }));
  const snapshot = await readCatalogSnapshot(engine, query, refs, defaultSchemaName);
  return {
    hash: catalogWitnessHash({
      dialect: engine,
      statementFingerprint: fingerprint ?? "",
      principalId,
      objects: snapshot.objects,
    }),
    objects: snapshot.objects,
  };
}

async function tableHasRows(engine: CatalogEngine, query: CatalogQuery, schema: string, name: string): Promise<boolean> {
  const sql = engine === "sqlserver"
    ? `select top 1 1 as n from ${qn(engine, schema, name)}`
    : `select 1 as n from ${qn(engine, schema, name)} limit 1`;
  try {
    return (await query(sql)).length > 0;
  } catch {
    return false;
  }
}

async function columnHasNonDefault(
  engine: CatalogEngine,
  query: CatalogQuery,
  schema: string,
  table: string,
  column: string,
): Promise<boolean> {
  const ident = `${qn(engine, schema, table)}`;
  const col = quote(engine, column);
  const sql = engine === "sqlserver"
    ? `select top 1 1 as n from ${ident} where ${col} is not null`
    : `select 1 as n from ${ident} where ${col} is not null limit 1`;
  try {
    return (await query(sql)).length > 0;
  } catch {
    return false;
  }
}

export async function evaluateCatalogProbes(
  engine: CatalogEngine,
  query: CatalogQuery,
  probes: CatalogProbe[],
  objects: { exists?: boolean; schema: string; name: string; kind: string }[],
): Promise<ProbeHit[]> {
  const hits: ProbeHit[] = [];
  for (const probe of probes) {
    if (probe.kind !== "table_empty" && probe.kind !== "column_empty" && probe.kind !== "column_all_null_or_default") continue;
    if (probe.kind === "table_empty" && probe.name) {
      if (await tableHasRows(engine, query, probe.schema ?? "", probe.name)) {
        hits.push({ probe, detail: `${probe.schema ?? ""}.${probe.name}`.replace(/^\./, "") });
      }
    } else if ((probe.kind === "column_empty" || probe.kind === "column_all_null_or_default") && probe.name && probe.column) {
      if (await columnHasNonDefault(engine, query, probe.schema ?? "", probe.name, probe.column)) {
        hits.push({ probe, detail: `${probe.name}.${probe.column}` });
      }
    }
  }
  return hits;
}

export function schemaDdlTarget(ctx: CoreContext): Target {
  return ddlTarget(ctx);
}

function ddlTarget(ctx: CoreContext): Target {
  const target = ctx.ddlTarget ?? ctx.target;
  if (!target) throw new HttpError(503, "database_not_configured", ctx.env.dbIssues.join(" "));
  return target;
}

async function withCatalogRead<T>(ctx: CoreContext, work: (query: CatalogQuery, engine: CatalogEngine, schema: string) => Promise<T>): Promise<T> {
  const target = ddlTarget(ctx);
  return await withGuardSession(target, async (session) => {
    if (!session.catalogRead) throw new Error("catalog");
    return await work((sql, params = []) => session.catalogRead!(sql, params), engineOf(target), defaultSchema(target));
  }, { skipRls: true });
}

export async function verifySchemaRollback(
  ctx: CoreContext,
  record: RollbackRecord,
  options: { allowLossy?: boolean } = {},
): Promise<SchemaVerifyOk | SchemaFail> {
  if (record.appliedAt) {
    return schemaOk(record, "applied", [], false);
  }
  if (record.executionStatus === "not_applied" || record.executionStatus === "pending" || !schemaArtifactSealed(record)) {
    return {
      ok: false,
      status: 409,
      code: "rollback_preimage_unverified",
      message: "Core did not execute and seal this schema change, so the artifact stays advisory.",
    };
  }
  if (isExpired(record.expiresAt)) {
    return { ...schemaOk(record, "expired", [], false), code: "rollback_expired" };
  }
  try {
    const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
    const archive = await readRollbackArchive(root, record);
    const checked = await withCatalogRead(ctx, async (query, engine, schema) => {
      const live = await liveSchemaWitness(engine, query, record, archive.statementFingerprint, record.principal, schema);
      if (live.hash !== record.postCatalogWitness) {
        return { drift: live.objects.map((object) => `${object.kind}:${object.schema}.${object.name}`), hits: [] as ProbeHit[] };
      }
      const probes = parseJson<CatalogProbe[]>(record.catalogProbesJson, []);
      const hits = await evaluateCatalogProbes(engine, query, probes, live.objects);
      return { drift: [] as string[], hits };
    });
    if (checked.drift.length) {
      return {
        ok: true,
        ...schemaFields(record),
        status: "drifted",
        drifted: checked.drift,
        code: "rollback_schema_drifted",
        can_revert: false,
      };
    }
    if (checked.hits.length && options.allowLossy !== true) {
      return {
        ok: false,
        status: 409,
        code: "rollback_schema_data_present",
        message: `New data is present on ${checked.hits.map((hit) => hit.detail).join(", ")}. Pass allow_lossy to revert anyway.`,
        drifted: checked.hits.map((hit) => hit.detail),
      };
    }
    return {
      ...schemaOk(record, "ready_to_revert", [], true),
      ...(checked.hits.length ? { warning: `allow_lossy will discard data on ${checked.hits.map((hit) => hit.detail).join(", ")}` } : {}),
    };
  } catch (error) {
    ctx.log.warn("rollback.verify_failed", { decision_id: record.decisionId, detail: maskSecrets(error instanceof Error ? error.message : String(error)).slice(0, 300) });
    if (isDbPermissionError(error)) return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    return { ok: false, status: 500, code: "rollback_verify_failed", message: "Core could not read the live catalog to verify the rollback." };
  }
}

function schemaFields(record: RollbackRecord) {
  return {
    id: record.id,
    decision_id: record.decisionId,
    rows: record.rowCount,
    table: record.tableName,
    scope: record.scope,
    rollback_fidelity: record.rollbackFidelity,
    relaxed_not_null_for_lossy_restore: record.relaxedNotNullForLossyRestore,
  };
}

function schemaOk(record: RollbackRecord, status: SchemaVerifyOk["status"], drifted: string[], canRevert: boolean): SchemaVerifyOk {
  return { ok: true, ...schemaFields(record), status, drifted, can_revert: canRevert };
}

export async function runSchemaStatements(
  engine: CatalogEngine,
  statements: string[],
  run: (sql: string) => Promise<void>,
  transactionalIndex: boolean,
) {
  for (const statement of statements) {
    const sql = transactionalIndex ? stripConcurrently(statement) : statement;
    if (sql.trim()) await run(sql);
  }
}

export async function applySchemaStatements(
  target: Target,
  statements: string[],
  options: { lockTimeoutMs?: number; concurrent?: boolean; transactionalIndex?: boolean },
  recheck: (query: CatalogQuery) => Promise<void>,
  after: (query: CatalogQuery) => Promise<void>,
): Promise<void> {
  const timeout = options.lockTimeoutMs && options.lockTimeoutMs > 0 ? Math.trunc(options.lockTimeoutMs) : DEFAULT_DDL_LOCK_TIMEOUT_MS;
  const engine = engineOf(target);
  if (engine === "postgres") {
    await withPostgresDdlWrite(target, timeout, async (run) => {
      const query: CatalogQuery = async (sql, params = []) => (await run(sql, params.map((value, i) => pgParam(value, i)))).rows;
      if (options.concurrent && !options.transactionalIndex) {
        try {
          await run(`set lock_timeout = '${timeout}ms'`);
          await recheck(query);
          await runSchemaStatements(engine, statements, async (sql) => { await run(sql); }, false);
          await after(query);
        } finally {
          await run("reset lock_timeout").catch(() => {});
        }
        return;
      }
      await run("begin");
      try {
        await run(`set local lock_timeout = '${timeout}ms'`);
        await recheck(query);
        await runSchemaStatements(engine, statements, async (sql) => { await run(sql); }, options.transactionalIndex === true);
        await after(query);
        await run("commit");
      } catch (error) {
        await run("rollback").catch(() => {});
        throw error;
      }
    });
    return;
  }
  if (engine === "mysql" || engine === "mariadb") {
    await withMysqlWrite(target, async (conn) => {
      const query: CatalogQuery = async (sql, params = []) => (await conn.query(sql, params))[0];
      const previous = Number((await conn.query("select @@SESSION.lock_wait_timeout as n"))[0][0]?.n ?? 31536000);
      const seconds = Math.max(1, Math.ceil(timeout / 1000));
      try {
        await conn.query(`set session lock_wait_timeout = ${seconds}`);
        await recheck(query);
        await runSchemaStatements(engine, statements, async (sql) => { await conn.query(sql); }, false);
        await after(query);
      } finally {
        await conn.query(`set session lock_wait_timeout = ${Number.isFinite(previous) ? previous : 31536000}`).catch(() => {});
      }
    });
    return;
  }
  if (engine === "sqlserver") {
    await withSqlServerWrite(target, async (conn) => {
      const query: CatalogQuery = async (sql, params = []) => (await conn.query(sqlServerBound(sql, params, "qmark")))[0];
      try {
        await conn.exec("BEGIN TRANSACTION");
        await conn.exec(`SET LOCK_TIMEOUT ${timeout}`);
        await recheck(query);
        await runSchemaStatements(engine, statements, async (sql) => { await conn.exec(sql); }, false);
        await after(query);
        await conn.exec("COMMIT TRANSACTION");
      } catch (error) {
        await conn.exec("ROLLBACK TRANSACTION").catch(() => {});
        throw error;
      } finally {
        await conn.exec("SET LOCK_TIMEOUT -1").catch(() => {});
      }
    });
    return;
  }
  await withSqliteWrite(target, async (conn) => {
    const query: CatalogQuery = async (sql, params = []) => {
      const bound = sqliteBound(sql, params, "qmark");
      const mode = /^pragma\b/i.test(bound.sql) ? "internal" : "select";
      return (await conn.query(bound.sql, bound.params, mode))[0];
    };
    const previous = Number((await conn.query("PRAGMA busy_timeout", [], "internal"))[0][0]?.timeout ?? 2000);
    try {
      conn.exec(`PRAGMA busy_timeout = ${timeout}`);
      sqlitePrepareSchemaApply(conn);
      conn.exec("BEGIN IMMEDIATE");
      await recheck(query);
      await runSchemaStatements(engine, statements, async (sql) => { conn.exec(sql); }, false);
      const broken = (await conn.query("PRAGMA foreign_key_check", [], "internal"))[0];
      if (broken.length > 0) throw new RollbackApplyRefused("rollback_restore_mismatch", "The inverse left a foreign key violation.");
      await after(query);
      conn.exec("COMMIT");
    } catch (error) {
      try { conn.exec("ROLLBACK"); } catch { /* already closed */ }
      throw error;
    } finally {
      sqliteFinishSchemaApply(conn);
      try { conn.exec(`PRAGMA busy_timeout = ${Number.isFinite(previous) ? previous : 2000}`); } catch { /* closing */ }
    }
  });
}

export async function applySchemaRollback(
  ctx: CoreContext,
  record: RollbackRecord,
  options: { allowLossy?: boolean } = {},
): Promise<SchemaApplyOk | SchemaFail> {
  const verified = await verifySchemaRollback(ctx, record, options);
  if (!verified.ok) return verified;
  if (verified.status === "applied") {
    return { ok: false, status: 409, code: "rollback_already_applied", message: "That rollback was already applied." };
  }
  if (verified.can_revert !== true) {
    return {
      ok: false,
      status: 409,
      code: verified.code ?? "rollback_schema_drifted",
      message: "The live catalog no longer matches the sealed post-DDL witness.",
      drifted: verified.drifted,
    };
  }
  const root = resolveRollbackRoot(ctx.env.dataDir, ctx.config.rollback.dir);
  if (!claimRollbackApply(root, record.decisionId)) {
    const latest = findRollback(root, record.decisionId, { prefix: false });
    if (latest?.executionStatus === "applying" && !latest.appliedAt) {
      return { ok: false, status: 409, code: "rollback_apply_in_progress", message: "That rollback is already being applied." };
    }
    return { ok: false, status: 409, code: "rollback_already_applied", message: "That rollback was already applied or is being applied." };
  }
  try {
    const archive = await readRollbackArchive(root, record);
    const target = ddlTarget(ctx);
    const engine = engineOf(target);
    const schema = defaultSchema(target);
    await applySchemaStatements(
      target,
      archive.statements,
      { concurrent: record.nonTransactionalDdl, lockTimeoutMs: schemaLockTimeoutMs(ctx) },
      async (query) => {
        const live = await liveSchemaWitness(engine, query, record, archive.statementFingerprint, record.principal, schema);
        if (live.hash !== record.postCatalogWitness) {
          throw new RollbackApplyRefused("rollback_schema_drifted", "The live catalog changed since verify.");
        }
        const probes = parseJson<CatalogProbe[]>(record.catalogProbesJson, []);
        const hits = await evaluateCatalogProbes(engine, query, probes, live.objects);
        if (hits.length && options.allowLossy !== true) {
          throw new RollbackApplyRefused("rollback_schema_data_present", `New data is present on ${hits.map((hit) => hit.detail).join(", ")}.`);
        }
      },
      async (query) => {
        const live = await liveSchemaWitness(engine, query, record, archive.statementFingerprint, record.principal, schema);
        if (live.hash !== record.preCatalogWitness && !record.relaxedNotNullForLossyRestore) {
          throw new RollbackApplyRefused("rollback_restore_mismatch", "The catalog did not return to the pre-DDL witness.");
        }
        if (record.nonTransactionalDdl && engine === "postgres") {
          const index = parseJson<{ name: string; kind: string }[]>(record.affectedObjectsJson, []).find((item) => item.kind === "index" || item.name);
          if (index) {
            const valid = await query(
              `select ix.indisvalid as indisvalid from pg_catalog.pg_index ix join pg_catalog.pg_class i on i.oid = ix.indexrelid where i.relname = $1`,
              [index.name],
            );
            const stillThere = live.objects.some((object) => object.kind === "index" && object.name === index.name && object.exists);
            if (stillThere && (!valid[0] || !(valid[0].indisvalid === true || valid[0].indisvalid === "t"))) {
              throw new RollbackApplyRefused("rollback_restore_mismatch", "The restored index is not valid.");
            }
          }
        }
      },
    );
    markRollbackApplied(root, record.decisionId, new Date().toISOString());
    invalidateCatalogTarget(target);
    if (ctx.target && ctx.target !== target) invalidateCatalogTarget(ctx.target);
    return {
      ok: true,
      decision_id: record.decisionId,
      id: record.id,
      status: "applied",
      rows: record.rowCount,
      scope: "schema",
      rollback_fidelity: record.rollbackFidelity,
      relaxed_not_null_for_lossy_restore: record.relaxedNotNullForLossyRestore,
    };
  } catch (error) {
    unclaimRollbackApply(root, record.decisionId);
    if (error instanceof RollbackApplyRefused) {
      return { ok: false, status: error.status, code: error.code, message: error.message };
    }
    if (isLockError(error)) {
      return { ok: false, status: 409, code: "ddl_lock_timeout", message: "A metadata lock the inverse needs is held by another session." };
    }
    ctx.log.warn("rollback.apply_failed", { decision_id: record.decisionId, detail: maskSecrets(error instanceof Error ? error.message : String(error)).slice(0, 300) });
    if (isDbPermissionError(error)) return { ok: false, status: 403, code: "db_permission_denied", message: DB_PERMISSION_DENIED };
    return { ok: false, status: 500, code: "rollback_apply_failed", message: "Core could not apply the schema rollback." };
  }
}

export function sqlitePrepareSchemaApply(conn: { exec(sql: string): void }): void {
  // SQLite ignores PRAGMA foreign_keys inside a transaction. Enable checks, then
  // disable them so a table rebuild DROP/RENAME cannot fire ON DELETE CASCADE.
  conn.exec("PRAGMA foreign_keys = ON");
  conn.exec("PRAGMA foreign_keys = OFF");
}

export function sqliteFinishSchemaApply(conn: { exec(sql: string): void }): void {
  try { conn.exec("PRAGMA foreign_keys = ON"); } catch { /* closing */ }
}

export function schemaLockTimeoutMs(ctx: CoreContext): number {
  const values = ctx.config.guards
    .filter((guard) => guard.enabled && isManagedDdl(guard.operation) && typeof guard.lockTimeoutMs === "number")
    .map((guard) => guard.lockTimeoutMs);
  return values.length ? Math.min(...values) : DEFAULT_DDL_LOCK_TIMEOUT_MS;
}

export function schemaDialect(ctx: CoreContext): string {
  const target = ctx.ddlTarget ?? ctx.target;
  return target ? dialectOf(target.settings.engine) : "postgres";
}
