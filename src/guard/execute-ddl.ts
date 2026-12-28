// Live managed DDL on resolveDdlTarget(). Preflight stays READ ONLY.
// The DDL connection never switches to the application RLS role.
import { catalogWitnessHash, defaultSchemaForEngine, implicatedObjects, statementFingerprint, type CatalogEngine } from "./ddl/catalog-witness.ts";
import { readCatalogSnapshot, type CatalogQuery } from "./ddl/catalog-read.ts";
import { synthesizeDdlInverse, type RollbackFidelity } from "./ddl/inverse.ts";
import { nonTransactionalDdl } from "./ddl-policy.ts";
import { Denied } from "./types.ts";
import type { Analysis, Dialect } from "./types.ts";
import { analyzeMysql } from "./mysql.ts";
import { analyzePg } from "./pg.ts";
import { analyzeSqlite } from "./sqlite.ts";
import { analyzeSqlServer } from "./sqlserver.ts";
import {
  DbError,
  type Target,
  withMysqlWrite,
  withPostgresDdlWrite,
  withSqliteWrite,
  withSqlServerWrite,
} from "../db/target.ts";
import { pgParam, sqlServerBound, sqliteBound } from "../db/params.ts";
import { maskSecrets } from "./session.ts";
import { DEFAULT_DDL_LOCK_TIMEOUT_MS } from "./statements.ts";

export type DdlExecuteOk = {
  ok: true;
  postCatalogWitness: string;
  rollbackFidelity?: RollbackFidelity;
  artifactSql?: string;
  artifact?: import("./rollback/types.ts").RollbackArtifact;
};

export type DdlExecuteFail = {
  ok: false;
  code: string;
  reason: string;
  detail?: string;
  applied: false | "unknown";
};

export type DdlExecuteInput = {
  sql: string;
  dialect: Dialect;
  engine: CatalogEngine;
  defaultSchema: string;
  principalId: string | null;
  expectedWitness: string | null;
  lockTimeoutMs: number;
  rollback: boolean;
  allowLossy: boolean;
  maxCaptureBytes: number;
  persist?: (artifact: import("./rollback/types.ts").RollbackArtifact, capturedAt: string) => Promise<void>;
};

const LOCK_REASON = "A metadata lock the DDL needs is held by another session. The statement was not applied.";

function lockTimeoutMs(value: number): number {
  return Number.isFinite(value) && value > 0 ? Math.trunc(value) : DEFAULT_DDL_LOCK_TIMEOUT_MS;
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

function failFrom(error: unknown): DdlExecuteFail {
  if (error instanceof Denied) return { ok: false, code: error.code, reason: error.reason, applied: false };
  const detail = maskSecrets(error instanceof Error ? error.message : String(error ?? "unknown"));
  if (isLockError(error)) return { ok: false, code: "ddl_lock_timeout", reason: LOCK_REASON, detail, applied: false };
  if (error instanceof DbError && error.code === "write_timeout") {
    return { ok: false, code: "write_timeout", reason: "The DDL did not finish in time.", detail, applied: false };
  }
  return { ok: false, code: "execution_failed", reason: "Guard allowed the DDL but the database could not execute it.", detail, applied: false };
}

async function liveWitness(engine: CatalogEngine, query: CatalogQuery, sql: string, analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] }, defaultSchema: string, principalId: string | null): Promise<string> {
  const refs = implicatedObjects(sql, analysis, defaultSchema);
  const snapshot = await readCatalogSnapshot(engine, query, refs, defaultSchema);
  return catalogWitnessHash({
    dialect: engine,
    statementFingerprint: statementFingerprint(sql),
    principalId,
    objects: snapshot.objects,
  });
}

async function captureIfNeeded(input: DdlExecuteInput, query: CatalogQuery, analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] }) {
  if (!input.rollback) return null;
  const inverse = await synthesizeDdlInverse({
    engine: input.engine,
    query,
    sql: input.sql,
    analysis,
    defaultSchema: input.defaultSchema,
    principalId: input.principalId,
    maxCaptureBytes: input.maxCaptureBytes,
    allowLossy: input.allowLossy,
  });
  return {
    sql: inverse.sql,
    statements: inverse.statements,
    statementFingerprint: inverse.statementFingerprint,
    scope: "schema" as const,
    rowCount: inverse.rowCount,
    rollbackFidelity: inverse.rollbackFidelity,
    preCatalogWitness: inverse.preCatalogWitness,
    postCatalogWitness: null as string | null,
    nonTransactionalDdl: inverse.nonTransactionalDdl,
    catalogProbes: inverse.catalogProbes,
    affectedObjects: inverse.affectedObjects,
    relaxedNotNullForLossyRestore: inverse.relaxedNotNullForLossyRestore,
  };
}

async function analyzeDdl(dialect: Dialect, sql: string, engine: CatalogEngine): Promise<Extract<Analysis, { kind: "structural" }>> {
  const analysis = dialect === "postgres"
    ? await analyzePg(sql, [])
    : dialect === "mysql"
      ? analyzeMysql(sql, [], engine === "mariadb" ? "mariadb" : "mysql")
      : dialect === "sqlite"
        ? analyzeSqlite(sql, [])
        : analyzeSqlServer(sql, []);
  if (analysis.kind !== "structural") throw new Denied("unsupported_statement", "Guard can execute only a managed DDL statement on this path.");
  return analysis;
}

export async function executeApprovedDdl(
  target: Target,
  input: DdlExecuteInput,
): Promise<DdlExecuteOk | DdlExecuteFail> {
  const timeout = lockTimeoutMs(input.lockTimeoutMs);
  const concurrent = nonTransactionalDdl(input.sql);
  try {
    const analysis = await analyzeDdl(input.dialect, input.sql, input.engine);
    if (target.settings.engine === "postgres") return await executePostgres(target, input, analysis, timeout, concurrent);
    if (target.settings.engine === "mysql" || target.settings.engine === "mariadb") return await executeMysql(target, input, analysis, timeout);
    if (target.settings.engine === "sqlserver") return await executeSqlServer(target, input, analysis, timeout);
    return await executeSqlite(target, input, analysis, timeout);
  } catch (error) {
    return failFrom(error);
  }
}

async function executePostgres(
  target: Target,
  input: DdlExecuteInput,
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] },
  timeout: number,
  concurrent: boolean,
): Promise<DdlExecuteOk | DdlExecuteFail> {
  return await withPostgresDdlWrite(target, timeout, async (run) => {
    const query: CatalogQuery = async (sql, params = []) => (await run(sql, params.map((value, i) => pgParam(value, i)))).rows;
    if (concurrent) {
      try {
        await run(`set lock_timeout = '${timeout}ms'`);
        const before = await liveWitness("postgres", query, input.sql, analysis, input.defaultSchema, input.principalId);
        if (input.expectedWitness && before !== input.expectedWitness) {
          return { ok: false, code: "schema_state_drift", reason: "The catalog changed since the witness was issued.", applied: false };
        }
        const artifact = await captureIfNeeded(input, query, analysis);
        if (artifact && input.persist) await input.persist(artifact, new Date().toISOString());
        await run(input.sql);
        if (/\bcreate\s+(?:unique\s+)?index\s+concurrently\b/i.test(input.sql)) {
          const created = /\bindex\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?([A-Za-z_][\w$]*|"[^"]+")/i.exec(input.sql);
          const name = (created?.[1] ?? analysis.targets[0]?.name ?? "").replace(/"/g, "");
          const valid = await query(
            `select ix.indisvalid as indisvalid from pg_catalog.pg_index ix
             join pg_catalog.pg_class i on i.oid = ix.indexrelid
             join pg_catalog.pg_namespace n on n.oid = i.relnamespace
             where i.relname = $1`,
            [name],
          );
          if (!valid[0] || !(valid[0].indisvalid === true || valid[0].indisvalid === "t")) {
            return { ok: false, code: "execution_failed", reason: "CREATE INDEX CONCURRENTLY finished without a valid index.", applied: "unknown" };
          }
        }
        const post = await liveWitness("postgres", query, input.sql, analysis, input.defaultSchema, input.principalId);
        return { ok: true, postCatalogWitness: post, rollbackFidelity: artifact?.rollbackFidelity, artifact: artifact ? { ...artifact, postCatalogWitness: post } : undefined };
      } finally {
        await run("reset lock_timeout").catch(() => {});
      }
    }
    await run("begin");
    try {
      await run(`set local lock_timeout = '${timeout}ms'`);
      const before = await liveWitness("postgres", query, input.sql, analysis, input.defaultSchema, input.principalId);
      if (input.expectedWitness && before !== input.expectedWitness) {
        await run("rollback");
        return { ok: false, code: "schema_state_drift", reason: "The catalog changed since the witness was issued.", applied: false };
      }
      const artifact = await captureIfNeeded(input, query, analysis);
      await run(input.sql);
      const post = await liveWitness("postgres", query, input.sql, analysis, input.defaultSchema, input.principalId);
      if (artifact && input.persist) {
        try {
          await input.persist({ ...artifact, postCatalogWitness: post }, new Date().toISOString());
        } catch (error) {
          await run("rollback");
          throw error;
        }
      }
      await run("commit");
      return { ok: true, postCatalogWitness: post, rollbackFidelity: artifact?.rollbackFidelity, artifact: artifact ? { ...artifact, postCatalogWitness: post } : undefined };
    } catch (error) {
      await run("rollback").catch(() => {});
      throw error;
    }
  });
}

async function executeMysql(
  target: Target,
  input: DdlExecuteInput,
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] },
  timeout: number,
): Promise<DdlExecuteOk | DdlExecuteFail> {
  const engine: CatalogEngine = target.settings.engine === "mariadb" ? "mariadb" : "mysql";
  return await withMysqlWrite(target, async (conn) => {
    const query: CatalogQuery = async (sql, params = []) => (await conn.query(sql, params))[0];
    const previous = Number((await conn.query("select @@SESSION.lock_wait_timeout as n"))[0][0]?.n ?? 31536000);
    const seconds = Math.max(1, Math.ceil(timeout / 1000));
    try {
      await conn.query(`set session lock_wait_timeout = ${seconds}`);
      const before = await liveWitness(engine, query, input.sql, analysis, input.defaultSchema, input.principalId);
      if (input.expectedWitness && before !== input.expectedWitness) {
        return { ok: false, code: "schema_state_drift", reason: "The catalog changed since the witness was issued.", applied: false };
      }
      const artifact = await captureIfNeeded(input, query, analysis);
      if (artifact && input.persist) await input.persist(artifact, new Date().toISOString());
      try {
        await conn.query(input.sql);
      } catch (error) {
        throw error;
      }
      const post = await liveWitness(engine, query, input.sql, analysis, input.defaultSchema, input.principalId);
      return { ok: true, postCatalogWitness: post, rollbackFidelity: artifact?.rollbackFidelity, artifact: artifact ? { ...artifact, postCatalogWitness: post } : undefined };
    } finally {
      await conn.query(`set session lock_wait_timeout = ${Number.isFinite(previous) ? previous : 31536000}`).catch(() => {});
    }
  });
}

async function executeSqlServer(
  target: Target,
  input: DdlExecuteInput,
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] },
  timeout: number,
): Promise<DdlExecuteOk | DdlExecuteFail> {
  return await withSqlServerWrite(target, async (conn) => {
    const query: CatalogQuery = async (sql, params = []) => (await conn.query(sqlServerBound(sql, params, "qmark")))[0];
    try {
      await conn.exec("BEGIN TRANSACTION");
      await conn.exec(`SET LOCK_TIMEOUT ${timeout}`);
      const before = await liveWitness("sqlserver", query, input.sql, analysis, input.defaultSchema, input.principalId);
      if (input.expectedWitness && before !== input.expectedWitness) {
        await conn.exec("ROLLBACK TRANSACTION");
        return { ok: false, code: "schema_state_drift", reason: "The catalog changed since the witness was issued.", applied: false };
      }
      const artifact = await captureIfNeeded(input, query, analysis);
      await conn.exec(input.sql);
      const post = await liveWitness("sqlserver", query, input.sql, analysis, input.defaultSchema, input.principalId);
      if (artifact && input.persist) {
        try {
          await input.persist({ ...artifact, postCatalogWitness: post }, new Date().toISOString());
        } catch (error) {
          await conn.exec("ROLLBACK TRANSACTION");
          throw error;
        }
      }
      await conn.exec("COMMIT TRANSACTION");
      return { ok: true, postCatalogWitness: post, rollbackFidelity: artifact?.rollbackFidelity, artifact: artifact ? { ...artifact, postCatalogWitness: post } : undefined };
    } catch (error) {
      await conn.exec("ROLLBACK TRANSACTION").catch(() => {});
      throw error;
    } finally {
      await conn.exec("SET LOCK_TIMEOUT -1").catch(() => {});
    }
  });
}

async function executeSqlite(
  target: Target,
  input: DdlExecuteInput,
  analysis: { operation: string; actions: string[]; targets: { schema: string | null; name: string }[] },
  timeout: number,
): Promise<DdlExecuteOk | DdlExecuteFail> {
  return await withSqliteWrite(target, async (conn) => {
    const query: CatalogQuery = async (sql, params = []) => {
      const bound = sqliteBound(sql, params, "qmark");
      const mode = /^pragma\b/i.test(bound.sql) ? "internal" : "select";
      return (await conn.query(bound.sql, bound.params, mode))[0];
    };
    const previous = Number((await conn.query("PRAGMA busy_timeout", [], "internal"))[0][0]?.timeout ?? 2000);
    try {
      conn.exec(`PRAGMA busy_timeout = ${timeout}`);
      conn.exec("BEGIN IMMEDIATE");
      const before = await liveWitness("sqlite", query, input.sql, analysis, input.defaultSchema || "main", input.principalId);
      if (input.expectedWitness && before !== input.expectedWitness) {
        conn.exec("ROLLBACK");
        return { ok: false, code: "schema_state_drift", reason: "The catalog changed since the witness was issued.", applied: false };
      }
      const artifact = await captureIfNeeded(input, query, analysis);
      conn.exec(input.sql);
      if (/\b(drop|alter)\b/i.test(input.sql)) {
        const broken = (await conn.query("PRAGMA foreign_key_check", [], "internal"))[0];
        if (broken.length > 0) {
          conn.exec("ROLLBACK");
          return { ok: false, code: "execution_failed", reason: "The DDL left a foreign key violation.", applied: false };
        }
      }
      const post = await liveWitness("sqlite", query, input.sql, analysis, input.defaultSchema || "main", input.principalId);
      if (artifact && input.persist) {
        try {
          await input.persist({ ...artifact, postCatalogWitness: post }, new Date().toISOString());
        } catch (error) {
          conn.exec("ROLLBACK");
          throw error;
        }
      }
      conn.exec("COMMIT");
      return { ok: true, postCatalogWitness: post, rollbackFidelity: artifact?.rollbackFidelity, artifact: artifact ? { ...artifact, postCatalogWitness: post } : undefined };
    } catch (error) {
      try { conn.exec("ROLLBACK"); } catch { /* already closed */ }
      throw error;
    } finally {
      try { conn.exec(`PRAGMA busy_timeout = ${Number.isFinite(previous) ? previous : 2000}`); } catch { /* closing */ }
    }
  });
}
