// Dispatch: capture reverse SQL for the dialects Core supports.
import type { Session } from "../session.ts";
import type { Analysis, Dialect, LiveTable } from "../types.ts";
import { Denied } from "../types.ts";
import { capturePg } from "./capture.ts";
import { captureStructuralRollback } from "./ddl.ts";
import { synthesizeDdlInverse } from "../ddl/inverse.ts";
import type { CatalogEngine } from "../ddl/catalog-witness.ts";
import type { CatalogQuery } from "../ddl/catalog-read.ts";
import { emitRollbackSql, ident } from "./emit-sql.ts";
import { captureMysql, emitMysqlRollbackSql } from "./mysql.ts";
import { captureSqlite, emitSqliteRollbackSql } from "./sqlite.ts";
import { prepareSqlServerRollback } from "./sqlserver.ts";
import { expiresAtFrom } from "./age.ts";
import { captureByteLimit, failRollback, type RollbackArtifact, type RollbackPreparation } from "./types.ts";
import { probesFromMysql, probesFromPg, probesFromSqlite } from "./probes.ts";
import { analyzePg } from "../pg.ts";
import { readSideEffects, riskyFkAction, triggerEventsOf } from "../side-effects.ts";

type Dml = Extract<Analysis, { kind: "dml" }>;
type Structural = Extract<Analysis, { kind: "structural" }>;

export type PrepareRollbackInput = {
  dialect: Dialect;
  sql: string;
  params: unknown[];
  analysis: Dml | Structural;
  decisionId: string;
  maxRows: number;
  retentionDays: number;
  session?: Session;
  table?: LiveTable;
  open: <T>(work: (session: Session) => Promise<T>) => Promise<T>;
  rowsOnly?: boolean;
  /** Guard allow_lossy: accept a structural inverse that cannot restore data (TRUNCATE, DROP TABLE). */
  allowLossy?: boolean;
  maxAgeMs?: number | null;
  invariants?: import("./invariants.ts").RollbackInvariant[];
  tenantId?: string | null;
  casColumns?: string[];
  ignoreColumns?: string[];
  maxCaptureBytes?: number;
  /** Managed DDL: catalog session on resolveDdlTarget(), without RLS role switching. */
  catalog?: {
    engine: CatalogEngine;
    principalId: string | null;
    defaultSchema: string;
    open: <T>(work: (query: CatalogQuery) => Promise<T>) => Promise<T>;
  };
};

function rollbackDenied(error: unknown): never {
  if (error instanceof Denied) throw error;
  throw new Denied(
    "rollback_capture_failed",
    error instanceof Error ? error.message : "Guard could not prepare rollback SQL.",
  );
}

export async function prepareRollback(input: PrepareRollbackInput): Promise<RollbackPreparation> {
  const capturedAt = new Date();
  const context = {
    decisionId: input.decisionId,
    capturedAt: capturedAt.toISOString(),
    maxRows: input.maxRows,
  };
  const expiresAt = expiresAtFrom(capturedAt.toISOString(), input.maxAgeMs, input.retentionDays);
  try {
    let artifact: RollbackArtifact;
    if (input.analysis.kind === "structural") {
      const structural: Structural = input.analysis;
      if (input.catalog) {
        if (input.params.length !== 0) {
          failRollback("rollback_unsupported_ddl", "A managed DDL inverse requires a parameter-free statement.");
        }
        artifact = await input.catalog.open(async (query) => {
          const inverse = await synthesizeDdlInverse({
            engine: input.catalog!.engine,
            query,
            sql: input.sql,
            analysis: structural,
            defaultSchema: input.catalog!.defaultSchema,
            principalId: input.catalog!.principalId,
            maxCaptureBytes: captureByteLimit(input.maxCaptureBytes),
            allowLossy: input.allowLossy === true,
          });
          return {
            sql: inverse.sql,
            statements: inverse.statements,
            statementFingerprint: inverse.statementFingerprint,
            scope: "schema" as const,
            rowCount: inverse.rowCount,
            rollbackFidelity: inverse.rollbackFidelity,
            preCatalogWitness: inverse.preCatalogWitness,
            postCatalogWitness: null,
            nonTransactionalDdl: inverse.nonTransactionalDdl,
            catalogProbes: inverse.catalogProbes,
            affectedObjects: inverse.affectedObjects,
            relaxedNotNullForLossyRestore: inverse.relaxedNotNullForLossyRestore,
          };
        });
      } else if (input.dialect !== "postgres" || input.params.length !== 0) {
        failRollback(
          "rollback_unsupported_ddl",
          "A safe structural inverse is only available for parameter-free PostgreSQL statements.",
        );
      } else artifact = await input.open(async (opened) => {
        const inverse = await captureStructuralRollback(opened, structural, input.sql, context);
        const target = structural.targets[0];
        if (structural.operation !== "truncate" || structural.targets.length !== 1 || !target?.schema) {
          return inverse;
        }
        const live = (await opened.catalog([target], [])).find(
          (t) => t.schema === target.schema && t.name === target.name,
        );
        if (!live?.pgRollbackSignature) return inverse;
        const readPlan = `DELETE FROM ONLY ${ident(live.schema)}.${ident(live.name)}`;
        const parsed = await analyzePg(readPlan, []);
        if (parsed.kind !== "dml") return inverse;
        try {
          const capture = await capturePg(opened, parsed, readPlan, [], live, input.maxRows, false, [], input.maxCaptureBytes);
          return emitRollbackSql(capture, input.decisionId, context.capturedAt, input.sql, true);
        } catch (error) {
          if (
            error instanceof Denied &&
            ["rollback_row_limit", "rollback_requires_pk", "rollback_ambiguous_dml"].includes(error.code)
          ) {
            return inverse;
          }
          throw error;
        }
      });
    } else {
      if (!input.session || !input.table) {
        failRollback("rollback_capture_failed", "Missing the read session or target table for rollback capture.");
      }
      const explicitRowsOnly = input.rowsOnly === true;
      let rowsOnly = explicitRowsOnly;
      // Guard already denied CASCADE / triggers that fire for this operation.
      // Strict capture still refuses any inbound FK or trigger, so an UPDATE of a
      // non-key column would fail even when ON DELETE CASCADE cannot run. Capture
      // the parent rows alone in that case, and keep scope "rows" so apply can
      // restore the parent image. Explicit rollback_scope: rows_only stays rows_only.
      if (!rowsOnly && input.session && input.table && input.analysis.kind === "dml") {
        const dml = input.analysis;
        const effects = await readSideEffects(input.session, input.dialect, input.table.schema, input.table.name);
        const operation = dml.operation;
        const triggerEvents = triggerEventsOf(effects);
        const triggerHit = triggerEvents.some((item) => item.events.includes(operation) || (operation === "insert" && item.events.includes("delete")));
        const cascadeHit = effects.cascade.some((fk) => {
          if (operation === "delete" || operation === "insert" || dml.replace === true) return riskyFkAction(fk.on_delete);
          if (operation === "update" || dml.conflictUpdate === true) return riskyFkAction(fk.on_update);
          return false;
        });
        const pgUnsafe = input.dialect === "postgres" && !input.table.pgRollbackSignature;
        if ((effects.triggers.length > 0 || effects.cascade.length > 0 || pgUnsafe) && !triggerHit && !cascadeHit) rowsOnly = true;
      }
      const casNames = (columns: string[]) => {
        const ignore = new Set((input.ignoreColumns ?? []).map((name) => name.toLowerCase()));
        if (input.analysis.kind === "dml" && input.analysis.operation === "update") {
          return input.casColumns?.length ? input.casColumns : columns;
        }
        return columns.filter((name) => !ignore.has(name.toLowerCase()));
      };
      if (input.dialect === "postgres") {
        const capture = await capturePg(input.session, input.analysis, input.sql, input.params, input.table, input.maxRows, rowsOnly, input.casColumns ?? [], input.maxCaptureBytes);
        capture.casColumns = casNames(capture.columns.map((column) => column.name));
        artifact = { ...emitRollbackSql(capture, input.decisionId, context.capturedAt, input.sql), probes: probesFromPg(capture) };
      } else if (input.dialect === "mysql") {
        const capture = await captureMysql(input.session, input.analysis, input.sql, input.params, input.table, input.maxRows, rowsOnly, input.maxCaptureBytes);
        const names = casNames(capture.columns.map((column) => column.name));
        capture.cas = names.flatMap((name) => {
          const index = capture.columns.findIndex((column) => column.name === name);
          return index < 0 ? [] : [index];
        });
        artifact = { ...emitMysqlRollbackSql(capture, input.decisionId, context.capturedAt, input.sql), probes: probesFromMysql(capture) };
      } else if (input.dialect === "sqlite") {
        const capture = await captureSqlite(input.session, input.analysis, input.sql, input.params, input.table, input.maxRows, rowsOnly, input.maxCaptureBytes);
        const names = casNames(capture.columns.map((column) => column.name));
        capture.cas = names.flatMap((name) => {
          const index = capture.columns.findIndex((column) => column.name === name);
          return index < 0 ? [] : [index];
        });
        artifact = { ...emitSqliteRollbackSql(capture, input.decisionId, context.capturedAt, input.sql), probes: probesFromSqlite(capture) };
      } else {
        artifact = await prepareSqlServerRollback(
          input.session,
          input.analysis,
          input.sql,
          input.params,
          input.table,
          input.maxRows,
          input.decisionId,
          context.capturedAt,
          rowsOnly,
          input.casColumns ?? [],
          input.ignoreColumns ?? [],
          input.analysis.kind === "dml" ? input.analysis.operation : "update",
          input.maxCaptureBytes,
        );
      }
      if (explicitRowsOnly && artifact.scope === "rows") artifact = { ...artifact, scope: "rows_only" };
      if (!explicitRowsOnly && artifact.scope === "rows_only") artifact = { ...artifact, scope: "rows" };
    }
    if (artifact.scope === "schema_lossy" && input.allowLossy !== true) {
      failRollback(
        "rollback_unsupported_ddl",
        "The only inverse for this statement restores the schema but not the data (schema_lossy). Set allow_lossy: true on the guard to accept that.",
      );
    }
    if (artifact.probes) {
      const ignore = new Set((input.ignoreColumns ?? []).map((name) => name.toLowerCase()));
      const cas = input.analysis.kind === "dml" && input.analysis.operation === "update"
        ? (input.casColumns?.length ? input.casColumns : artifact.probes.columns)
        : artifact.probes.columns.filter((name) => !ignore.has(name.toLowerCase()));
      artifact = { ...artifact, probes: { ...artifact.probes, casColumns: cas } };
    }
    artifact = {
      ...artifact,
      expiresAt,
      invariants: input.invariants,
      tenantId: input.tenantId ?? null,
    };
    return { status: "ready", artifact, capturedAt: context.capturedAt, expiresAt };
  } catch (error) {
    return rollbackDenied(error);
  }
}
