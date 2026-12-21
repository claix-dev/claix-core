// Dispatch: capture reverse SQL for the dialects Core supports.
import type { Session } from "../session.ts";
import type { Analysis, Dialect, LiveTable } from "../types.ts";
import { Denied } from "../types.ts";
import { capturePg } from "./capture.ts";
import { captureStructuralRollback } from "./ddl.ts";
import { emitRollbackSql, ident } from "./emit-sql.ts";
import { captureMysql, emitMysqlRollbackSql } from "./mysql.ts";
import { captureSqlite, emitSqliteRollbackSql } from "./sqlite.ts";
import { prepareSqlServerRollback } from "./sqlserver.ts";
import { failRollback, type RollbackArtifact, type RollbackPreparation } from "./types.ts";
import { probesFromMysql, probesFromPg, probesFromSqlite } from "./probes.ts";
import { analyzePg } from "../pg.ts";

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
  const expiresAt = new Date(capturedAt.getTime() + input.retentionDays * 86_400_000).toISOString();
  try {
    let artifact: RollbackArtifact;
    if (input.analysis.kind === "structural") {
      const structural: Structural = input.analysis;
      if (input.dialect !== "postgres" || input.params.length !== 0) {
        failRollback(
          "rollback_unsupported_ddl",
          "A safe structural inverse is only available for parameter-free PostgreSQL statements.",
        );
      }
      artifact = await input.open(async (opened) => {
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
          const capture = await capturePg(opened, parsed, readPlan, [], live, input.maxRows);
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
      const rowsOnly = input.rowsOnly === true;
      if (input.dialect === "postgres") {
        const capture = await capturePg(input.session, input.analysis, input.sql, input.params, input.table, input.maxRows, rowsOnly);
        artifact = { ...emitRollbackSql(capture, input.decisionId, context.capturedAt, input.sql), probes: probesFromPg(capture) };
      } else if (input.dialect === "mysql") {
        const capture = await captureMysql(input.session, input.analysis, input.sql, input.params, input.table, input.maxRows, rowsOnly);
        artifact = { ...emitMysqlRollbackSql(capture, input.decisionId, context.capturedAt, input.sql), probes: probesFromMysql(capture) };
      } else if (input.dialect === "sqlite") {
        const capture = await captureSqlite(input.session, input.analysis, input.sql, input.params, input.table, input.maxRows, rowsOnly);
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
        );
      }
      if (rowsOnly && artifact.scope === "rows") artifact = { ...artifact, scope: "rows_only" };
    }
    if (artifact.scope === "schema_lossy" && input.allowLossy !== true) {
      failRollback(
        "rollback_unsupported_ddl",
        "The only inverse for this statement restores the schema but not the data (schema_lossy). Set allow_lossy: true on the guard to accept that.",
      );
    }
    artifact = { ...artifact, expiresAt };
    return { status: "ready", artifact, capturedAt: context.capturedAt, expiresAt };
  } catch (error) {
    return rollbackDenied(error);
  }
}
