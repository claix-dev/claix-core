import { Denied } from "../types.ts";

export type RollbackCode =
  | "rollback_requires_pk"
  | "rollback_row_limit"
  | "rollback_ambiguous_dml"
  | "rollback_unsupported_ddl"
  | "rollback_capture_failed";

export function failRollback(code: RollbackCode, reason: string): never {
  throw new Denied(code, reason);
}

// Hex-encoded UTF-8 of PostgreSQL's native output, not JS-coerced numbers/dates.
export type Cell = string | null;
export type CapturedColumn = { name: string; pgType: string; identityAlways: boolean };
export type RollbackCapture = {
  operation: "insert" | "update" | "delete" | "upsert";
  schema: string;
  table: string;
  pgTableSignature: string;
  columns: CapturedColumn[];
  pk: number[];
  written: number[];
  rows: { before: Cell[]; after: Cell[] }[];
};

export type RollbackArtifact = {
  sql: string;
  scope: "rows" | "schema" | "schema_lossy";
  rowCount: number;
};

export type RollbackPreparation =
  | { status: "plan_disabled" }
  | { status: "ready"; artifact: RollbackArtifact; capturedAt: string; expiresAt: string };

export const MAX_SQL_BYTES = 4 * 1024 * 1024;
export const MAX_CAPTURE_BYTES = 1024 * 1024;
