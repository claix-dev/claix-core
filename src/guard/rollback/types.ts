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
  rowsOnly?: boolean;
};

export type RollbackScope = "rows" | "rows_only" | "schema" | "schema_lossy";

/** Canonical cell used by `claix rollback verify`. Null image means the row is absent. */
export type RollbackProbeRow = {
  key: (string | null)[];
  before: (string | null)[] | null;
  after: (string | null)[] | null;
};

export type RollbackVerifyPlan = {
  dialect: string;
  schema: string;
  table: string;
  columns: string[];
  pk: string[];
  rows: RollbackProbeRow[];
};

export type RollbackArtifact = {
  sql: string;
  scope: RollbackScope;
  rowCount: number;
  probes?: RollbackVerifyPlan;
};

export type RollbackPreparation =
  | { status: "plan_disabled" }
  | { status: "ready"; artifact: RollbackArtifact; capturedAt: string; expiresAt: string };

export const MAX_SQL_BYTES = 4 * 1024 * 1024;
export const MAX_CAPTURE_BYTES = 1024 * 1024;

export const ROWS_ONLY_NOTE =
  "Scope rows_only: inverse SQL restores only the parent table rows. Child rows and trigger effects are not restored.";
