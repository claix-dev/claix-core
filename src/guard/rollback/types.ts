import { Denied } from "../types.ts";

export type RollbackCode =
  | "rollback_requires_pk"
  | "rollback_row_limit"
  | "rollback_ambiguous_dml"
  | "rollback_unsupported_ddl"
  | "rollback_lossy_not_allowed"
  | "rollback_capture_failed"
  | "rollback_payload_too_large";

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
  casColumns?: string[];
};

export type RollbackScope = "rows" | "rows_only" | "schema" | "schema_lossy";

/** Canonical cell used by `claix rollback verify`. Null image means the row is absent. */
export type RollbackProbeRow = {
  key: (string | null)[];
  /** Human-readable primary key for CLI/API/MCP drift output. Lookup still uses `key`. */
  displayKey?: (string | null)[];
  before: (string | null)[] | null;
  after: (string | null)[] | null;
};

/** Column metadata the MySQL/MariaDB apply re-checks inside its write transaction. */
export type MysqlApplyColumn =
  & { name: string; fingerprint: string; onUpdate?: boolean }
  & (
    | { kind: "integer" }
    | { kind: "text" }
    | { kind: "decimal"; precision: number; scale: number }
    | { kind: "temporal"; fsp: number }
  );

export type MysqlApplyMeta = {
  server: "mysql" | "mariadb";
  tableId: string;
  upsert: boolean;
  rowsOnly: boolean;
  columns: MysqlApplyColumn[];
};

export type RollbackVerifyPlan = {
  dialect: string;
  schema: string;
  table: string;
  columns: string[];
  pk: string[];
  rows: RollbackProbeRow[];
  /** PostgreSQL: qualified type of each pk column, so verify can use the primary key index. */
  pkTypes?: string[];
  /** MySQL/MariaDB: what the automatic apply re-checks before and after the inverse DML. */
  mysql?: MysqlApplyMeta;
  /** Columns the CAS compares. UPDATE: PK ∪ SET ∪ witness. INSERT reverse: all stored minus ignore. */
  casColumns?: string[];
};

export type RollbackArtifact = {
  sql: string;
  scope: RollbackScope;
  rowCount: number;
  probes?: RollbackVerifyPlan;
  /** End of retention; apply refuses the rollback afterwards. */
  expiresAt?: string;
  invariants?: import("./invariants.ts").RollbackInvariant[];
  tenantId?: string | null;
  rollbackFidelity?: "full" | "schema_only";
  preCatalogWitness?: string | null;
  postCatalogWitness?: string | null;
  nonTransactionalDdl?: boolean;
  catalogProbes?: import("../ddl/inverse.ts").CatalogProbe[];
  affectedObjects?: { schema: string; name: string; kind: string }[];
  relaxedNotNullForLossyRestore?: boolean;
  statements?: string[];
  statementFingerprint?: string | null;
};

/** A safety check refused the automatic apply. The message is safe to return to API callers. */
export class RollbackApplyRefused extends Error {
  constructor(readonly code: string, message: string, readonly status = 409) {
    super(message);
    this.name = "RollbackApplyRefused";
  }
}

export type RollbackPreparation =
  | { status: "plan_disabled" }
  | { status: "ready"; artifact: RollbackArtifact; capturedAt: string; expiresAt: string };

export const MAX_SQL_BYTES = 64 * 1024 * 1024;
/** Default hard cap for one rollback capture (32 MiB). Configurable as rollback.max_capture_bytes. */
export const MAX_CAPTURE_BYTES = 33_554_432;

export function captureByteLimit(value: number | undefined): number {
  return Number.isSafeInteger(value) && (value as number) > 0 ? value as number : MAX_CAPTURE_BYTES;
}

export function payloadTooLarge(): never {
  failRollback("rollback_payload_too_large", "The rollback capture exceeds max_capture_bytes.");
}

/** Add `add` bytes to a running capture total and abort as soon as the cap is crossed. */
export function addCaptureBytes(used: number, add: number, limit: number): number {
  const next = used + (Number.isFinite(add) && add > 0 ? add : 0);
  if (!Number.isFinite(next) || next > limit) payloadTooLarge();
  return next;
}

export const ROWS_ONLY_NOTE =
  "Scope rows_only: inverse SQL restores only the parent table rows. Child rows and trigger effects are not restored.";
