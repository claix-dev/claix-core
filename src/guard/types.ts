import type { ColumnType } from "./policy.ts";
import type { DmlOperation, StructuralOperation } from "./statements.ts";

export type Dialect = "postgres" | "mysql" | "sqlserver" | "sqlite";

/** A statement-level "no". The checker fails closed: anything it cannot prove safe ends here. */
export class Denied extends Error {
  constructor(readonly code: string, readonly reason: string) {
    super(code);
  }
}

/** A table as the agent wrote it. schema is null when the name was not qualified. */
export type TableName = { schema: string | null; name: string };

export type LiveColumn = {
  name: string;
  type: ColumnType;
  /** Cast target that reproduces the value the column would store, or null to keep the expression as is. */
  cast: string | null;
  generated: boolean;
  isPrimaryKey: boolean;
  /** PostgreSQL pg_catalog typname for rollback capture, or null when not a built-in type. */
  pgRollbackType?: string | null;
  /** PostgreSQL GENERATED ALWAYS AS IDENTITY. */
  identityAlways?: boolean;
};

export type LiveTable = {
  schema: string;
  name: string;
  kind: "table" | "view" | "other";
  columns: LiveColumn[];
  /** md5 fingerprint of a safe PostgreSQL table layout, used to refuse stale rollback scripts. */
  pgRollbackSignature?: string;
  /** Same fingerprint for an ordinary table, including tables with triggers or inbound CASCADE. */
  pgRollbackPlainSignature?: string;
};

export type Analysis =
  | {
    kind: "dml";
    operation: DmlOperation;
    target: TableName;
    conflictUpdate: boolean;
    replace: boolean;
    plan: unknown;
    /** Unqualified tables the statement reads besides its target (subqueries, FROM, USING). */
    refs: string[];
  }
  | { kind: "read" }
  | { kind: "session" }
  /** DDL and disguised writes. Allowed only when a rule covers every action on every target. */
  | {
    kind: "structural";
    operation: StructuralOperation;
    actions: string[];
    targets: TableName[];
    /** table: match schema.table rules. schema and global match only a "*" rule. */
    scope: "table" | "schema" | "global";
  }
  /** Session or server operations that stay denied whenever the connection has any guard. */
  | { kind: "lock"; action: string }
  | { kind: "other"; statement: string };

/**
 * The rows a statement would touch, as one SELECT the customer database evaluates.
 * Per needed target column k it exposes n_k (value after), o_k (value before),
 * u_k (true when the value after cannot be known before running) and w_k (written by this row).
 */
export type RowSet = {
  sql: string;
  params: unknown[];
  index: Map<string, number>;
  hasNew: boolean;
  hasOld: boolean;
  /** Columns that may be unknown on some row; their u_k column exists. */
  unknown: Set<string>;
  /** INSERT: how each needed column is written. "row" means w_k varies per row. */
  written: Map<string, "always" | "never" | "row">;
  /** UPDATE: columns in SET. */
  setColumns: Set<string>;
  /** Columns the WHERE fixes with = or IN over literals or parameters, joined by AND at the top. */
  pins: Set<string>;
  /** MySQL LIMIT that could not be reproduced exactly: rows is a superset and at most n of them change. */
  cap: number | null;
  /** PostgreSQL UPDATE ... FROM: rows may repeat a target row; the check counts repeats. */
  repeats: boolean;
};

export const ROWS = "__claix_rows";
export const ROW = "__claix_r";
export const BATCH = "__claix_b";
export const RESERVED_PREFIX = "__claix";

export const MAX_INSERT_ROWS = 5000;
