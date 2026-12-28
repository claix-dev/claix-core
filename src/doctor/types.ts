// Pure contract of `claix doctor`. Nothing here touches the filesystem, a driver or
// the environment, so Claix Cloud can run the same engine with its own read-only query.

export type DoctorDialect = "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";

export type DoctorQueryResult = { rows: Record<string, unknown>[] };

/** A READ ONLY query. Placeholders are `$1` on PostgreSQL and `?` elsewhere. */
export type DoctorQuery = (sql: string, params?: unknown[]) => Promise<DoctorQueryResult>;

export type DoctorRoutePolicy = {
  id: string;
  /** Qualified `schema.table`. */
  tables: { name: string; columns: string[] }[];
};

export type DoctorGuardPolicy = {
  id: string;
  operation: string;
  /** Qualified `schema.table`. `*` means every table. */
  tables: string[];
  /** Columns the rules read on the target table. Empty when the guard names none. */
  columns: string[];
  /** Other tables the rules read (exists / count / agg subqueries) and their columns. */
  reads: { name: string; columns: string[] }[];
  /** Write columns named by the rules (`written` and `new.col`). Empty when the rules name none. */
  writtenColumns: string[];
  /** Same write columns, kept for hardening hints when the role holds table-level UPDATE. */
  suggestedUpdateColumns?: string[];
  executeOnAllow: boolean;
  rollback: boolean;
  /** Sibling tables named by rollback invariants; doctor checks SELECT on them. */
  invariantTables?: string[];
};

export type DoctorPolicies = {
  retrieveRoutes: DoctorRoutePolicy[];
  guards: DoctorGuardPolicy[];
  rollback: { allowApply: boolean };
};

/** Injected by the host: OS-level facts about the SQLite file. Never part of the pure engine. */
export type SqliteFileFacts = {
  path: string;
  memory: boolean;
  readOnlyUri: boolean;
  fileWritable: boolean;
  directoryWritable: boolean;
};

export type SqliteFileCheck = () => Promise<SqliteFileFacts> | SqliteFileFacts;

export type DoctorInput = {
  dialect: DoctorDialect;
  query: DoctorQuery;
  policies: DoctorPolicies;
  /** Schema (database on MySQL) that unqualified names resolve to. */
  defaultSchema: string;
  sqliteFileCheck?: SqliteFileCheck;
  /** `ok` also requires zero warnings. */
  strict?: boolean;
  /** When set, doctor checks the connection role cannot bypass RLS. */
  rlsBridge?: { localRole: string | null } | null;
  /**
   * Second connection, present only when CLAIX_DDL_DSN is set.
   * Undefined means one DSN: the primary connection is the DDL principal.
   */
  ddlRole?: {
    ddl: string | null;
    database: string;
    superuser: string | null;
    bypassRls: boolean;
  } | null;
};

export type DoctorSeverity = "error" | "warn" | "info";
export type DoctorCategory = "connection" | "hygiene" | "retrieve" | "guard" | "rollback";

export type DoctorTarget = { schema?: string; table?: string; column?: string; policy_id?: string };

export type DoctorFinding = {
  code: string;
  severity: DoctorSeverity;
  category: DoctorCategory;
  target?: DoctorTarget;
  message: string;
  /** GRANT statements that fix an error, or commented `-- Optional hardening:` lines for a warning. */
  remediation_sql?: string[];
};

export type DoctorConnection = {
  dialect: DoctorDialect;
  server_version: string;
  database: string;
  current_user: string;
  /** MySQL / MariaDB account `'user'@'host'` that holds the grants. */
  grantee?: string;
  /** The server or role refuses writes regardless of table grants. */
  read_only_mode: boolean;
};

export type DoctorReport = {
  ok: boolean;
  connection: DoctorConnection;
  summary: { errors: number; warnings: number; infos: number; checked_routes: number; checked_guards: number };
  findings: DoctorFinding[];
  /** GRANT statements that clear every error. Hardening suggestions are comments. */
  remediation_sql: string[];
};

/** What a dialect learns about one table. */
export type TableFacts = {
  schema: string;
  table: string;
  exists: boolean;
  kind: "table" | "view";
  columns: { name: string; generated: boolean; identity: boolean; hasDefault: boolean }[];
  primaryKey: string[];
  /** Inbound foreign keys whose ON DELETE / ON UPDATE is CASCADE, SET NULL or SET DEFAULT. */
  cascadingRefs: string[];
  triggers: string[];
  inboundFks?: { table: string; onDelete: string; onUpdate: string }[];
  triggerEvents?: { name: string; events: string[] }[];
  rowSecurity: boolean;
  /** PostgreSQL sequences behind serial defaults the role cannot use. */
  sequencesWithoutUsage: string[];
};

export type Privilege = "SELECT" | "INSERT" | "UPDATE" | "DELETE";

/** Effective privileges of the current role on one table. */
export type TablePrivileges = {
  /** Privilege held on the whole table (or schema / database / server). */
  table: Record<Privilege, boolean>;
  /** Columns where the privilege holds, table level included. */
  columns: Record<"SELECT" | "INSERT" | "UPDATE", Set<string>>;
  schemaUsage: boolean;
  /** SQL Server: ALTER on the table (needed for IDENTITY_INSERT). */
  alter: boolean;
};

export type ServerFacts = {
  connection: DoctorConnection;
  superuser: string | null;
  bypassRls: boolean;
  ddl: string | null;
  /** Global CREATE/ALTER ROUTINE on MySQL. */
  routineAdmin: boolean;
  queryOnly: boolean | null;
  journalMode: string | null;
  notes: DoctorFinding[];
};

export interface DoctorDialectDriver {
  server(query: DoctorQuery, input: DoctorInput): Promise<ServerFacts>;
  table(query: DoctorQuery, schema: string, table: string, input: DoctorInput): Promise<TableFacts>;
  privileges(query: DoctorQuery, facts: TableFacts, input: DoctorInput): Promise<TablePrivileges>;
  /** User tables the role can see, capped. */
  listTables(query: DoctorQuery, input: DoctorInput, limit: number): Promise<{ schema: string; table: string }[]>;
  canSelect(query: DoctorQuery, schema: string, table: string, input: DoctorInput): Promise<boolean>;
}
