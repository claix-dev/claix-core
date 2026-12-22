// Pure contract of `claix init --introspect`. Nothing here touches the filesystem,
// a driver or the environment, so Claix Cloud can run the same engine.

export type IntrospectDialect = "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";

export type IntrospectQuery = (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[] }>;

export type IntrospectOptions = {
  schemas?: string[];
  tables?: string[];
  maxTables?: number;
  includeViews?: boolean;
};

export type IntrospectInput = {
  dialect: IntrospectDialect;
  query: IntrospectQuery;
  options?: IntrospectOptions;
};

export type ColumnSensitivity = "none" | "secret" | "pii";

export type IntrospectedColumn = {
  name: string;
  data_type: string;
  nullable: boolean;
  is_primary_key: boolean;
  pk_ordinal?: number;
  is_generated: boolean;
  is_identity_or_serial: boolean;
  has_default: boolean;
  sensitivity: ColumnSensitivity;
  sensitivity_reason?: string;
};

export type IntrospectedForeignKey = {
  column: string;
  ref_schema?: string;
  ref_table: string;
  ref_column: string;
  on_delete?: string;
};

export type TableSkipReason = "system_or_migration_table" | "sensitive_credential_table" | "no_safe_columns";

export type IntrospectedTable = {
  schema?: string;
  name: string;
  kind: "table" | "view";
  columns: IntrospectedColumn[];
  primary_key: string[];
  foreign_keys: IntrospectedForeignKey[];
  detected_tenant_column?: string;
  skip_reason?: TableSkipReason;
};

export type GeneratedPolicyFile = {
  path: string;
  kind: "config" | "rollback" | "retrieve" | "guard";
  target_table?: string;
  content: string;
};

export type IntrospectWarningCode =
  | "table_missing_primary_key"
  | "no_tenant_column_detected"
  | "skipped_sensitive_table"
  | "all_columns_sensitive"
  | "table_limit_reached"
  | "no_user_tables_found";

export type IntrospectWarning = {
  code: IntrospectWarningCode;
  target?: string;
  message: string;
};

export type IntrospectReport = {
  ok: boolean;
  connection: { dialect: IntrospectDialect; database: string; default_schema?: string };
  summary: {
    inspected_tables: number;
    skipped_system_tables: number;
    skipped_sensitive_tables: number;
    generated_routes: number;
    generated_guards: number;
    excluded_sensitive_columns: number;
  };
  recommended_tenant_column?: string;
  tables: IntrospectedTable[];
  files: GeneratedPolicyFile[];
  warnings: IntrospectWarning[];
};

/** Raw catalog row before classification. */
export type RawColumn = {
  name: string;
  data_type: string;
  nullable: boolean;
  is_generated: boolean;
  is_identity_or_serial: boolean;
  has_default: boolean;
};

export type RawTable = {
  schema: string;
  name: string;
  kind: "table" | "view";
  columns: RawColumn[];
  primary_key: string[];
  foreign_keys: IntrospectedForeignKey[];
};

export type CatalogSnapshot = {
  database: string;
  defaultSchema: string;
  tables: RawTable[];
};

export interface IntrospectDialectDriver {
  read(query: IntrospectQuery, input: IntrospectInput): Promise<CatalogSnapshot>;
}
