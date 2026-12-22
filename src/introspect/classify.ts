// Deterministic sensitivity, tenant and skip heuristics. No model is called.
import type { ColumnSensitivity, IntrospectedColumn, IntrospectedTable, RawColumn, RawTable } from "./types.ts";

const SYSTEM_TABLES = new Set([
  "_prisma_migrations", "schema_migrations", "ar_internal_metadata", "knex_migrations", "knex_migrations_lock",
  "typeorm_metadata", "__efmigrationshistory", "flyway_schema_history", "databasechangelog", "databasechangeloglock",
  "alembic_version", "django_migrations", "django_session", "goose_db_version", "__drizzle_migrations", "spatial_ref_sys",
  "claix_rollbacks", "claix_approvals",
]);

const CREDENTIAL_TABLES = new Set([
  "sessions", "user_sessions", "auth_sessions", "api_keys", "api_tokens", "access_tokens", "refresh_tokens",
  "oauth_tokens", "password_resets", "password_reset_tokens", "verification_tokens", "webhook_secrets",
  "mfa_secrets", "credentials",
]);

const SECRET_NAMES = new Set([
  "password", "passwd", "pwd", "password_hash", "hashed_password", "passhash", "salt", "secret", "secret_key",
  "client_secret", "webhook_secret", "private_key", "api_key", "apikey", "access_token", "refresh_token", "id_token",
  "session_token", "auth_token", "reset_token", "csrf_token", "token", "token_hash", "otp", "totp_secret", "mfa_secret",
  "recovery_codes", "pin_hash", "cvv", "cvc", "card_number",
]);

const TOKEN_METRICS = new Set([
  "prompt_tokens", "completion_tokens", "total_tokens", "max_tokens", "token_count", "tokens_used", "input_tokens", "output_tokens",
]);

const PII_NAMES = new Set([
  "email", "user_email", "customer_email", "phone", "phone_number", "mobile", "ssn", "tax_id", "vat_number", "dni", "nif",
  "passport_number", "iban", "bank_account", "routing_number", "street_address", "billing_address", "shipping_address",
  "ip_address", "last_sign_in_ip", "date_of_birth", "birth_date", "dob",
]);

export const TENANT_CANDIDATES = [
  "tenant_id", "workspace_id", "organization_id", "org_id", "account_id", "team_id", "company_id", "customer_id",
];

const fold = (value: string) => value.toLowerCase();

export function isSystemTable(name: string): boolean {
  const key = fold(name);
  return SYSTEM_TABLES.has(key) || key.startsWith("sqlite_");
}

export function isCredentialTable(name: string): boolean {
  return CREDENTIAL_TABLES.has(fold(name));
}

function numericType(dataType: string): boolean {
  return /^(tinyint|smallint|mediumint|int|integer|bigint|decimal|numeric|real|float|double|number|serial|bigserial)/i.test(dataType.trim());
}

function booleanType(dataType: string): boolean {
  return /^(bool|boolean|bit)/i.test(dataType.trim());
}

export function classifyColumn(column: RawColumn): { sensitivity: ColumnSensitivity; reason?: string } {
  const name = fold(column.name);
  if (TOKEN_METRICS.has(name) || (name.endsWith("_tokens") && numericType(column.data_type)) || (name.includes("token") && numericType(column.data_type))) {
    return { sensitivity: "none" };
  }
  if (SECRET_NAMES.has(name) || name.startsWith("encrypted_") || name.endsWith("_password") || name.endsWith("_secret") || name.endsWith("_token") || name.endsWith("_api_key")) {
    return { sensitivity: "secret", reason: `${column.name} looks like a credential or secret` };
  }
  if (booleanType(column.data_type) || name.endsWith("_verified") || name.endsWith("_opt_in") || name.endsWith("_at")) {
    return { sensitivity: "none" };
  }
  if (PII_NAMES.has(name) || name.endsWith("_email") || name.endsWith("_phone")) {
    return { sensitivity: "pii", reason: `${column.name} looks like personal or financial data` };
  }
  return { sensitivity: "none" };
}

export function detectTenantColumn(table: { name: string; columns: { name: string }[]; primary_key: string[] }): string | undefined {
  const names = new Set(table.columns.map((column) => fold(column.name)));
  const pk = new Set(table.primary_key.map(fold));
  for (const candidate of TENANT_CANDIDATES) {
    if (!names.has(candidate)) continue;
    // The root entity's own primary key is not a tenant filter.
    if (pk.has(candidate) && pk.size === 1 && fold(table.name).replace(/s$/, "") === candidate.replace(/_id$/, "")) continue;
    return table.columns.find((column) => fold(column.name) === candidate)?.name;
  }
  return undefined;
}

function usableTenantColumn(table: { name: string; columns: { name: string }[]; primary_key: string[] }, candidate: string): string | undefined {
  const names = new Set(table.columns.map((column) => fold(column.name)));
  if (!names.has(candidate)) return undefined;
  const pk = new Set(table.primary_key.map(fold));
  if (pk.has(candidate) && pk.size === 1 && fold(table.name).replace(/s$/, "") === candidate.replace(/_id$/, "")) return undefined;
  return table.columns.find((column) => fold(column.name) === candidate)?.name;
}

export function recommendedTenantColumn(tables: IntrospectedTable[]): string | undefined {
  const counts = new Map<string, number>();
  for (const table of tables) {
    if (table.skip_reason) continue;
    for (const candidate of TENANT_CANDIDATES) {
      if (!usableTenantColumn(table, candidate)) continue;
      counts.set(candidate, (counts.get(candidate) ?? 0) + 1);
    }
  }
  let best: string | undefined;
  let bestCount = 0;
  for (const candidate of TENANT_CANDIDATES) {
    const count = counts.get(candidate) ?? 0;
    if (count > bestCount) {
      best = candidate;
      bestCount = count;
    }
  }
  return bestCount > 0 ? best : undefined;
}

/** Prefer the schema-wide tenant column when the table has it, so generated scopes share one parameter. */
export function applyRecommendedTenant(table: IntrospectedTable, recommended: string | undefined): void {
  if (!recommended || table.skip_reason) return;
  const column = usableTenantColumn(table, recommended);
  if (column) table.detected_tenant_column = column;
}

export function classifyTable(raw: RawTable): IntrospectedTable {
  const columns: IntrospectedColumn[] = raw.columns.map((column) => {
    const classified = classifyColumn(column);
    const ordinal = raw.primary_key.findIndex((name) => fold(name) === fold(column.name));
    return {
      name: column.name,
      data_type: column.data_type,
      nullable: column.nullable,
      is_primary_key: ordinal >= 0,
      ...(ordinal >= 0 ? { pk_ordinal: ordinal + 1 } : {}),
      is_generated: column.is_generated,
      is_identity_or_serial: column.is_identity_or_serial,
      has_default: column.has_default,
      sensitivity: classified.sensitivity,
      ...(classified.reason ? { sensitivity_reason: classified.reason } : {}),
    };
  });
  const table: IntrospectedTable = {
    schema: raw.schema,
    name: raw.name,
    kind: raw.kind,
    columns,
    primary_key: raw.primary_key,
    foreign_keys: raw.foreign_keys,
  };
  if (isSystemTable(raw.name)) table.skip_reason = "system_or_migration_table";
  else if (isCredentialTable(raw.name)) table.skip_reason = "sensitive_credential_table";
  else if (!columns.some((column) => column.sensitivity === "none")) table.skip_reason = "no_safe_columns";
  const tenant = detectTenantColumn(table);
  if (tenant) table.detected_tenant_column = tenant;
  return table;
}
