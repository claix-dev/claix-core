// The only place that reads process.env. Everything else receives CoreEnv.
import { closeSync, existsSync, openSync, readFileSync, readSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { isLocalHost, type SsrfPolicy } from "./db/net.ts";
import { loadNamedApiKeys } from "./auth/load.ts";
import { apiKeysEqual, hasAdminKey, type ApiKeyRecord } from "./auth/keys.ts";

export type Engine = "postgres" | "mysql" | "mariadb" | "sqlserver" | "sqlite";
export type SslMode = "disable" | "require" | "verify-full";

export type ServerSettings = {
  engine: "postgres" | "mysql" | "mariadb" | "sqlserver";
  host: string;
  port: number;
  database: string;
  user: string;
  password: string;
  ssl: SslMode;
  ca: string | null;
  /** Schema unqualified table names resolve to. `public`, the database name, `dbo`, or `main` unless CLAIX_DB_SCHEMA is set. */
  schema: string;
};

export type SqliteSettings = {
  engine: "sqlite";
  path: string;
  database: string;
  /** Name used in guards and routes. The file itself is always SQLite's `main`. */
  schema: string;
};

export type DbSettings = ServerSettings | SqliteSettings;

export type LlmSettings = {
  key: string | null;
  baseUrl: string | null;
  model: string | null;
  provider: string | null;
};

export type LogLevel = "debug" | "info" | "warn";

/** When no guard watches the statement's table and operation (and no allow-rule denies it). */
export type GuardUnmatched = "allow" | "deny";

export type CoreEnv = {
  /** The agent credential: check-sql, retrieve, mcp and rollback. Legacy CLAIX_API_KEY is always runtime. */
  apiKey: string;
  /** The operator credential: authoring, approvals and config audit. Null disables those endpoints. */
  adminKey: string | null;
  /** Every configured key with its role. Secrets stay in this process; traces record id and role only. */
  apiKeys: ApiKeyRecord[];
  /** Deny every Guard check that arrives without a tenant, even when claix/tenant.yaml does not exist. */
  requireTenant: boolean;
  bind: string;
  port: number;
  configDir: string;
  dataDir: string;
  logLevel: LogLevel;
  traces: boolean;
  /** Always deny. Kept so older configs that set CLAIX_GUARD_UNMATCHED still boot; it does not open a statement. */
  guardUnmatched: GuardUnmatched;
  db: DbSettings | null;
  /** Why db is null: missing or invalid CLAIX_DB_* variables. Empty when db is set. */
  dbIssues: string[];
  /** Optional DDL connection from CLAIX_DDL_DSN. Null when unset. Same dialect as db. */
  ddlDb: DbSettings | null;
  ssrf: SsrfPolicy;
  llm: LlmSettings;
  /** Catalog metadata cache TTL. 0 disables the cache. Default 15000. */
  catalogCacheTtlMs: number;
};

export class EnvError extends Error {
  constructor(readonly issues: string[]) {
    super(issues.join("\n"));
  }
}

type Source = Record<string, string | undefined>;

function value(source: Source, name: string): string | null {
  const raw = source[name];
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  return trimmed === "" ? null : trimmed;
}

/** NAME_FILE wins over NAME, so Docker secrets override a stray plain value. */
function secret(source: Source, name: string, issues: string[]): string | null {
  const file = value(source, `${name}_FILE`);
  if (file) {
    try {
      const text = readFileSync(file, "utf8").replace(/\r?\n$/, "");
      return text.trim() === "" ? null : text;
    } catch {
      issues.push(`${name}_FILE points to ${file}, which cannot be read.`);
      return null;
    }
  }
  return value(source, name);
}

function flag(source: Source, name: string, fallback: boolean, issues: string[]): boolean {
  const raw = value(source, name);
  if (raw === null) return fallback;
  const lower = raw.toLowerCase();
  if (lower === "true" || lower === "on" || lower === "1") return true;
  if (lower === "false" || lower === "off" || lower === "0") return false;
  issues.push(`${name} must be true or false (got "${raw}").`);
  return fallback;
}

const ENGINES: Record<string, Engine> = {
  postgres: "postgres",
  postgresql: "postgres",
  mysql: "mysql",
  mariadb: "mariadb",
  sqlserver: "sqlserver",
  mssql: "sqlserver",
  sqlite: "sqlite",
};
const ENGINE_LIST = "postgres, mysql, mariadb, sqlserver or sqlite";
const SQLITE_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

function readSchema(source: Source, fallback: string, dbIssues: string[]): string | null {
  const raw = value(source, "CLAIX_DB_SCHEMA");
  if (raw === null) return fallback;
  if (!SQLITE_NAME.test(raw)) {
    dbIssues.push(`CLAIX_DB_SCHEMA must be a letter followed by letters, digits or underscores (got "${raw}").`);
    return null;
  }
  return raw;
}

function readSqlite(source: Source, cwd: string): { db: DbSettings | null; dbIssues: string[] } {
  const dbIssues: string[] = [];
  const file = value(source, "CLAIX_DB_PATH");
  if (!file) return { db: null, dbIssues: ["CLAIX_DB_PATH is not set. SQLite is a file on this machine, not a host."] };
  const full = path.resolve(cwd, file);
  let header = Buffer.alloc(0);
  try {
    const fd = openSync(full, "r");
    try {
      const buf = Buffer.alloc(16);
      const n = readSync(fd, buf, 0, 16, 0);
      header = buf.subarray(0, n);
    } finally {
      closeSync(fd);
    }
  } catch {
    return { db: null, dbIssues: [`CLAIX_DB_PATH points to ${full}, which cannot be read.`] };
  }
  if (header.length < 16 || header.subarray(0, 15).toString("utf8") !== "SQLite format 3" || header[15] !== 0) {
    return { db: null, dbIssues: ["CLAIX_DB_PATH is not a SQLite 3 file."] };
  }
  const stem = path.basename(full).replace(/\.[^.]+$/, "");
  const named = value(source, "CLAIX_DB_NAME");
  const database = named ?? (SQLITE_NAME.test(stem) ? stem : "sqlite");
  if (!SQLITE_NAME.test(database)) dbIssues.push("CLAIX_DB_NAME must be a letter followed by letters, digits or underscores.");
  const schema = readSchema(source, "main", dbIssues);
  if (dbIssues.length > 0 || !schema) return { db: null, dbIssues };
  return { db: { engine: "sqlite", path: full, database, schema }, dbIssues: [] };
}

function readDb(source: Source, issues: string[], cwd: string): { db: DbSettings | null; dbIssues: string[] } {
  const dbIssues: string[] = [];
  const engineRaw = value(source, "CLAIX_DB_ENGINE");
  const engine = engineRaw ? ENGINES[engineRaw.toLowerCase()] : undefined;
  const sqlitePath = value(source, "CLAIX_DB_PATH");
  if (engine === "sqlite") return readSqlite(source, cwd);
  const host = value(source, "CLAIX_DB_HOST")?.toLowerCase() ?? null;
  const database = value(source, "CLAIX_DB_NAME");
  const user = value(source, "CLAIX_DB_USER");
  const password = secret(source, "CLAIX_DB_PASSWORD", issues);
  const anySet = [engineRaw, host, database, user, password, sqlitePath].some((item) => item !== null);
  if (!anySet) return { db: null, dbIssues: ["No database is configured. Set CLAIX_DB_ENGINE, CLAIX_DB_HOST, CLAIX_DB_NAME, CLAIX_DB_USER and CLAIX_DB_PASSWORD. For SQLite, set CLAIX_DB_ENGINE=sqlite and CLAIX_DB_PATH."] };

  if (!engineRaw) dbIssues.push(`CLAIX_DB_ENGINE is not set (${ENGINE_LIST}).`);
  else if (!engine) dbIssues.push(`CLAIX_DB_ENGINE must be ${ENGINE_LIST} (got "${engineRaw}").`);
  if (sqlitePath && !engine) dbIssues.push("CLAIX_DB_PATH is set. Use CLAIX_DB_ENGINE=sqlite.");
  if (!host) dbIssues.push("CLAIX_DB_HOST is not set.");
  if (!database) dbIssues.push("CLAIX_DB_NAME is not set.");
  if (!user) dbIssues.push("CLAIX_DB_USER is not set.");
  if (!password) dbIssues.push("CLAIX_DB_PASSWORD (or CLAIX_DB_PASSWORD_FILE) is not set.");

  const portRaw = value(source, "CLAIX_DB_PORT");
  const port = portRaw === null ? (engine === "postgres" ? 5432 : engine === "sqlserver" ? 1433 : 3306) : Number(portRaw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) dbIssues.push(`CLAIX_DB_PORT must be a TCP port (got "${portRaw}").`);

  // SQL Server verifies the certificate unless the operator opts into a self-signed cert.
  const sslRaw = value(source, "CLAIX_DB_SSL")?.toLowerCase() ?? (engine === "sqlserver" ? "verify-full" : "require");
  const ssl = (["disable", "require", "verify-full"] as const).find((mode) => mode === sslRaw);
  if (!ssl) dbIssues.push(`CLAIX_DB_SSL must be disable, require or verify-full (got "${sslRaw}").`);
  if (engine === "sqlserver" && ssl === "disable") {
    dbIssues.push("CLAIX_DB_SSL=disable is not available for SQL Server. Use verify-full, or require with trustServerCertificate=true for a self-signed certificate.");
  } else if (ssl === "disable" && host && !isLocalHost(host)) {
    dbIssues.push(`CLAIX_DB_SSL=disable is only allowed for localhost and single-label hosts such as a compose service name (got "${host}"). Use require.`);
  }

  let ca: string | null = null;
  const caPath = value(source, "CLAIX_DB_SSL_CA");
  if (caPath) {
    try {
      ca = readFileSync(caPath, "utf8");
    } catch {
      dbIssues.push(`CLAIX_DB_SSL_CA points to ${caPath}, which cannot be read.`);
    }
  }
  const schema = readSchema(source, engine === "postgres" ? "public" : engine === "sqlserver" ? "dbo" : (database ?? "public"), dbIssues);
  if (dbIssues.length > 0 || !schema || !engine || !host || !database || !user || !password || !ssl) return { db: null, dbIssues };
  return { db: { engine, host, port, database, user, password, ssl, ca, schema }, dbIssues: [] };
}

function urlFlag(url: URL, name: string): string | null {
  const want = name.toLowerCase();
  for (const [key, raw] of url.searchParams) {
    if (key.toLowerCase() === want) return raw.trim().toLowerCase();
  }
  return null;
}

function truthyFlag(raw: string | null): boolean {
  return raw === "true" || raw === "yes" || raw === "1";
}

function falsyFlag(raw: string | null): boolean {
  return raw === "false" || raw === "no" || raw === "0";
}

/**
 * SQL Server URL TLS opt-in. `trustServerCertificate=true` and `sslmode=no-verify`
 * skip certificate checks. Unspecified URLs verify.
 */
export function sqlServerSslFromUrl(url: URL): "require" | "verify-full" | null {
  const trust = urlFlag(url, "trustServerCertificate");
  const sslmode = urlFlag(url, "sslmode");
  if (truthyFlag(trust) || sslmode === "no-verify") return "require";
  if (falsyFlag(trust) || sslmode === "verify-full" || sslmode === "verify-ca") return "verify-full";
  return null;
}

/** Keys that ship in the repo, the compose quickstart and the docs. Never acceptable off loopback. */
const KNOWN_WEAK_KEYS = new Set([
  "quickstart-key-change-me",
  "change-me-change-me",
  "changeme-changeme",
  "claix-api-key-change-me",
  "test-key-0123456789abcdef",
]);

export function isLoopbackBind(bind: string): boolean {
  const host = bind.trim().toLowerCase();
  return host === "127.0.0.1" || host === "::1" || host === "[::1]" || host === "localhost" || /^127\.\d+\.\d+\.\d+$/.test(host);
}

function looksWeak(key: string): boolean {
  const lower = key.toLowerCase();
  return KNOWN_WEAK_KEYS.has(lower) || /change-?me/.test(lower) || /^(.)\1+$/.test(key);
}

/** Passwords long enough to redact from errors, logs and doctor output. */
export function configuredSecrets(env: { db: DbSettings | null; ddlDb: DbSettings | null; apiKey?: string; adminKey?: string | null; apiKeys?: ApiKeyRecord[] }): string[] {
  const secrets: string[] = [];
  for (const db of [env.db, env.ddlDb]) {
    if (db && db.engine !== "sqlite" && db.password.length >= 4) secrets.push(db.password);
  }
  for (const key of [env.apiKey, env.adminKey, ...(env.apiKeys ?? []).map((item) => item.key)]) {
    if (key && key.length >= 4) secrets.push(key);
  }
  return secrets;
}

function hideSecrets(text: string, secrets: string[]): string {
  return secrets.reduce((acc, secret) => (secret.length >= 4 ? acc.split(secret).join("***") : acc), text);
}

function expandEnvRefs(raw: string, source: Source, issues: string[]): string | null {
  let unset: string | null = null;
  const expanded = raw.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_, name: string) => {
    const value = source[name];
    if (value === undefined || value.trim() === "") {
      unset = name;
      return "";
    }
    return value;
  });
  if (unset) {
    issues.push(`CLAIX_DDL_DSN references ${unset}, which is not set.`);
    return null;
  }
  return expanded;
}

function engineFromProtocol(protocol: string): Engine | null {
  const name = protocol.replace(/:$/, "").toLowerCase();
  if (name === "postgres" || name === "postgresql") return "postgres";
  if (name === "mysql") return "mysql";
  if (name === "mariadb") return "mariadb";
  if (name === "sqlserver" || name === "mssql") return "sqlserver";
  if (name === "sqlite" || name === "file") return "sqlite";
  return null;
}

function sqlitePathFromUrl(url: URL, cwd: string): string {
  let file = decodeURIComponent(url.pathname);
  if (url.host && url.host !== "localhost") file = `//${url.host}${file}`;
  if (/^\/[A-Za-z]:[\\/]/.test(file)) file = file.slice(1);
  if (!path.isAbsolute(file)) file = path.resolve(cwd, file.replace(/^\/+/, ""));
  return file;
}

/**
 * CLAIX_DDL_DSN uses the same URL shape as a database DSN and expands ${NAME}.
 * The raw URL is never copied into an issue.
 */
function yamlDdlDsn(source: Source, cwd: string): string | null {
  if (value(source, "CLAIX_DDL_DSN")) return null;
  const dir = path.resolve(cwd, value(source, "CLAIX_CONFIG_DIR") ?? "./claix");
  for (const name of ["database.yaml", "database.yml"]) {
    const file = path.join(dir, name);
    if (!existsSync(file)) continue;
    try {
      const parsed = YAML.parse(readFileSync(file, "utf8")) as { ddl_dsn?: unknown } | null;
      if (parsed && typeof parsed.ddl_dsn === "string" && parsed.ddl_dsn.trim()) return parsed.ddl_dsn.trim();
    } catch {
      return null;
    }
  }
  return null;
}

function readDdlDsn(source: Source, cwd: string, primary: DbSettings | null, issues: string[], secrets: string[]): DbSettings | null {
  const raw = value(source, "CLAIX_DDL_DSN") ?? yamlDdlDsn(source, cwd);
  if (raw === null) return null;
  if (!primary) {
    issues.push("CLAIX_DDL_DSN is set but no primary database is configured.");
    return null;
  }
  const expanded = expandEnvRefs(raw, source, issues);
  if (!expanded) return null;
  if (primary.engine === "sqlite" && !/^[a-z][a-z0-9+.-]*:\/\//i.test(expanded)) {
    const file = path.resolve(cwd, expanded);
    if (path.resolve(file) !== path.resolve(primary.path)) {
      issues.push("ddl_target_mismatch: CLAIX_DDL_DSN and the primary DSN point at different databases.");
      return null;
    }
    return { engine: "sqlite", path: file, database: primary.database, schema: primary.schema };
  }
  let url: URL;
  try {
    url = new URL(expanded);
  } catch {
    issues.push("CLAIX_DDL_DSN is not a valid database URL.");
    return null;
  }
  const engine = engineFromProtocol(url.protocol);
  if (!engine) {
    issues.push("CLAIX_DDL_DSN is not a valid database URL.");
    return null;
  }
  if (engine !== primary.engine) {
    issues.push(`CLAIX_DDL_DSN uses ${engine} and the primary database is ${primary.engine}.`);
    return null;
  }
  if (engine === "sqlite") {
    const file = sqlitePathFromUrl(url, cwd);
    if (!file) {
      issues.push("CLAIX_DDL_DSN is not a valid database URL.");
      return null;
    }
    if (primary.engine === "sqlite" && path.resolve(file) !== path.resolve(primary.path)) {
      issues.push("ddl_target_mismatch: CLAIX_DDL_DSN and the primary DSN point at different databases.");
      return null;
    }
    return { engine: "sqlite", path: file, database: primary.database, schema: primary.schema };
  }
  if (primary.engine === "sqlite") {
    issues.push("CLAIX_DDL_DSN is not a valid database URL.");
    return null;
  }
  const user = decodeURIComponent(url.username);
  const password = decodeURIComponent(url.password);
  if (password) secrets.push(password);
  const database = decodeURIComponent(url.pathname.replace(/^\//, ""));
  const host = url.hostname.toLowerCase();
  if (!host || !database || !user || !password) {
    issues.push("CLAIX_DDL_DSN is not a valid database URL.");
    return null;
  }
  const port = url.port ? Number(url.port) : engine === "postgres" ? 5432 : engine === "sqlserver" ? 1433 : 3306;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    issues.push("CLAIX_DDL_DSN is not a valid database URL.");
    return null;
  }
  let ssl: SslMode = primary.ssl;
  if (engine === "sqlserver") {
    const fromUrl = sqlServerSslFromUrl(url);
    if (fromUrl) ssl = fromUrl;
  } else {
    const sslmode = urlFlag(url, "sslmode");
    if (sslmode === "disable") ssl = "disable";
    else if (sslmode === "require" || sslmode === "no-verify") ssl = "require";
    else if (sslmode === "verify-full" || sslmode === "verify-ca") ssl = "verify-full";
  }
  if (ssl === "disable" && !isLocalHost(host)) {
    issues.push("CLAIX_DDL_DSN sslmode=disable is only allowed for localhost and single-label hosts.");
    return null;
  }
  if (database !== primary.database) {
    issues.push("ddl_target_mismatch: CLAIX_DDL_DSN and the primary DSN point at different databases.");
    return null;
  }
  return { engine, host, port, database, user, password, ssl, ca: primary.ca, schema: primary.schema };
}

/** Reads the public environment. Throws EnvError only for what makes serving impossible. */
export function readEnv(source: Source = process.env, cwd = process.cwd()): CoreEnv {
  const issues: string[] = [];
  const apiKey = secret(source, "CLAIX_API_KEY", issues);
  if (!apiKey) issues.push("CLAIX_API_KEY is not set. Run `claix init` to generate one, or set it in the environment.");
  else if (apiKey.length < 16) issues.push("CLAIX_API_KEY must be at least 16 characters.");
  const adminApiKey = secret(source, "CLAIX_ADMIN_API_KEY", issues);
  const adminLegacy = secret(source, "CLAIX_ADMIN_KEY", issues);
  if (adminApiKey && adminLegacy && !apiKeysEqual(adminApiKey, adminLegacy)) {
    issues.push("CLAIX_ADMIN_API_KEY and CLAIX_ADMIN_KEY are both set and differ. Keep one admin secret.");
  }
  const adminKey = adminApiKey ?? adminLegacy;
  const adminName = adminApiKey ? "CLAIX_ADMIN_API_KEY" : "CLAIX_ADMIN_KEY";
  if (adminKey !== null && adminKey.length < 16) issues.push(`${adminName} must be at least 16 characters.`);
  const configDir = path.resolve(cwd, value(source, "CLAIX_CONFIG_DIR") ?? "./claix");
  const namedKeys = loadNamedApiKeys(source, configDir, issues);
  const apiKeys: ApiKeyRecord[] = [];
  if (apiKey && apiKey.length >= 16) apiKeys.push({ id: "runtime", key: apiKey, role: "runtime" });
  // Least privilege: a shared secret stays runtime and never becomes admin.
  if (adminKey && adminKey.length >= 16 && apiKey && !apiKeysEqual(adminKey, apiKey)) {
    apiKeys.push({ id: "admin", key: adminKey, role: "admin" });
  }
  for (const named of namedKeys) {
    const clash = apiKeys.find((item) => apiKeysEqual(item.key, named.key));
    if (clash && clash.role !== named.role) {
      issues.push(`API key id "${named.id}" collides with "${clash.id}" under a different role.`);
      continue;
    }
    if (clash) continue;
    if (apiKeys.some((item) => item.id === named.id)) {
      issues.push(`API key id "${named.id}" is already used.`);
      continue;
    }
    apiKeys.push(named);
  }
  const bind = value(source, "CLAIX_BIND") ?? "127.0.0.1";
  const allowQuickstartKey = flag(source, "CLAIX_ALLOW_QUICKSTART_KEY", false, issues);
  if (!isLoopbackBind(bind) && !allowQuickstartKey) {
    for (const [name, key] of [["CLAIX_API_KEY", apiKey], [adminName, adminKey]] as const) {
      if (key && looksWeak(key)) {
        issues.push(`${name} is a placeholder key and CLAIX_BIND=${bind} is not loopback. Generate a real key (claix init), or set CLAIX_ALLOW_QUICKSTART_KEY=true only for a local demo.`);
      }
    }
  }
  const requireTenant = flag(source, "CLAIX_REQUIRE_TENANT", false, issues);

  const portRaw = value(source, "CLAIX_PORT");
  const port = portRaw === null ? 8787 : Number(portRaw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) issues.push(`CLAIX_PORT must be a TCP port (got "${portRaw}").`);

  const level = value(source, "CLAIX_LOG_LEVEL")?.toLowerCase() ?? "info";
  const logLevel = (["debug", "info", "warn"] as const).find((item) => item === level);
  if (!logLevel) issues.push(`CLAIX_LOG_LEVEL must be debug, info or warn (got "${level}").`);

  const traces = flag(source, "CLAIX_TRACES", true, issues);
  const catalogTtlRaw = value(source, "CLAIX_CATALOG_CACHE_TTL_MS");
  const catalogCacheTtlMs = catalogTtlRaw === null ? 15_000 : Number(catalogTtlRaw);
  if (!Number.isInteger(catalogCacheTtlMs) || catalogCacheTtlMs < 0) {
    issues.push(`CLAIX_CATALOG_CACHE_TTL_MS must be an integer >= 0 (got "${catalogTtlRaw}").`);
  }
  const unmatchedRaw = value(source, "CLAIX_GUARD_UNMATCHED")?.toLowerCase() ?? "deny";
  if (unmatchedRaw !== "deny" && unmatchedRaw !== "allow") issues.push(`CLAIX_GUARD_UNMATCHED must be allow or deny (got "${unmatchedRaw}").`);
  const guardUnmatched: GuardUnmatched = "deny";

  const ssrf: SsrfPolicy = {
    allowPrivate: flag(source, "CLAIX_ALLOW_PRIVATE_DB", true, issues),
    allowMetadata: flag(source, "CLAIX_ALLOW_DB_METADATA_IP", false, issues),
  };
  const { db, dbIssues } = readDb(source, issues, cwd);
  const hidden: string[] = [];
  if (db && db.engine !== "sqlite") hidden.push(db.password);
  for (const item of apiKeys) hidden.push(item.key);
  const ddlDb = readDdlDsn(source, cwd, db, issues, hidden);

  const llm: LlmSettings = {
    key: secret(source, "USER_LLM_KEY", issues),
    baseUrl: value(source, "USER_LLM_BASE_URL")?.replace(/\/+$/, "") ?? null,
    model: value(source, "USER_LLM_MODEL"),
    provider: value(source, "USER_LLM_PROVIDER")?.toLowerCase() ?? null,
  };
  if (llm.baseUrl && !/^https?:\/\//i.test(llm.baseUrl)) issues.push("USER_LLM_BASE_URL must start with http:// or https://.");

  if (issues.length > 0) throw new EnvError(issues.map((issue) => hideSecrets(issue, hidden)));
  return {
    apiKey: apiKey!,
    adminKey: hasAdminKey(apiKeys) ? (apiKeys.find((item) => item.role === "admin")?.key ?? null) : null,
    apiKeys,
    requireTenant,
    bind,
    port,
    configDir,
    dataDir: path.resolve(cwd, value(source, "CLAIX_DATA_DIR") ?? "./data"),
    logLevel: logLevel!,
    traces,
    guardUnmatched,
    db,
    dbIssues,
    ddlDb,
    ssrf,
    llm,
    catalogCacheTtlMs: Number.isInteger(catalogCacheTtlMs) && catalogCacheTtlMs >= 0 ? catalogCacheTtlMs : 15_000,
  };
}
