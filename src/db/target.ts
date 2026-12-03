// The customer database. One configured connection, dialed under the SSRF policy,
// always inside a read-only transaction. Claix never stores anything here.
import { lookup } from "node:dns/promises";
import postgres from "postgres";
import type { DbSettings } from "../env.ts";
import { closeMysql, limitStatementTime, type MysqlConnection, openMysql } from "./mysql.ts";
import { chooseAddressFor, isHostnameAllowed, isIpLiteral, isLocalHost, type SsrfPolicy } from "./net.ts";

const DNS_TIMEOUT_MS = 3_000;
const CONNECT_TIMEOUT_S = 8;

export class DbError extends Error {
  constructor(readonly code: string, message: string, readonly retryable = false) {
    super(message);
    this.name = "DbError";
  }
}

const ISSUES: Record<string, string> = {
  host_not_allowed: "The database host is not allowed by the SSRF policy (CLAIX_ALLOW_PRIVATE_DB / CLAIX_ALLOW_DB_METADATA_IP).",
  dns_failed: "The database host could not be resolved.",
  ssl_required: "CLAIX_DB_SSL=disable is only allowed for localhost, 127.0.0.1 and single-label hosts such as a compose service name.",
  timeout: "The database did not answer in time.",
};

function fail(code: string): never {
  throw new DbError(code, ISSUES[code] ?? "The database connection could not be used.");
}

export type Target = { settings: DbSettings; policy: SsrfPolicy };

/** Resolves the host and checks every record against the policy, so a rebinding answer cannot slip in. */
export async function resolveAddress(target: Target): Promise<string> {
  const { host, ssl } = target.settings;
  if (ssl === "disable" && !isLocalHost(host)) fail("ssl_required");
  if (!isHostnameAllowed(host, target.policy)) fail("host_not_allowed");
  let addresses: string[];
  if (isIpLiteral(host)) addresses = [host.replace(/^\[|\]$/g, "")];
  else {
    try {
      const timer = new Promise<never>((_, reject) => setTimeout(() => reject(new Error("dns timeout")), DNS_TIMEOUT_MS).unref());
      const found = await Promise.race([lookup(host, { all: true, verbatim: true }), timer]);
      addresses = found.map((item) => item.address);
    } catch {
      fail("dns_failed");
    }
  }
  const resolution = chooseAddressFor(addresses, target.policy);
  if (!resolution.ok) fail(resolution.reason);
  return resolution.address;
}

export function withBudget<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error("budget"), { code: "BUDGET" })), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function pgSsl(settings: DbSettings): postgres.Options<Record<string, never>>["ssl"] {
  if (settings.ssl === "disable") return false;
  const servername = isIpLiteral(settings.host) ? undefined : settings.host;
  if (settings.ssl === "require") return { rejectUnauthorized: false, ...(servername ? { servername } : {}) };
  return { rejectUnauthorized: true, ...(servername ? { servername } : {}), ...(settings.ca ? { ca: settings.ca } : {}) };
}

export type PgQuery = (sql: string, params?: unknown[]) => Promise<Record<string, unknown>[]>;

export type PgSessionOptions = {
  application: string;
  statementTimeoutMs: number;
  budgetMs: number;
  /** Statements run right after `set transaction read only`. */
  setup: string[];
};

/** One read-only transaction on the configured PostgreSQL database. */
export async function withPostgres<T>(target: Target, options: PgSessionOptions, work: (query: PgQuery) => Promise<T>): Promise<T> {
  const address = await resolveAddress(target);
  const { settings } = target;
  const client = postgres({
    host: address,
    port: settings.port,
    database: settings.database,
    username: settings.user,
    password: settings.password,
    ssl: pgSsl(settings),
    prepare: false,
    fetch_types: false,
    max: 1,
    connect_timeout: CONNECT_TIMEOUT_S,
    idle_timeout: 1,
    max_lifetime: 40,
    connection: { application_name: options.application },
    onnotice: () => {},
  });
  try {
    return await withBudget(client.begin(async (tx) => {
      await tx.unsafe("set transaction read only");
      await tx.unsafe(`set local statement_timeout = ${Math.trunc(options.statementTimeoutMs)}`);
      for (const statement of options.setup) await tx.unsafe(statement);
      return await work((sql, params = []) => tx.unsafe(sql, params as never[]) as unknown as Promise<Record<string, unknown>[]>);
    }) as Promise<T>, options.budgetMs);
  } finally {
    await client.end({ timeout: 1 }).catch(() => {});
  }
}

export type MysqlSessionOptions = {
  statementTimeoutMs: number;
  budgetMs: number;
  /** Session statements run before `start transaction read only`. */
  setup: string[];
};

/** One read-only transaction on the configured MySQL or MariaDB database. */
export async function withMysql<T>(target: Target, options: MysqlSessionOptions, work: (conn: MysqlConnection) => Promise<T>): Promise<T> {
  const address = await resolveAddress(target);
  const { settings } = target;
  let conn: MysqlConnection | null = null;
  try {
    return await withBudget((async () => {
      conn = await openMysql({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl: settings.ssl,
        ca: settings.ca,
      });
      const db = conn;
      await limitStatementTime(db, options.statementTimeoutMs);
      for (const statement of options.setup) await db.query(statement);
      await db.query("start transaction read only");
      const result = await work(db);
      await db.query("rollback").catch(() => {});
      return result;
    })(), options.budgetMs);
  } finally {
    closeMysql(conn);
  }
}
