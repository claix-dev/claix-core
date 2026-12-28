// The customer database. One configured connection, dialed under the SSRF policy,
// always inside a read-only transaction. Claix never stores anything here.
import { lookup } from "node:dns/promises";
import type { DbSettings, ServerSettings } from "../env.ts";
import { sessionSettingsFor } from "./session-settings.ts";
import { currentRlsSetupSql } from "../request-scope.ts";
import type { MysqlConnection } from "./mysql.ts";
import type { SqliteConnection } from "./sqlite.ts";
import type { SqlServerConnection } from "./sqlserver.ts";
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
  retrieve_only: "This engine is retrieve-only. Guard allows reads and denies writes.",
  unsupported_version: "SQL Server 2017 or newer is required. Azure SQL is accepted from version 12.",
  tls_failed: "The SQL Server TLS certificate could not be verified. Use verify-full with a trusted certificate, or set trustServerCertificate=true / CLAIX_DB_SSL=require for a local self-signed certificate.",
};

function fail(code: string): never {
  throw new DbError(code, ISSUES[code] ?? "The database connection could not be used.");
}

export type Target = { settings: DbSettings; policy: SsrfPolicy };

/**
 * DDL target: CLAIX_DDL_DSN when set, otherwise the primary database.
 * Returns settings only. It does not open a pool or a socket.
 */
export function resolveDdlTarget(env: { db: DbSettings | null; ddlDb: DbSettings | null; ssrf: SsrfPolicy }): Target | null {
  const settings = env.ddlDb ?? env.db;
  return settings ? { settings, policy: env.ssrf } : null;
}

/** Resolves the host and checks every record against the policy, so a rebinding answer cannot slip in. */
export async function resolveAddress(target: Target): Promise<string> {
  if (target.settings.engine === "sqlite") fail("host_not_allowed");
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

function pgSsl(settings: ServerSettings): false | { rejectUnauthorized: boolean; servername?: string; ca?: string } {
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
  /** DDL catalog and execute sessions skip the application RLS role. */
  skipRls?: boolean;
};

const APP_NAME = /^[a-z0-9-]{1,63}$/;

function pgAppName(application: string): string {
  return APP_NAME.test(application) ? application : "claix";
}

type PgTx = {
  unsafe: (sql: string, params?: unknown[]) => Promise<unknown> & { simple?: () => Promise<unknown> };
};

async function pgSimple(tx: PgTx, sql: string): Promise<void> {
  const query = tx.unsafe(sql);
  if (typeof query.simple === "function") await query.simple();
  else await query;
}

async function pgReadWork<T>(
  client: { begin: (fn: (tx: PgTx) => Promise<unknown>) => Promise<unknown> },
  options: PgSessionOptions,
  work: (query: PgQuery) => Promise<T>,
): Promise<T> {
  return await withBudget(client.begin(async (tx) => {
    // One simple-protocol round trip: READ ONLY plus the session GUCs.
    await pgSimple(tx, [
      "set transaction read only",
      `set local statement_timeout = ${Math.trunc(options.statementTimeoutMs)}`,
      `set local application_name = '${pgAppName(options.application)}'`,
      ...options.setup,
      ...(options.skipRls ? [] : currentRlsSetupSql()),
    ].join("; "));
    return await work((sql, params = []) => tx.unsafe(sql, params as never[]) as unknown as Promise<Record<string, unknown>[]>);
  }) as Promise<T>, options.budgetMs);
}

/** One read-only transaction on the configured PostgreSQL database. */
export async function withPostgres<T>(target: Target, options: PgSessionOptions, work: (query: PgQuery) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "postgres") fail("host_not_allowed");
  const address = await resolveAddress(target);
  if (persistentPools) {
    const client = await acquirePgPool(target, address, "read");
    const workPromise = pgReadWork(client, options, work);
    const untrack = track(() => dropPgPool(target, address, "read"));
    void workPromise.then(() => {}, () => {}).finally(untrack);
    return await workPromise;
  }
  const settings = target.settings;
  const postgres = (await import("postgres")).default;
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
  const untrack = track(() => client.end({ timeout: 0 }));
  try {
    return await pgReadWork(client as never, options, work);
  } finally {
    await client.end({ timeout: 1 }).catch(() => {});
    untrack();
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
  if (target.settings.engine !== "mysql" && target.settings.engine !== "mariadb") fail("host_not_allowed");
  const address = await resolveAddress(target);
  let conn: MysqlConnection | null = null;
  let finished = false;
  let dirty = false;
  let untrack = () => {};
  try {
    return await withBudget((async () => {
      const mysql = await import("./mysql.ts");
      const db = await borrowMysql(target, address);
      if (finished) {
        await releaseMysql(target, address, db, true);
        throw new DbError("timeout", ISSUES.timeout);
      }
      conn = db;
      untrack = track(() => mysql.closeMysql(db));
      await mysql.limitStatementTime(db, options.statementTimeoutMs);
      for (const statement of options.setup) await db.query(statement);
      await db.query("start transaction read only");
      const result = await work(db);
      await db.query("rollback").catch(() => {});
      return result;
    })(), options.budgetMs);
  } catch (error) {
    const code = String((error as { code?: unknown })?.code ?? "");
    dirty = code === "BUDGET" || code === "timeout";
    throw error;
  } finally {
    finished = true;
    if (conn) await releaseMysql(target, address, conn, dirty || !persistentPools);
    untrack();
  }
}

function sqlServerCode(error: unknown): string {
  const code = typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : "";
  if (code === "UNSUPPORTED_VERSION") return "unsupported_version";
  if (code === "TLS_FAILED") return "tls_failed";
  if (code === "ECONNREFUSED" || code === "ETIMEDOUT" || code === "BUDGET") return "timeout";
  if (code === "HOST_NOT_ALLOWED") return "host_not_allowed";
  return "";
}

/** One TLS session on the configured SQL Server. Reads only: Guard never plans a write here. */
export async function withSqlServer<T>(target: Target, budgetMs: number, work: (conn: SqlServerConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlserver") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  if (settings.ssl === "disable") fail("ssl_required");
  const ssl = settings.ssl === "verify-full" ? "verify-full" : "require";
  let conn: SqlServerConnection | null = null;
  let finished = false;
  let untrack = () => {};
  try {
    return await withBudget((async () => {
      const sqlserver = await import("./sqlserver.ts");
      const open = await sqlserver.openSqlServer({
        host: settings.host,
        address,
        port: settings.port,
        database: settings.database,
        username: settings.user,
        password: settings.password,
        ssl,
        ca: settings.ca,
        resolveHost: (host) => resolveAddress({ ...target, settings: { ...settings, host } }),
      });
      if (finished) {
        sqlserver.closeSqlServer(open);
        throw new DbError("timeout", ISSUES.timeout);
      }
      conn = open;
      untrack = track(() => sqlserver.closeSqlServer(open));
      await sqlserver.limitStatementTime(open);
      return await work(open);
    })(), budgetMs);
  } catch (error) {
    const mapped = sqlServerCode(error);
    if (mapped) fail(mapped);
    throw error;
  } finally {
    finished = true;
    if (conn) (await import("./sqlserver.ts")).closeSqlServer(conn);
    untrack();
  }
}

/**
 * Guard preflight on SQLite: the file opened read-only in a worker. A statement
 * over `statementMs`, or the whole session over `budgetMs`, abandons the worker
 * instead of blocking the server.
 */
export async function withSqliteReader<T>(
  target: Target,
  options: { statementMs: number; budgetMs: number },
  work: (conn: import("./sqlite.ts").SqliteAsyncConnection) => Promise<T>,
): Promise<T> {
  if (target.settings.engine !== "sqlite") fail("host_not_allowed");
  const sqlite = await import("./sqlite.ts");
  let conn: import("./sqlite.ts").SqliteAsyncConnection | null = null;
  let closing = false;
  // Tracked before the reader starts, so shutdown also stops one still starting.
  const untrack = track(async () => {
    closing = true;
    await conn?.close();
  });
  try {
    conn = await sqlite.openSqliteReader(target.settings.path, { statementMs: options.statementMs, busyMs: 2_000 });
    if (closing) fail("timeout");
    return await withBudget(work(conn), options.budgetMs);
  } finally {
    await conn?.close();
    untrack();
  }
}

/** The configured SQLite file, opened read-only for one call. */
export async function withSqlite<T>(target: Target, work: (conn: SqliteConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlite") fail("host_not_allowed");
  const sqlite = await import("./sqlite.ts");
  const conn = sqlite.openSqliteFile(target.settings.path);
  try {
    return await work(conn);
  } finally {
    sqlite.closeSqlite(conn);
  }
}

const WRITE_LOCK_TIMEOUT_MS = 2_000;
const WRITE_STATEMENT_TIMEOUT_MS = 5_000;
/** Server-side ceiling for one rollback script (one simple-protocol message on PostgreSQL). */
const APPLY_STATEMENT_TIMEOUT_MS = 12_000;
const WRITE_IDLE_IN_TX_MS = 5_000;
/** Above every server-side timeout, so the server normally aborts first and reports a definite error. */
const WRITE_BUDGET_MS = 15_000;

export type PgWrite = (sql: string, params?: unknown[]) => Promise<{ rows: Record<string, unknown>[]; count: number }>;

type PgReserved = {
  unsafe: (sql: string, params?: unknown[]) => Promise<unknown> & { simple: () => Promise<unknown> };
  release: () => void;
};

type PgClient = {
  unsafe: (sql: string, params?: unknown[]) => Promise<unknown> & { simple?: () => Promise<unknown> };
  begin: (fn: (tx: PgTx) => Promise<unknown>) => Promise<unknown>;
  reserve: () => Promise<PgReserved>;
  end: (options?: { timeout?: number }) => Promise<void>;
};


/** Long-lived processes reuse pools. One-shot CLI and unit tests stay ephemeral so the process can exit. */
let persistentPools = false;
let poolMax = 4;

export function enablePersistentPools(options: { max?: number } = {}): void {
  persistentPools = true;
  if (options.max !== undefined) {
    if (!Number.isInteger(options.max) || options.max < 1) throw new Error("pool max must be an integer >= 1");
    poolMax = options.max;
  }
}

export function disablePersistentPools(): void {
  persistentPools = false;
}

export function persistentPoolsEnabled(): boolean {
  return persistentPools;
}

type PgPoolRole = "read" | "write";

type PgPool = { client: PgClient; ready: Promise<void> };
const warmedPgClients = new WeakSet<object>();

const pgPools = new Map<string, PgPool>();

function pgPoolKey(target: Target, address: string, role: PgPoolRole): string {
  const settings = target.settings;
  if (settings.engine !== "postgres") fail("host_not_allowed");
  return [role, address, settings.port, settings.database, settings.user, settings.ssl, settings.ca ?? ""].join("\0");
}

async function warmPgPool(client: PgClient, slots: number) {
  // postgres.js 3.4 hangs reserve() until that connection has run a query.
  // Concurrent SELECT 1 opens every pool slot through the normal query path.
  await Promise.all(Array.from({ length: Math.max(1, slots) }, () => client.unsafe("select 1")));
  warmedPgClients.add(client);
}

async function acquirePgPool(target: Target, address: string, role: PgPoolRole): Promise<PgClient> {
  const key = pgPoolKey(target, address, role);
  let pool = pgPools.get(key);
  if (!pool) {
    // Reserve the map slot before the first await so concurrent requests share one pool.
    const created: PgPool = { client: null as unknown as PgClient, ready: Promise.resolve() };
    created.ready = (async () => {
      const postgres = (await import("postgres")).default;
      const client = postgres({
        ...postgresOptions(target, address, role === "write" ? "claix-guard-write" : "claix", poolMax, 0),
        max_lifetime: 60 * 30,
      }) as unknown as PgClient;
      created.client = client;
      try {
        await warmPgPool(client, poolMax);
      } catch (error) {
        pgPools.delete(key);
        await client.end({ timeout: 1 }).catch(() => {});
        throw error;
      }
    })();
    pool = created;
    pgPools.set(key, pool);
  }
  await pool.ready;
  return pool.client;
}

async function dropPgPool(target: Target, address: string, role: PgPoolRole): Promise<void> {
  const key = pgPoolKey(target, address, role);
  const pool = pgPools.get(key);
  if (!pool) return;
  pgPools.delete(key);
  await pool.ready.catch(() => {});
  await pool.client?.end({ timeout: 1 }).catch(() => {});
}

type MysqlHolder = {
  idle: MysqlConnection[];
  waiters: Array<(conn: MysqlConnection) => void>;
  created: number;
  opening: Promise<void>;
};

const mysqlPools = new Map<string, MysqlHolder>();

function mysqlPoolKey(target: Target, address: string): string {
  const settings = target.settings;
  if (settings.engine !== "mysql" && settings.engine !== "mariadb") fail("host_not_allowed");
  return [settings.engine, address, settings.port, settings.database, settings.user, settings.ssl, settings.ca ?? ""].join("\0");
}

function mysqlDial(target: Target, address: string) {
  const settings = target.settings;
  if (settings.engine !== "mysql" && settings.engine !== "mariadb") fail("host_not_allowed");
  return {
    host: settings.host,
    address,
    port: settings.port,
    database: settings.database,
    username: settings.user,
    password: settings.password,
    ssl: settings.ssl,
    ca: settings.ca,
  };
}

async function borrowMysql(target: Target, address: string): Promise<MysqlConnection> {
  const mysql = await import("./mysql.ts");
  if (!persistentPools) return await mysql.openMysql(mysqlDial(target, address));
  const key = mysqlPoolKey(target, address);
  let holder = mysqlPools.get(key);
  if (!holder) {
    holder = { idle: [], waiters: [], created: 0, opening: Promise.resolve() };
    mysqlPools.set(key, holder);
  }
  const idle = holder.idle.pop();
  if (idle) return idle;
  if (holder.created < poolMax) {
    holder.created += 1;
    try {
      return await mysql.openMysql(mysqlDial(target, address));
    } catch (error) {
      holder.created -= 1;
      throw error;
    }
  }
  return await new Promise<MysqlConnection>((resolve) => holder!.waiters.push(resolve));
}

async function releaseMysql(target: Target, address: string, conn: MysqlConnection, destroy: boolean): Promise<void> {
  const mysql = await import("./mysql.ts");
  if (!persistentPools || destroy) {
    mysql.closeMysql(conn);
    if (!persistentPools) return;
    const holder = mysqlPools.get(mysqlPoolKey(target, address));
    if (!holder) return;
    holder.created = Math.max(0, holder.created - 1);
    const waiter = holder.waiters.shift();
    if (!waiter) return;
    holder.created += 1;
    try {
      waiter(await mysql.openMysql(mysqlDial(target, address)));
    } catch {
      holder.created = Math.max(0, holder.created - 1);
    }
    return;
  }
  try {
    await conn.rollback();
  } catch {
    mysql.closeMysql(conn);
    const holder = mysqlPools.get(mysqlPoolKey(target, address));
    if (holder) holder.created = Math.max(0, holder.created - 1);
    return;
  }
  const holder = mysqlPools.get(mysqlPoolKey(target, address));
  if (!holder) {
    mysql.closeMysql(conn);
    return;
  }
  const waiter = holder.waiters.shift();
  if (waiter) waiter(conn);
  else holder.idle.push(conn);
}

async function closeIdlePools(): Promise<void> {
  const pg = [...pgPools.values()];
  pgPools.clear();
  await Promise.all(pg.map(async (pool) => {
    await pool.ready.catch(() => {});
    await pool.client?.end({ timeout: 1 }).catch(() => {});
  }));
  const mysql = await import("./mysql.ts");
  for (const holder of mysqlPools.values()) {
    for (const conn of holder.idle) mysql.closeMysql(conn);
    holder.idle.length = 0;
    holder.waiters.length = 0;
    holder.created = 0;
  }
  mysqlPools.clear();
}

// Every open customer-database connection, so shutdown can drain and close them.
const openSessions = new Set<{ close: () => void | Promise<void>; done: Promise<void> }>();

function track(close: () => void | Promise<void>): () => void {
  let finish!: () => void;
  const entry = { close, done: new Promise<void>((resolve) => { finish = resolve; }) };
  openSessions.add(entry);
  return () => {
    openSessions.delete(entry);
    finish();
  };
}

/**
 * Graceful shutdown: waits up to `drainMs` for sessions in flight to finish, then
 * closes whatever is still open. An unfinished write transaction is rolled back
 * by the server when its connection closes.
 */
export async function closeAllTargets(options: { drainMs?: number } = {}): Promise<void> {
  const pending = [...openSessions];
  if (pending.length > 0) {
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([
      Promise.all(pending.map((entry) => entry.done)),
      new Promise<void>((resolve) => { timer = setTimeout(resolve, options.drainMs ?? 5_000); }),
    ]);
    clearTimeout(timer);
    await Promise.all([...openSessions].map(async (entry) => {
      openSessions.delete(entry);
      try {
        await entry.close();
      } catch {
        // Already closed.
      }
    }));
  }
  await closeIdlePools();
}

/** COMMIT (or a script that contains it) was sent: from here a lost connection leaves the outcome unknown. */
export type CommitGate = { sent: boolean };

export function noteCommit(gate: CommitGate, sql: string) {
  if (/\bcommit\b/i.test(sql)) gate.sent = true;
}

/**
 * Write budget. On expiry it closes the connection first, so a transaction that
 * never reached COMMIT is rolled back by the server and reported as
 * `write_timeout`. Once COMMIT was sent the result is `outcome_unknown`: Claix
 * cannot tell whether the write landed and must not report that it did not.
 */
export async function withWriteBudget<T>(
  gate: CommitGate,
  abort: () => void | Promise<void>,
  work: Promise<T>,
  budgetMs = WRITE_BUDGET_MS,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const sent = gate.sent;
      Promise.resolve().then(abort).catch(() => {});
      reject(sent
        ? new DbError("outcome_unknown", "The write did not answer in time after COMMIT was sent; it may or may not have been applied.")
        : new DbError("write_timeout", "The write did not finish in time and was rolled back."));
    }, budgetMs);
  });
  try {
    return await Promise.race([work, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

const LOST = new Set(["ECONNRESET", "EPIPE", "ETIMEDOUT", "PROTOCOL_CONNECTION_LOST", "CONNECTION_CLOSED", "CONNECTION_ENDED", "CONNECTION_DESTROYED"]);

/** A COMMIT that failed without a server answer (connection lost) may still have landed. */
export function commitFailure(gate: CommitGate, error: unknown): unknown {
  const code = String((error as { code?: unknown })?.code ?? "");
  if (gate.sent && LOST.has(code)) {
    return new DbError("outcome_unknown", "The connection was lost after COMMIT was sent; the write may or may not have been applied.");
  }
  return error;
}

function postgresOptions(target: Target, address: string, application: string, max: number, idleTimeout: number) {
  const settings = target.settings;
  if (settings.engine !== "postgres") fail("host_not_allowed");
  return {
    host: address,
    port: settings.port,
    database: settings.database,
    username: settings.user,
    password: settings.password,
    ssl: pgSsl(settings),
    prepare: false,
    fetch_types: false,
    max,
    connect_timeout: CONNECT_TIMEOUT_S,
    idle_timeout: idleTimeout,
    max_lifetime: 60 * 30,
    connection: { application_name: application },
    onnotice: () => {},
  };
}

function pgResult(result: unknown): { rows: Record<string, unknown>[]; count: number } {
  const rows = Array.isArray(result) ? result as Record<string, unknown>[] : [];
  const count = Number((result as { count?: number } | undefined)?.count ?? rows.length ?? 0);
  return { rows: [...rows], count };
}

/** Transaction-scoped settings of a dedicated PostgreSQL write or apply connection. */
export function pgWriteSetup(target: Target, statementMs: number): string[] {
  return [
    `set local statement_timeout = ${statementMs}`,
    `set local lock_timeout = ${WRITE_LOCK_TIMEOUT_MS}`,
    `set local idle_in_transaction_session_timeout = ${WRITE_IDLE_IN_TX_MS}`,
    ...sessionSettingsFor("postgres", { schema: target.settings.schema, scope: "local" }),
    ...currentRlsSetupSql(),
  ];
}

/** Transaction-scoped settings of a dedicated PostgreSQL DDL connection. No RLS role switch. */
export function pgDdlWriteSetup(target: Target, statementMs: number, lockMs: number): string[] {
  return [
    `set local statement_timeout = ${statementMs}`,
    `set local lock_timeout = ${Math.max(1, Math.trunc(lockMs))}`,
    `set local idle_in_transaction_session_timeout = ${WRITE_IDLE_IN_TX_MS}`,
    ...sessionSettingsFor("postgres", { schema: target.settings.schema, scope: "local" }),
  ];
}


/**
 * One dedicated PostgreSQL connection, pinned with reserve() so every statement of
 * the transaction goes to the same backend. The connection is opened before the
 * write budget starts; the caller sends BEGIN/COMMIT through `run`.
 */
async function withPostgresDedicated<T>(
  target: Target,
  application: string,
  statementMs: number,
  work: (run: (sql: string, params?: unknown[], simple?: boolean) => Promise<unknown>, gate: CommitGate) => Promise<T>,
  setup?: string[],
): Promise<T> {
  if (target.settings.engine !== "postgres") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const postgres = (await import("postgres")).default;
  const reused = persistentPools;
  const client = reused
    ? await acquirePgPool(target, address, "write")
    : postgres(postgresOptions(target, address, application, 1, 0)) as unknown as PgClient;
  const untrack = track(() => reused ? dropPgPool(target, address, "write") : client.end({ timeout: 0 }));
  const gate: CommitGate = { sent: false };
  let reserved: PgReserved | undefined;
  let dirty = false;
  try {
    // postgres.js 3.4 never resolves reserve() on a fresh client with fetch_types
    // off; opening the connection with a query first avoids that. sql.begin()
    // uses the same reserve() path, so it does not remove this warmup.
    reserved = await withBudget((async () => {
      // postgres.js 3.4 hangs reserve() only until this client has opened its
      // first connection. A warm persistent pool already ran SELECT 1 at create.
      if (!warmedPgClients.has(client)) {
        await client.unsafe("select 1");
        warmedPgClients.add(client);
      }
      return await client.reserve();
    })(), CONNECT_TIMEOUT_S * 1000 + 1_000);
    // SET LOCAL after BEGIN, in the same simple-protocol round trip. Session-level SET
    // before BEGIN is unsafe on PgBouncer / Supavisor transaction mode (port 6543).
    const setupSql = (setup ?? pgWriteSetup(target, statementMs)).join("; ");
    let localReady = false;
    const run = async (sql: string, params: unknown[] = [], simple = false) => {
      noteCommit(gate, sql);
      try {
        const begins = !localReady && params.length === 0 && /^\s*begin\b/i.test(sql);
        const query = reserved!.unsafe(begins ? `${sql}; ${setupSql}` : sql, params);
        const result = await (simple || params.length === 0 || begins ? query.simple() : query);
        if (begins) localReady = true;
        return result;
      } catch (error) {
        throw commitFailure(gate, error);
      }
    };
    return await withWriteBudget(gate, () => reused ? dropPgPool(target, address, "write") : client.end({ timeout: 0 }), work(run, gate));
  } finally {
    // An unreleased reserve() keeps the socket checked out, so end() waits the
    // full timeout (1s) on every execute_on_allow / rollback apply.
    if (reserved && reused) {
      try {
        // Probe inside BEGIN/ROLLBACK so PgBouncer / Supavisor transaction mode
        // keeps the cleanliness check on one backend. Do not inspect xid here:
        // the probe transaction itself would look open.
        const cleaned = await reserved.unsafe(
          "rollback; begin; select current_setting('default_transaction_read_only') as ro, current_setting('default_transaction_isolation') as iso; rollback",
        ).simple() as unknown;
        const probe = Array.isArray(cleaned) && Array.isArray(cleaned[2])
          ? cleaned[2] as Record<string, unknown>[]
          : Array.isArray(cleaned) && Array.isArray(cleaned[1])
            ? cleaned[1] as Record<string, unknown>[]
            : Array.isArray(cleaned) ? cleaned as Record<string, unknown>[] : [];
        const row = probe[0] ?? {};
        if (String(row.ro) === "on" || (row.iso != null && !/read committed/i.test(String(row.iso)))) dirty = true;
      } catch {
        dirty = true;
      }
    }
    try {
      reserved?.release();
    } catch {
      dirty = true;
    }
    if (reused) {
      if (dirty) await dropPgPool(target, address, "write");
    } else {
      await client.end({ timeout: 1 }).catch(() => {});
    }
    untrack();
  }
}

/** Dedicated PostgreSQL write connection with the preflight's settings and server-side timeouts. */
export async function withPostgresWrite<T>(target: Target, work: (run: PgWrite) => Promise<T>): Promise<T> {
  return await withPostgresDedicated(target, "claix-guard-write", WRITE_STATEMENT_TIMEOUT_MS, (run) =>
    work(async (sql, params = []) => pgResult(await run(sql, params))));
}

/** Dedicated PostgreSQL DDL connection. Never applies SET LOCAL ROLE of rls_bridge. */
export async function withPostgresDdlWrite<T>(
  target: Target,
  lockTimeoutMs: number,
  work: (run: PgWrite) => Promise<T>,
): Promise<T> {
  return await withPostgresDedicated(
    target,
    "claix-guard-ddl",
    WRITE_STATEMENT_TIMEOUT_MS,
    (run) => work(async (sql, params = []) => pgResult(await run(sql, params))),
    pgDdlWriteSetup(target, WRITE_STATEMENT_TIMEOUT_MS, lockTimeoutMs),
  );
}

/** Dedicated simple-protocol connection for a stored multi-statement rollback script. */
export async function withPostgresApply<T>(target: Target, work: (client: { unsafe: (sql: string, params?: unknown[]) => Promise<unknown> }) => Promise<T>): Promise<T> {
  return await withPostgresDedicated(target, "claix-guard-apply", APPLY_STATEMENT_TIMEOUT_MS, (run) =>
    work({ unsafe: (sql, params) => run(sql, params ?? [], !params?.length) }));
}

/**
 * Dedicated MySQL/MariaDB connection for writes, with the preflight's session
 * settings. multipleStatements stays off. Opened before the write budget starts.
 */
export async function withMysqlWrite<T>(target: Target, work: (conn: MysqlConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "mysql" && target.settings.engine !== "mariadb") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  const mysql = await import("./mysql.ts");
  const conn = await borrowMysql(target, address);
  const untrack = track(() => mysql.closeMysql(conn));
  const gate: CommitGate = { sent: false };
  let dirty = false;
  const guarded = <A extends unknown[], R>(send: (sql: string, ...rest: A) => Promise<R>) =>
    async (sql: string, ...rest: A): Promise<R> => {
      noteCommit(gate, sql);
      try {
        return await send(sql, ...rest);
      } catch (error) {
        throw commitFailure(gate, error);
      }
    };
  const wrapped: MysqlConnection = {
    query: guarded(conn.query),
    write: guarded(conn.write),
    beginTransaction: conn.beginTransaction,
    commit: async () => {
      gate.sent = true;
      try {
        await conn.commit();
      } catch (error) {
        throw commitFailure(gate, error);
      }
    },
    rollback: conn.rollback,
    destroy: conn.destroy,
  };
  try {
    for (const statement of sessionSettingsFor(settings.engine)) await conn.query(statement);
    await mysql.limitStatementTime(conn, WRITE_STATEMENT_TIMEOUT_MS);
    await conn.query(`set session innodb_lock_wait_timeout = ${Math.max(1, Math.trunc(WRITE_LOCK_TIMEOUT_MS / 1000))}`);
    await conn.query(`set session lock_wait_timeout = ${Math.max(1, Math.trunc(WRITE_LOCK_TIMEOUT_MS / 1000))}`);
    return await withWriteBudget(gate, () => mysql.closeMysql(conn), work(wrapped));
  } catch (error) {
    const code = error instanceof DbError ? error.code : String((error as { code?: unknown })?.code ?? "");
    dirty = code === "write_timeout" || code === "outcome_unknown" || code === "BUDGET";
    throw error;
  } finally {
    await releaseMysql(target, address, conn, dirty || !persistentPools);
    untrack();
  }
}

/** Dedicated SQL Server session without read-only intent. */
export async function withSqlServerWrite<T>(target: Target, work: (conn: SqlServerConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlserver") fail("host_not_allowed");
  const address = await resolveAddress(target);
  const settings = target.settings;
  if (settings.ssl === "disable") fail("ssl_required");
  const ssl = settings.ssl === "verify-full" ? "verify-full" : "require";
  let conn: SqlServerConnection | null = null;
  let untrack = () => {};
  const sqlserver = await import("./sqlserver.ts");
  try {
    const open = await sqlserver.openSqlServer({
      host: settings.host,
      address,
      port: settings.port,
      database: settings.database,
      username: settings.user,
      password: settings.password,
      ssl,
      ca: settings.ca,
      readOnlyIntent: false,
      resolveHost: (host) => resolveAddress({ ...target, settings: { ...settings, host } }),
    });
    conn = open;
    untrack = track(() => sqlserver.closeSqlServer(open));
    const gate: CommitGate = { sent: false };
    const guarded = <R>(send: (sql: string) => Promise<R>) => async (sql: string): Promise<R> => {
      noteCommit(gate, sql);
      try {
        return await send(sql);
      } catch (error) {
        throw commitFailure(gate, error);
      }
    };
    await open.query([...sessionSettingsFor("sqlserver"), `SET LOCK_TIMEOUT ${WRITE_LOCK_TIMEOUT_MS}`].join("; "));
    const wrapped: SqlServerConnection = { query: guarded(open.query), write: guarded(open.write), exec: guarded(open.exec), destroy: open.destroy };
    return await withWriteBudget(gate, () => sqlserver.closeSqlServer(open), work(wrapped));
  } catch (error) {
    const mapped = error instanceof DbError ? "" : sqlServerCode(error);
    if (mapped) fail(mapped);
    throw error;
  } finally {
    if (conn) sqlserver.closeSqlServer(conn);
    untrack();
  }
}

/** Writable SQLite handle. Retrieve, preflight and verify keep using withSqlite. */
export async function withSqliteWrite<T>(target: Target, work: (conn: import("./sqlite.ts").SqliteWriteConnection) => Promise<T>): Promise<T> {
  if (target.settings.engine !== "sqlite") fail("host_not_allowed");
  const sqlite = await import("./sqlite.ts");
  const conn = sqlite.openSqliteWriteFile(target.settings.path);
  try {
    return await work(conn);
  } finally {
    sqlite.closeSqliteWrite(conn);
  }
}
