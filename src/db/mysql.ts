// MySQL / MariaDB connection with the interface the Guard and Retrieve ports expect.
// Parameters go through server-side prepared statements (execute), never client-side
// string formatting, so NO_BACKSLASH_ESCAPES and other sql_mode settings cannot change
// how a value is read. Array parameters expand to one placeholder per element.
import { isIP } from "node:net";
type MysqlDriver = typeof import("mysql2/promise");
let mysqlDriver: MysqlDriver | null = null;
async function mysql(): Promise<MysqlDriver> {
  mysqlDriver ??= await import("mysql2/promise");
  return mysqlDriver;
}

export type MysqlDial = {
  host: string;
  address: string;
  port: number;
  database: string;
  username: string;
  password: string;
  ssl: "disable" | "require" | "verify-full";
  ca: string | null;
};

export type MysqlConnection = {
  query: (sql: string, params?: readonly unknown[]) => Promise<[Record<string, unknown>[]]>;
  /** DML write. Returns affectedRows from the server result header. */
  write: (sql: string, params?: readonly unknown[]) => Promise<number>;
  beginTransaction: () => Promise<void>;
  commit: () => Promise<void>;
  rollback: () => Promise<void>;
  destroy: () => void;
};

export const CONNECT_TIMEOUT_MS = 8_000;
export const STATEMENT_TIMEOUT_MS = 5_000;

const NO_RESULT = /^(set|start|begin|rollback|commit|savepoint|release)\b/i;
const MYSQL_TYPE_TINY = 1;
const MYSQL_TYPE_BIT = 16;

export function expandPlaceholders(sql: string, params: readonly unknown[]): { sql: string; params: unknown[] } {
  const flat: unknown[] = [];
  let index = 0;
  let out = "";
  let quote: "'" | "\"" | "`" | null = null;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (quote) {
      out += ch;
      if (ch === "\\" && quote !== "`") {
        const next = sql[i + 1];
        if (next) {
          out += next;
          i++;
        }
      } else if (ch === quote) {
        if (sql[i + 1] === quote) {
          out += sql[i + 1];
          i++;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (ch === "'" || ch === "\"" || ch === "`") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch !== "?") {
      out += ch;
      continue;
    }
    const value = params[index++];
    if (Array.isArray(value)) {
      if (value.length === 0) {
        out += "null";
      } else {
        flat.push(...value);
        out += value.map(() => "?").join(", ");
      }
      continue;
    }
    flat.push(value);
    out += "?";
  }
  return { sql: out, params: flat };
}

function bindable(value: unknown): unknown {
  if (value === undefined) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (typeof value === "bigint") return value.toString();
  if (value !== null && typeof value === "object" && !(value instanceof Date) && !Buffer.isBuffer(value)) return JSON.stringify(value);
  return value;
}

type Field = { name: string; columnType?: number; type?: number; columnLength?: number; length?: number };

function booleanColumns(fields: Field[] | undefined): string[] {
  if (!fields) return [];
  return fields
    .filter((field) => {
      const type = field.columnType ?? field.type;
      const length = field.columnLength ?? field.length;
      return (type === MYSQL_TYPE_TINY || type === MYSQL_TYPE_BIT) && length === 1;
    })
    .map((field) => field.name);
}

function applyBooleans(row: Record<string, unknown>, names: string[]) {
  for (const name of names) {
    const value = row[name];
    if (value === 0 || value === 1) row[name] = value === 1;
    else if (Buffer.isBuffer(value) && value.length === 1) row[name] = value[0] === 1;
  }
}

export async function openMysql(dial: MysqlDial): Promise<MysqlConnection> {
  const ssl = dial.ssl === "disable"
    ? undefined
    : dial.ssl === "require"
    ? { rejectUnauthorized: false }
    : { rejectUnauthorized: true, ...(dial.ca ? { ca: dial.ca } : {}), ...(isIP(dial.host) ? {} : { servername: dial.host }) };
  const conn = await (await mysql()).createConnection({
    host: dial.address,
    port: dial.port,
    user: dial.username,
    password: dial.password,
    database: dial.database,
    ssl,
    // MySQL 8 caching_sha2_password without TLS needs the server RSA key. disable is
    // only accepted for localhost and compose service names, a network already trusted
    // with the plaintext session.
    allowPublicKeyRetrieval: dial.ssl === "disable",
    connectTimeout: CONNECT_TIMEOUT_MS,
    multipleStatements: false,
    supportBigNumbers: true,
    bigNumberStrings: false,
    dateStrings: false,
    timezone: "Z",
    infileStreamFactory: () => {
      throw new Error("LOCAL INFILE is disabled.");
    },
  });
  let closed = false;
  return {
    async query(sql, params) {
      const expanded = params && params.length > 0 ? expandPlaceholders(sql, params) : { sql, params: [] as unknown[] };
      if (NO_RESULT.test(expanded.sql.trim()) || expanded.params.length === 0) {
        const [result, fields] = await conn.query(expanded.sql);
        if (!Array.isArray(result)) return [[]];
        const rows = result as Record<string, unknown>[];
        const flags = booleanColumns(fields as Field[] | undefined);
        if (flags.length > 0) rows.forEach((row) => applyBooleans(row, flags));
        return [rows];
      }
      const [result, fields] = await conn.execute(expanded.sql, expanded.params.map(bindable) as never[]);
      if (!Array.isArray(result)) return [[]];
      const rows = result as Record<string, unknown>[];
      const flags = booleanColumns(fields as Field[] | undefined);
      if (flags.length > 0) rows.forEach((row) => applyBooleans(row, flags));
      return [rows];
    },
    async write(sql, params) {
      const expanded = params && params.length > 0 ? expandPlaceholders(sql, params) : { sql, params: [] as unknown[] };
      if (expanded.params.length === 0) {
        const [result] = await conn.query(expanded.sql);
        if (Array.isArray(result)) return result.length;
        return Number((result as { affectedRows?: number }).affectedRows ?? 0);
      }
      const [result] = await conn.execute(expanded.sql, expanded.params.map(bindable) as never[]);
      if (Array.isArray(result)) return result.length;
      return Number((result as { affectedRows?: number }).affectedRows ?? 0);
    },
    async beginTransaction() {
      await conn.beginTransaction();
    },
    async commit() {
      await conn.commit();
    },
    async rollback() {
      await conn.rollback();
    },
    destroy() {
      if (closed) return;
      closed = true;
      try {
        conn.destroy();
      } catch {
        // Socket already gone.
      }
    },
  };
}

/** MySQL 8 uses max_execution_time (ms); MariaDB uses max_statement_time (s). */
export async function limitStatementTime(conn: MysqlConnection, ms = STATEMENT_TIMEOUT_MS) {
  try {
    await conn.query(`set session max_execution_time = ${Math.trunc(ms)}`);
  } catch {
    await conn.query(`set session max_statement_time = ${Math.max(1, Math.trunc(ms / 1000))}`).catch(() => {});
  }
}

export function closeMysql(conn: MysqlConnection | null) {
  if (!conn) return;
  try {
    conn.destroy();
  } catch {
    // Socket already gone.
  }
}
