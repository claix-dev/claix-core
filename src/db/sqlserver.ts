// SQL Server client for Claix Retrieve. The TDS login is the same one Claix Cloud
// uses. TLS runs on the socket after prelogin: `require` encrypts without
// checking the certificate name, `verify-full` checks it.

import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import {
  buildLogin7,
  buildPrelogin,
  buildSqlBatch,
  encodePackets,
  LOGIN7,
  parseTokens,
  PRELOGIN,
  preloginEncryption,
  SQL_BATCH,
  type SqlRoute,
} from "./sqlserver-protocol.ts";

export const CONNECT_TIMEOUT_MS = 8_000;
export const STATEMENT_TIMEOUT_MS = 5_000;

export type SqlServerDial = {
  host: string;
  address: string;
  port: number;
  database: string;
  username: string;
  password: string;
  ssl: "require" | "verify-full";
  ca: string | null;
  resolveHost: (host: string) => Promise<string>;
  /** Default true. Write sessions pass false so LOGIN7 is not read-only intent. */
  readOnlyIntent?: boolean;
};

export type SqlServerConnection = {
  query: (sql: string) => Promise<[Record<string, unknown>[]]>;
  write: (sql: string) => Promise<number>;
  exec: (sql: string) => Promise<void>;
  destroy: () => void;
};

type ByteConn = {
  read(p: Uint8Array): Promise<number | null>;
  write(p: Uint8Array): Promise<number>;
  close(): void;
};

function withCode(error: unknown, code: string): Error {
  const err = error instanceof Error ? error : new Error(code);
  if (typeof (err as { code?: unknown }).code !== "string") {
    Object.defineProperty(err, "code", { value: code, configurable: true });
  }
  return err;
}

function cell(row: Record<string, unknown>, key: string): string {
  const value = row[key] ?? row[key.toUpperCase()];
  return value == null ? "" : String(value);
}

/** Azure SQL Database, Managed Instance and Edge are edition 5, 8 and 9 (version 12+). Box product is 2017+ (major 14). */
export function isSupportedSqlServer(major: number, edition: number): boolean {
  if (edition === 5 || edition === 8 || edition === 9) return major >= 12;
  return major >= 14;
}

function asConn(socket: Socket): ByteConn {
  const chunks: Buffer[] = [];
  let ended = false;
  let failure: Error | null = null;
  let notify: (() => void) | null = null;
  const wake = () => {
    const fn = notify;
    notify = null;
    fn?.();
  };
  socket.on("data", (chunk: Buffer) => {
    chunks.push(chunk);
    wake();
  });
  socket.on("end", () => {
    ended = true;
    wake();
  });
  socket.on("error", (error) => {
    failure = error;
    ended = true;
    wake();
  });
  return {
    async read(target) {
      while (chunks.length === 0 && !ended) await new Promise<void>((resolve) => { notify = resolve; });
      if (failure && chunks.length === 0) throw failure;
      if (chunks.length === 0) return null;
      let offset = 0;
      while (offset < target.length && chunks.length > 0) {
        const head = chunks[0];
        const n = Math.min(head.length, target.length - offset);
        target.set(head.subarray(0, n), offset);
        offset += n;
        if (n === head.length) chunks.shift();
        else chunks[0] = head.subarray(n);
      }
      return offset;
    },
    write(payload) {
      return new Promise((resolve, reject) => {
        socket.write(Buffer.from(payload), (error) => (error ? reject(withCode(error, "PROTOCOL_CONNECTION_LOST")) : resolve(payload.byteLength)));
      });
    },
    close() {
      socket.destroy();
    },
  };
}

function dialTcp(address: string, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host: address, port });
    const fail = (error: Error) => {
      clearTimeout(timer);
      socket.destroy();
      reject(error);
    };
    const timer = setTimeout(() => fail(withCode(new Error("timeout"), "ETIMEDOUT")), CONNECT_TIMEOUT_MS);
    const onError = (error: Error) => fail(withCode(error, (error as { code?: string }).code === "ECONNREFUSED" ? "ECONNREFUSED" : "ETIMEDOUT"));
    socket.once("error", onError);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.off("error", onError);
      socket.setTimeout(0);
      resolve(socket);
    });
  });
}

function startTls(socket: Socket, host: string, dial: SqlServerDial): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const secure = tlsConnect({
      socket,
      servername: host,
      rejectUnauthorized: dial.ssl === "verify-full",
      ...(dial.ssl === "verify-full" && dial.ca ? { ca: dial.ca } : {}),
    });
    const timer = setTimeout(() => fail(withCode(new Error("tls"), "TLS_FAILED")), CONNECT_TIMEOUT_MS);
    const fail = (error: Error) => {
      clearTimeout(timer);
      secure.destroy();
      reject(error);
    };
    secure.once("error", () => fail(withCode(new Error("tls"), "TLS_FAILED")));
    secure.once("secureConnect", () => {
      clearTimeout(timer);
      if (dial.ssl === "verify-full" && !secure.authorized) fail(withCode(new Error("tls"), "TLS_FAILED"));
      else resolve(secure);
    });
  });
}

async function readExact(conn: ByteConn, n: number): Promise<Uint8Array> {
  const buf = new Uint8Array(n);
  let offset = 0;
  while (offset < n) {
    const got = await conn.read(buf.subarray(offset));
    if (got === null) throw withCode(new Error("closed"), "PROTOCOL_CONNECTION_LOST");
    offset += got;
  }
  return buf;
}

async function readMessage(conn: ByteConn): Promise<{ type: number; payload: Uint8Array }> {
  const chunks: Uint8Array[] = [];
  let type = 0;
  while (true) {
    const header = await readExact(conn, 8);
    type = header[0];
    const length = (header[2] << 8) | header[3];
    if (length < 8 || length > 32768) throw withCode(new Error("packet"), "PROTOCOL");
    const payload = length === 8 ? new Uint8Array() : await readExact(conn, length - 8);
    chunks.push(payload);
    if ((header[1] & 0x01) !== 0) break;
  }
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const payload = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    payload.set(chunk, offset);
    offset += chunk.length;
  }
  return { type, payload };
}

async function send(conn: ByteConn, type: number, payload: Uint8Array) {
  const bytes = encodePackets(type, payload);
  let offset = 0;
  while (offset < bytes.length) {
    const wrote = await conn.write(bytes.subarray(offset));
    if (wrote <= 0) throw withCode(new Error("write"), "PROTOCOL_CONNECTION_LOST");
    offset += wrote;
  }
}

function loginFailed(payload: Uint8Array): SqlRoute | null {
  let parsed;
  try {
    parsed = parseTokens(payload);
  } catch (error) {
    throw withCode(error, "PROTOCOL");
  }
  if (parsed.error) throw withCode(new Error(parsed.error.message.slice(0, 240)), `SQL_${parsed.error.number}`);
  if (!parsed.loginAck || parsed.doneError) throw withCode(new Error("login"), "ELOGIN");
  return parsed.route;
}

function routePortAllowed(port: number): boolean {
  return port === 1433 || (port >= 11_000 && port <= 11_999);
}

async function handshake(dial: SqlServerDial, host: string, address: string, port: number): Promise<{ conn: ByteConn; route: SqlRoute | null }> {
  let raw: Socket | null = null;
  let tls: Socket | null = null;
  try {
    raw = await dialTcp(address, port);
    const plain = asConn(raw);
    await send(plain, PRELOGIN, buildPrelogin());
    const pre = await readMessage(plain);
    const encryption = preloginEncryption(pre.payload);
    if (encryption !== 1 && encryption !== 3) throw withCode(new Error("tls"), "TLS_FAILED");
    raw.removeAllListeners("data");
    raw.removeAllListeners("end");
    tls = await startTls(raw, host, dial);
    raw = null;
    const secure = asConn(tls);
    await send(secure, LOGIN7, buildLogin7({
      username: dial.username,
      password: dial.password,
      server: host,
      database: dial.database,
      readOnlyIntent: dial.readOnlyIntent !== false,
    }));
    const logged = await readMessage(secure);
    const route = loginFailed(logged.payload);
    const conn = secure;
    tls = null;
    return { conn, route };
  } catch (error) {
    try { tls?.destroy(); } catch { /* The handshake never finished. */ }
    try { raw?.destroy(); } catch { /* The handshake never finished. */ }
    throw error;
  }
}

async function readRows(conn: ByteConn, sql: string): Promise<Record<string, unknown>[]> {
  await send(conn, SQL_BATCH, buildSqlBatch(sql));
  const message = await readMessage(conn);
  let parsed;
  try {
    parsed = parseTokens(message.payload);
  } catch (error) {
    throw withCode(error, "PROTOCOL");
  }
  if (parsed.error) throw withCode(new Error(parsed.error.message.slice(0, 280)), `SQL_${parsed.error.number}`);
  if (parsed.doneError) throw withCode(new Error("batch"), "SQL_ERROR");
  return parsed.rows;
}

async function readBatch(conn: ByteConn, sql: string): Promise<{ rows: Record<string, unknown>[]; rowCount: number }> {
  await send(conn, SQL_BATCH, buildSqlBatch(sql));
  const message = await readMessage(conn);
  let parsed;
  try {
    parsed = parseTokens(message.payload);
  } catch (error) {
    throw withCode(error, "PROTOCOL");
  }
  if (parsed.error) throw withCode(new Error(parsed.error.message.slice(0, 280)), `SQL_${parsed.error.number}`);
  if (parsed.doneError) throw withCode(new Error("batch"), "SQL_ERROR");
  return { rows: parsed.rows, rowCount: parsed.rowCount };
}

export async function openSqlServer(dial: SqlServerDial): Promise<SqlServerConnection> {
  let host = dial.host;
  let address = dial.address;
  let port = dial.port;
  let handed: ByteConn | null = null;
  try {
    for (let hop = 0; hop < 2; hop++) {
      const session = await handshake(dial, host, address, port);
      if (!session.route) {
        handed = session.conn;
        break;
      }
      try { session.conn.close(); } catch { /* The gateway connection only named the route. */ }
      const nextHost = session.route.host.toLowerCase();
      if (hop === 1 || !routePortAllowed(session.route.port)) throw withCode(new Error("route"), "HOST_NOT_ALLOWED");
      address = await dial.resolveHost(nextHost);
      host = nextHost;
      port = session.route.port;
    }
    if (!handed) throw withCode(new Error("route"), "HOST_NOT_ALLOWED");
    const conn = handed;
    handed = null;
    const [version] = await readRows(conn, "SELECT CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major, CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition");
    const row = version ?? {};
    const major = Number(cell(row, "major"));
    const edition = Number(cell(row, "edition"));
    if (Number.isFinite(major) && !isSupportedSqlServer(major, edition)) {
      conn.close();
      throw withCode(new Error("version"), "UNSUPPORTED_VERSION");
    }
    return {
      query: async (sql: string) => [await readRows(conn, sql)],
      write: async (sql: string) => (await readBatch(conn, sql)).rowCount,
      exec: async (sql: string) => {
        await readBatch(conn, sql);
      },
      destroy: () => {
        try { conn.close(); } catch { /* The peer may already have closed it. */ }
      },
    };
  } catch (error) {
    try { handed?.close(); } catch { /* The handshake never finished. */ }
    throw error;
  }
}

export function closeSqlServer(conn: SqlServerConnection | null) {
  conn?.destroy();
}

export async function limitStatementTime(conn: SqlServerConnection, ms = STATEMENT_TIMEOUT_MS) {
  await conn.query(`SET LOCK_TIMEOUT ${Math.trunc(ms)}`);
}
