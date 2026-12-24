// TDS 7.4 pieces Claix needs: prelogin, a SQL-auth LOGIN7, a SQL batch, and the
// tokens of one result. Encryption is negotiated in prelogin and finished by the
// caller on the same socket. No SSPI, no bulk load, no MARS.

export const PACKET_SIZE = 4096;
export const SQL_BATCH = 1;
export const LOGIN7 = 16;
export const PRELOGIN = 18;

const ENCRYPT_ON = 1;
const TDS_74 = 0x74000004;

export function utf16le(value: string): Uint8Array {
  const out = new Uint8Array(value.length * 2);
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    out[i * 2] = code & 0xff;
    out[i * 2 + 1] = code >> 8;
  }
  return out;
}

export function decodeUtf16le(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    out += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
  }
  return out;
}

/** Same password transform as the TDS LOGIN7 spec: swap nibbles, then XOR 0xA5. */
export function scramblePassword(password: string): Uint8Array {
  const bytes = utf16le(password);
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    const swapped = ((byte & 0x0f) << 4) | (byte >> 4);
    out[i] = swapped ^ 0xa5;
  }
  return out;
}

export function concat(parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u16be(value: number): Uint8Array {
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

function putU16le(buf: Uint8Array, offset: number, value: number) {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >> 8) & 0xff;
}

function putU32le(buf: Uint8Array, offset: number, value: number) {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >> 8) & 0xff;
  buf[offset + 2] = (value >> 16) & 0xff;
  buf[offset + 3] = (value >> 24) & 0xff;
}

/** Client PRELOGIN. Encryption is ON, MARS is off, fed auth is not requested. */
export function buildPrelogin(): Uint8Array {
  const version = new Uint8Array([16, 0, 0, 0, 0, 0]);
  const encryption = new Uint8Array([ENCRYPT_ON]);
  const instance = new Uint8Array([0]);
  const thread = new Uint8Array(4);
  const mars = new Uint8Array([0]);
  const options = [
    { token: 0, data: version },
    { token: 1, data: encryption },
    { token: 2, data: instance },
    { token: 3, data: thread },
    { token: 4, data: mars },
  ];
  const dataStart = options.length * 5 + 1;
  let dataOffset = dataStart;
  const headers: Uint8Array[] = [];
  const bodies: Uint8Array[] = [];
  for (const option of options) {
    headers.push(concat([new Uint8Array([option.token]), u16be(dataOffset), u16be(option.data.length)]));
    bodies.push(option.data);
    dataOffset += option.data.length;
  }
  return concat([...headers, new Uint8Array([0xff]), ...bodies]);
}

/** Encryption byte from a PRELOGIN response: 0 off, 1 on, 2 not supported, 3 required. */
export function preloginEncryption(payload: Uint8Array): number | null {
  let offset = 0;
  while (offset + 5 <= payload.length && payload[offset] !== 0xff) {
    const token = payload[offset];
    const dataOffset = (payload[offset + 1] << 8) | payload[offset + 2];
    const length = (payload[offset + 3] << 8) | payload[offset + 4];
    if (token === 1 && length === 1 && dataOffset < payload.length && dataOffset > offset) {
      return payload[dataOffset];
    }
    offset += 5;
  }
  return null;
}

export type LoginInput = {
  username: string;
  password: string;
  server: string;
  database: string;
  /** Default true: Guard and Retrieve log in with read-only intent. */
  readOnlyIntent?: boolean;
};

/** LOGIN7 for SQL authentication, TDS 7.4, no feature extensions beyond the terminator. */
export function buildLogin7(input: LoginInput): Uint8Array {
  const fixed = new Uint8Array(94);
  putU32le(fixed, 4, TDS_74);
  putU32le(fixed, 8, PACKET_SIZE);
  putU32le(fixed, 12, 0x00010000);
  putU32le(fixed, 16, 0);
  putU32le(fixed, 20, 0);
  // Little endian, ASCII, IEEE, no dump/load, don't change the default database flag,
  // fatal if the requested database is missing, warn on language.
  fixed[24] = 0x10 | 0x20 | 0x40 | 0x80;
  fixed[25] = 0;
  // TypeFlags bit 5 is fReadOnlyIntent. Write sessions clear it.
  fixed[26] = input.readOnlyIntent === false ? 0 : 0x20;
  fixed[27] = 0x08 | 0x10;

  const parts: Uint8Array[] = [];
  let dataOffset = 94;

  const place = (at: number, bytes: Uint8Array | null, chars: number) => {
    putU16le(fixed, at, dataOffset);
    putU16le(fixed, at + 2, chars);
    if (bytes && bytes.length > 0) {
      parts.push(bytes);
      dataOffset += bytes.length;
    }
  };

  place(36, utf16le("claix"), 5);
  place(40, utf16le(input.username), input.username.length);
  place(44, scramblePassword(input.password), input.password.length);
  place(48, utf16le("claix-retrieve"), "claix-retrieve".length);
  const server = input.server.slice(0, 128);
  place(52, utf16le(server), server.length);

  putU16le(fixed, 56, dataOffset);
  putU16le(fixed, 58, 4);
  const extensionPtr = new Uint8Array(4);
  parts.push(extensionPtr);
  const extensionPtrAt = dataOffset;
  dataOffset += 4;

  place(60, utf16le("claix"), 5);
  place(64, null, 0);
  place(68, utf16le(input.database), input.database.length);
  // ClientID, SSPI, attach, change-password stay zero. cbSSPILong stays zero.
  putU32le(extensionPtr, 0, dataOffset);
  parts.push(new Uint8Array([0xff]));
  dataOffset += 1;
  void extensionPtrAt;

  putU32le(fixed, 0, dataOffset);
  return concat([fixed, ...parts]);
}

export function buildSqlBatch(sql: string, transactionDescriptor: Uint8Array = new Uint8Array(8)): Uint8Array {
  const header = new Uint8Array(22);
  putU32le(header, 0, 22);
  putU32le(header, 4, 18);
  header[8] = 2;
  header.set(transactionDescriptor.subarray(0, 8), 10);
  putU32le(header, 18, 1);
  return concat([header, utf16le(sql)]);
}

export function encodePackets(type: number, payload: Uint8Array, packetSize = PACKET_SIZE): Uint8Array {
  const size = packetSize >= 512 && packetSize <= 32767 ? packetSize : PACKET_SIZE;
  const chunk = size - 8;
  const parts: Uint8Array[] = [];
  let packetId = 1;
  const total = Math.max(payload.length, 0);
  let offset = 0;
  do {
    const slice = payload.subarray(offset, Math.min(payload.length, offset + chunk));
    const last = offset + chunk >= payload.length;
    const header = new Uint8Array(8);
    header[0] = type;
    header[1] = last ? 0x01 : 0x00;
    const length = 8 + slice.length;
    header[2] = (length >> 8) & 0xff;
    header[3] = length & 0xff;
    header[6] = packetId;
    parts.push(concat([header, slice]));
    packetId = packetId === 255 ? 1 : packetId + 1;
    offset += chunk;
    if (payload.length === 0) break;
  } while (offset < total);
  return concat(parts);
}

export type SqlError = { number: number; message: string; klass: number };

export type SqlRoute = { host: string; port: number };

export type ParsedTokens = {
  rows: Record<string, unknown>[];
  loginAck: boolean;
  error: SqlError | null;
  doneError: boolean;
  route: SqlRoute | null;
  rowCount: number;
  packetSize: number | null;
  transaction: Uint8Array | null;
};

type Col = {
  name: string;
  type: number;
  max: number;
  scale: number;
  precision: number;
};

class Cursor {
  constructor(private readonly bytes: Uint8Array, public i = 0) {}

  rest(): number {
    return this.bytes.length - this.i;
  }

  u8(): number {
    if (this.i >= this.bytes.length) throw new Error("truncated");
    return this.bytes[this.i++];
  }

  u16(): number {
    const n = this.u8() | (this.u8() << 8);
    return n;
  }

  u32(): number {
    return (this.u8() | (this.u8() << 8) | (this.u8() << 16) | (this.u8() << 24)) >>> 0;
  }

  take(n: number): Uint8Array {
    if (n < 0 || this.i + n > this.bytes.length) throw new Error("truncated");
    const out = this.bytes.subarray(this.i, this.i + n);
    this.i += n;
    return out;
  }

  skip(n: number) {
    this.take(n);
  }

  text(chars: number): string {
    return decodeUtf16le(this.take(chars * 2));
  }
}

function readType(cur: Cursor): { type: number; max: number; scale: number; precision: number } {
  const type = cur.u8();
  const fixed = new Set([0x1f, 0x30, 0x32, 0x34, 0x38, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x7a, 0x7f]);
  if (fixed.has(type)) return { type, max: 0, scale: 0, precision: 0 };
  if (type === 0x28) return { type, max: 3, scale: 0, precision: 0 };
  if (type === 0x29 || type === 0x2a || type === 0x2b) {
    return { type, max: 0, scale: cur.u8(), precision: 0 };
  }
  if (type === 0x24 || type === 0x26 || type === 0x68 || type === 0x6d || type === 0x6e || type === 0x6f) {
    return { type, max: cur.u8(), scale: 0, precision: 0 };
  }
  if (type === 0x6a || type === 0x6c || type === 0x37 || type === 0x3f) {
    const max = cur.u8();
    const precision = cur.u8();
    const scale = cur.u8();
    return { type, max, scale, precision };
  }
  if (type === 0xa5 || type === 0xad) {
    return { type, max: cur.u16(), scale: 0, precision: 0 };
  }
  if (type === 0xa7 || type === 0xaf || type === 0xe7 || type === 0xef) {
    const max = cur.u16();
    cur.skip(5);
    return { type, max, scale: 0, precision: 0 };
  }
  if (type === 0xf1) {
    const schema = cur.u8();
    if (schema !== 0) cur.skip(schema);
    return { type, max: 0xffff, scale: 0, precision: 0 };
  }
  throw Object.assign(new Error("type"), { code: "PROTOCOL", type });
}

function readPlp(cur: Cursor): Uint8Array | null {
  const low = cur.u32();
  const high = cur.u32();
  if (low === 0xffffffff && high === 0xffffffff) return null;
  const chunks: Uint8Array[] = [];
  if (low === 0 && high === 0) return new Uint8Array();
  while (true) {
    const size = cur.u32();
    if (size === 0) break;
    chunks.push(cur.take(size));
  }
  return concat(chunks);
}

function readBytes(cur: Cursor, col: Col): Uint8Array | null {
  const plp = col.max === 0xffff && (col.type === 0xa5 || col.type === 0xa7 || col.type === 0xe7 || col.type === 0xf1);
  if (plp) return readPlp(cur);
  if (col.type === 0xe7 || col.type === 0xef || col.type === 0xa7 || col.type === 0xaf || col.type === 0xa5 || col.type === 0xad) {
    // TDS length for CHAR/VARCHAR/NCHAR/NVARCHAR/BINARY is a byte count, not a character count.
    const length = cur.u16();
    if (length === 0xffff) return null;
    return cur.take(length);
  }
  if (col.type === 0x26 || col.type === 0x68 || col.type === 0x6d || col.type === 0x6e || col.type === 0x6f || col.type === 0x24 || col.type === 0x6a || col.type === 0x6c || col.type === 0x37 || col.type === 0x3f || col.type === 0x28 || col.type === 0x29 || col.type === 0x2a || col.type === 0x2b) {
    // DATE is BYTELEN on the wire: 0 for NULL, 3 for a present day. DATETIME2 already used this prefix.
    const length = cur.u8();
    if (length === 0) return null;
    return cur.take(length);
  }
  const fixed: Record<number, number> = {
    0x30: 1, 0x32: 1, 0x34: 2, 0x38: 4, 0x3b: 4, 0x3e: 8, 0x7f: 8, 0x3a: 4, 0x3d: 8, 0x3c: 8, 0x7a: 4,
  };
  const size = fixed[col.type];
  if (size) return cur.take(size);
  throw Object.assign(new Error("value"), { code: "PROTOCOL", type: col.type });
}

function signed(bytes: Uint8Array): number | string {
  let n = 0;
  for (let i = 0; i < bytes.length; i++) n |= bytes[i] << (8 * i);
  if (bytes.length === 1) return (n << 24) >> 24;
  if (bytes.length === 2) return (n << 16) >> 16;
  if (bytes.length === 4) return n | 0;
  if (bytes.length === 8) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, 8);
    const big = view.getBigInt64(0, true);
    const asNumber = Number(big);
    return Number.isSafeInteger(asNumber) ? asNumber : big.toString();
  }
  return n;
}

function decodeValue(col: Col, raw: Uint8Array | null): unknown {
  if (raw == null) return null;
  if (col.type === 0xe7 || col.type === 0xef) return decodeUtf16le(raw);
  if (col.type === 0xa7 || col.type === 0xaf) return decodeUtf16le(widenLatin1(raw));
  if (col.type === 0x32 || col.type === 0x68) return raw[0] !== 0;
  if (col.type === 0x30 || col.type === 0x34 || col.type === 0x38 || col.type === 0x7f || col.type === 0x26) {
    return signed(raw);
  }
  if (col.type === 0x3b || col.type === 0x3e || col.type === 0x6d) {
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    if (raw.byteLength === 4) return view.getFloat32(0, true);
    if (raw.byteLength === 8) return view.getFloat64(0, true);
  }
  if (col.type === 0x6a || col.type === 0x6c) return decodeDecimal(raw, col.scale);
  if (col.type === 0x24) return decodeGuid(raw);
  if (col.type === 0x3d || col.type === 0x6f) return decodeDatetime(raw);
  if (col.type === 0x28) return decodeDate(raw);
  if (col.type === 0x29) return decodeTime(raw, col.scale);
  if (col.type === 0x2a) return decodeDatetime2(raw, col.scale);
  if (col.type === 0x2b) return decodeDatetimeOffset(raw, col.scale);
  if (col.type === 0xa5 || col.type === 0xad) return raw.byteLength > 256 ? { binary_bytes: raw.byteLength } : Array.from(raw);
  return decodeUtf16le(raw.byteLength % 2 === 0 ? raw : widenLatin1(raw));
}

function widenLatin1(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length * 2);
  for (let i = 0; i < bytes.length; i++) out[i * 2] = bytes[i];
  return out;
}

function decodeDecimal(bytes: Uint8Array, scale: number): string {
  const sign = bytes[0] === 0 ? "-" : "";
  let n = 0n;
  for (let i = 1; i < bytes.length; i++) n |= BigInt(bytes[i]) << BigInt(8 * (i - 1));
  const digits = n.toString().padStart(scale + 1, "0");
  if (scale === 0) return sign + digits;
  return `${sign}${digits.slice(0, -scale)}.${digits.slice(-scale)}`;
}

function decodeGuid(bytes: Uint8Array): string {
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0"));
  const d = (i: number) => hex[i];
  return `${d(3)}${d(2)}${d(1)}${d(0)}-${d(5)}${d(4)}-${d(7)}${d(6)}-${d(8)}${d(9)}-${hex.slice(10).join("")}`;
}

function decodeDate(bytes: Uint8Array): string {
  const days = bytes[0] | (bytes[1] << 8) | (bytes[2] << 16);
  // SQL Server DATE day 0 is 0001-01-01. Date.UTC(1, 0, 1) is wrong: years 0-99 map to 1900-1999.
  const utc = Date.UTC(1970, 0, 1) + (days - 719_162) * 86_400_000;
  return new Date(utc).toISOString().slice(0, 10);
}

function decodeDatetime(bytes: Uint8Array): string {
  if (bytes.length < 8) return decodeDate(bytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const days = view.getInt32(0, true);
  const ticks = view.getUint32(4, true);
  const ms = Date.UTC(1900, 0, 1) + days * 86_400_000 + Math.round(ticks / 0.3);
  return new Date(ms).toISOString().replace(".000Z", "Z");
}

function unsignedLe(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) n |= BigInt(bytes[i]) << BigInt(8 * i);
  return n;
}

function pad2(value: bigint | number): string {
  return String(value).padStart(2, "0");
}

/** TIME / DATETIME2 / DATETIMEOFFSET clock: scale 0-7, 3-5 little-endian bytes. */
function decodeTime(bytes: Uint8Array, scale: number): string {
  const ticks = unsignedLe(bytes);
  const factor = 10n ** BigInt(Math.max(0, Math.min(scale, 7)));
  const seconds = ticks / factor;
  const frac = ticks % factor;
  const hh = seconds / 3600n;
  const mm = (seconds % 3600n) / 60n;
  const ss = seconds % 60n;
  const clock = `${pad2(hh)}:${pad2(mm)}:${pad2(ss)}`;
  if (scale <= 0) return clock;
  return `${clock}.${frac.toString().padStart(scale, "0")}`;
}

function decodeDatetime2(bytes: Uint8Array, scale: number): string {
  if (bytes.length < 4) return decodeDate(bytes);
  const timeLen = bytes.length - 3;
  const date = decodeDate(bytes.subarray(timeLen));
  return `${date}T${decodeTime(bytes.subarray(0, timeLen), scale)}`;
}

function decodeDatetimeOffset(bytes: Uint8Array, scale: number): string {
  if (bytes.length < 6) return decodeDatetime2(bytes, scale);
  const stamp = decodeDatetime2(bytes.subarray(0, bytes.length - 2), scale);
  const view = new DataView(bytes.buffer, bytes.byteOffset + bytes.byteLength - 2, 2);
  const offset = view.getInt16(0, true);
  const sign = offset < 0 ? "-" : "+";
  const abs = Math.abs(offset);
  return `${stamp}${sign}${pad2(Math.floor(abs / 60))}:${pad2(abs % 60)}`;
}

function readColumn(cur: Cursor): Col {
  cur.u32();
  cur.u16();
  const info = readType(cur);
  const chars = cur.u8();
  const name = cur.text(chars);
  return { name, ...info };
}

function readError(cur: Cursor, token: number): SqlError | null {
  const length = cur.u16();
  const start = cur.i;
  const number = cur.u32();
  cur.u8();
  const klass = cur.u8();
  const msgChars = cur.u16();
  const message = cur.text(msgChars);
  if (cur.i < start + length) cur.skip(start + length - cur.i);
  if (token === 0xaa && klass >= 11) return { number, message, klass };
  return null;
}

function envVarchar(cur: Cursor, end: number): string {
  if (cur.i >= end) return "";
  const chars = cur.u8();
  if (chars === 0 || cur.i + chars * 2 > end) return "";
  return cur.text(chars);
}

function envVarbyte(cur: Cursor, end: number): Uint8Array {
  if (cur.i >= end) return new Uint8Array();
  const n = cur.u8();
  if (n === 0 || cur.i + n > end) return new Uint8Array();
  return cur.take(n);
}

/** Azure SQL puts the real server in an ENVCHANGE routing token (type 0x14). Type 4 is packet size. Types 8-10 carry the transaction descriptor. */
function readEnvChange(cur: Cursor): { route: SqlRoute | null; packetSize: number | null; transaction: Uint8Array | null } {
  const length = cur.u16();
  const start = cur.i;
  const end = start + length;
  const type = cur.u8();
  let route: SqlRoute | null = null;
  let packetSize: number | null = null;
  let transaction: Uint8Array | null = null;
  if (type === 4) {
    const size = Number(envVarchar(cur, end));
    if (Number.isInteger(size) && size >= 512 && size <= 32767) packetSize = size;
  }
  if (type === 8) {
    const next = envVarbyte(cur, end);
    if (next.length === 8) transaction = next;
  }
  if (type === 9 || type === 10) transaction = new Uint8Array(8);
  if (type === 0x14 && cur.i + 7 <= end) {
    const newLength = cur.u16();
    const valueEnd = cur.i + newLength;
    if (newLength >= 5 && valueEnd <= end) {
      const protocol = cur.u8();
      const port = cur.u16();
      const nameBytes = cur.u16();
      if (protocol === 0 && nameBytes >= 2 && nameBytes % 2 === 0 && cur.i + nameBytes <= valueEnd) {
        const host = decodeUtf16le(cur.take(nameBytes)).replace(/\0+$/g, "").trim();
        if (host.length > 0 && host.length <= 253 && port > 0 && port <= 65535) route = { host, port };
      }
    }
  }
  if (cur.i < end) cur.skip(end - cur.i);
  return { route, packetSize, transaction };
}

function nullBitmap(cur: Cursor, count: number): boolean[] {
  const bytes = cur.take(Math.ceil(count / 8));
  return Array.from({ length: count }, (_, index) => (bytes[index >> 3] & (1 << (index & 7))) !== 0);
}

export function parseTokens(payload: Uint8Array): ParsedTokens {
  const cur = new Cursor(payload);
  let columns: Col[] = [];
  let rows: Record<string, unknown>[] = [];
  let loginAck = false;
  let error: SqlError | null = null;
  let doneError = false;
  let route: SqlRoute | null = null;
  let rowCount = 0;
  let packetSize: number | null = null;
  let transaction: Uint8Array | null = null;

  while (cur.rest() > 0) {
    const token = cur.u8();
    if (token === 0x81) {
      const count = cur.u16();
      columns = count === 0xffff ? [] : Array.from({ length: count }, () => readColumn(cur));
      rows = [];
      continue;
    }
    if (token === 0xd1 || token === 0xd2) {
      const absent = token === 0xd2 ? nullBitmap(cur, columns.length) : null;
      const row: Record<string, unknown> = {};
      columns.forEach((col, index) => {
        const raw = absent?.[index] ? null : readBytes(cur, col);
        row[col.name] = decodeValue(col, raw);
      });
      rows.push(row);
      continue;
    }
    if (token === 0xfd || token === 0xfe || token === 0xff) {
      const status = cur.u16();
      cur.u16();
      const low = cur.u32();
      const high = cur.u32();
      if ((status & 0x10) !== 0) rowCount = high === 0 ? low : Number((BigInt(high) << 32n) + BigInt(low));
      if ((status & 0x02) !== 0) doneError = true;
      continue;
    }
    if (token === 0xaa || token === 0xab) {
      const parsed = readError(cur, token);
      if (parsed) error = parsed;
      continue;
    }
    if (token === 0xad) {
      const length = cur.u16();
      cur.skip(length);
      loginAck = true;
      continue;
    }
    if (token === 0x79) {
      cur.skip(4);
      continue;
    }
    if (token === 0xe3) {
      const found = readEnvChange(cur);
      if (found.route) route = found.route;
      if (found.packetSize) packetSize = found.packetSize;
      if (found.transaction) transaction = found.transaction;
      continue;
    }
    if (token === 0xa4 || token === 0xa5 || token === 0xa9 || token === 0xac || token === 0xae || token === 0xed) {
      const length = cur.u16();
      cur.skip(length);
      continue;
    }
    throw Object.assign(new Error("token"), { code: "PROTOCOL", token });
  }

  return { rows, loginAck, error, doneError, route, rowCount, packetSize, transaction };
}
