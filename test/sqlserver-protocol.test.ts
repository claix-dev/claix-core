import assert from "node:assert/strict";
import test from "node:test";
import { buildSqlBatch, parseTokens } from "../src/db/sqlserver-protocol.ts";

function colmetadata(name: string, typeBytes: number[]): Uint8Array {
  const chars = [...name].flatMap((ch) => [ch.charCodeAt(0) & 0xff, ch.charCodeAt(0) >> 8]);
  return Uint8Array.from([
    0x81, 0x01, 0x00,
    0, 0, 0, 0,
    0, 0,
    ...typeBytes,
    name.length,
    ...chars,
  ]);
}

function done(): Uint8Array {
  return Uint8Array.from([0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
}

test("DATETIME2(3) and BIT decode from a TDS row", () => {
  // DATETIME2 scale 3: type 0x2a, scale 3; value length 7 = 4 time bytes + 3 date bytes.
  const time =  ((16 * 3600 + 41 * 60 + 48) * 1000 + 123);
  const days = 719_162 + Math.round((Date.UTC(2026, 11, 23) - Date.UTC(1970, 0, 1)) / 86_400_000);
  const payload = Uint8Array.from([
    ...colmetadata("stamped", [0x2a, 3]),
    0xd1,
    7,
    time & 0xff, (time >> 8) & 0xff, (time >> 16) & 0xff, (time >> 24) & 0xff,
    days & 0xff, (days >> 8) & 0xff, (days >> 16) & 0xff,
    ...done(),
  ]);
  const parsed = parseTokens(payload);
  assert.equal(parsed.rows[0]?.stamped, "2026-12-23T16:41:48.123");
});

test("NVARCHAR length is a byte count, not a character count", () => {
  const parsed = parseTokens(Uint8Array.from([
    ...colmetadata("label", [0xe7, 0x50, 0x00, 0x09, 0x04, 0xd0, 0x00, 0x34]),
    0xd1,
    0x0e, 0x00,
    0x6f, 0x00, 0x72, 0x00, 0x64, 0x00, 0x27, 0x00, 0x65, 0x00, 0x72, 0x00, 0x73, 0x00,
    ...done(),
  ]));
  assert.equal(parsed.rows[0]?.label, "ord'ers");
});

test("BIT and DECIMAL(10,2) decode from nullable TDS values", () => {
  const bit = parseTokens(Uint8Array.from([
    ...colmetadata("flag", [0x68, 1]),
    0xd1, 1, 1,
    ...done(),
  ]));
  assert.equal(bit.rows[0]?.flag, true);

  const amount = parseTokens(Uint8Array.from([
    ...colmetadata("amount", [0x6a, 17, 10, 2]),
    0xd1, 5, 1, 0xce, 0x04, 0, 0,
    ...done(),
  ]));
  assert.equal(amount.rows[0]?.amount, "12.30");
});

test("SQL batch ALL_HEADERS carries the live transaction descriptor", () => {
  const descriptor = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const batch = buildSqlBatch("SELECT 1", descriptor);
  assert.deepEqual([...batch.subarray(10, 18)], [1, 2, 3, 4, 5, 6, 7, 8]);
});
