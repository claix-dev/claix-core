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

function dateBytes(isoDay: string): number[] {
  const days = 719_162 + Math.round((Date.parse(`${isoDay}T00:00:00Z`) - Date.UTC(1970, 0, 1)) / 86_400_000);
  return [days & 0xff, (days >> 8) & 0xff, (days >> 16) & 0xff];
}

function twoColMeta(left: { name: string; type: number[] }, right: { name: string; type: number[] }): number[] {
  const nameBytes = (name: string) => [...name].flatMap((ch) => [ch.charCodeAt(0) & 0xff, ch.charCodeAt(0) >> 8]);
  return [
    0x81, 0x02, 0x00,
    0, 0, 0, 0, 0, 0, ...left.type, left.name.length, ...nameBytes(left.name),
    0, 0, 0, 0, 0, 0, ...right.type, right.name.length, ...nameBytes(right.name),
  ];
}

test("DATE and DATETIME2 decode with a following column, including NULL", () => {
  const day = dateBytes("2026-12-23");
  const time = ((16 * 3600 + 41 * 60 + 48) * 1000 + 123);
  const days = 719_162 + Math.round((Date.UTC(2026, 11, 23) - Date.UTC(1970, 0, 1)) / 86_400_000);

  const dateRow = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "d", type: [0x28] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    3, ...day,
    4, 7, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(dateRow.rows[0]?.d, "2026-12-23");
  assert.equal(dateRow.rows[0]?.n, 7);

  const dateNull = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "d", type: [0x28] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    0,
    4, 9, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(dateNull.rows[0]?.d, null);
  assert.equal(dateNull.rows[0]?.n, 9);

  const stamped = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "stamped", type: [0x2a, 3] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    7,
    time & 0xff, (time >> 8) & 0xff, (time >> 16) & 0xff, (time >> 24) & 0xff,
    days & 0xff, (days >> 8) & 0xff, (days >> 16) & 0xff,
    4, 11, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(stamped.rows[0]?.stamped, "2026-12-23T16:41:48.123");
  assert.equal(stamped.rows[0]?.n, 11);

  const stampedNull = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "stamped", type: [0x2a, 3] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    0,
    4, 13, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(stampedNull.rows[0]?.stamped, null);
  assert.equal(stampedNull.rows[0]?.n, 13);
});

test("TIME, DATETIMEOFFSET and DATETIMN decode with a following column, including NULL", () => {
  const time = ((16 * 3600 + 41 * 60 + 48) * 1000 + 123);
  const days = 719_162 + Math.round((Date.UTC(2026, 11, 23) - Date.UTC(1970, 0, 1)) / 86_400_000);
  const datetimeDays = Math.round((Date.UTC(2026, 11, 23) - Date.UTC(1900, 0, 1)) / 86_400_000);
  const ticks = Math.round(((16 * 3600 + 41 * 60 + 48) * 1000 + 123) * 0.3);

  const timeRow = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "t", type: [0x29, 3] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    4, time & 0xff, (time >> 8) & 0xff, (time >> 16) & 0xff, (time >> 24) & 0xff,
    4, 7, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(timeRow.rows[0]?.t, "16:41:48.123");
  assert.equal(timeRow.rows[0]?.n, 7);

  const timeNull = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "t", type: [0x29, 3] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    0,
    4, 9, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(timeNull.rows[0]?.t, null);
  assert.equal(timeNull.rows[0]?.n, 9);

  const offsetRow = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "dto", type: [0x2b, 3] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    9,
    time & 0xff, (time >> 8) & 0xff, (time >> 16) & 0xff, (time >> 24) & 0xff,
    days & 0xff, (days >> 8) & 0xff, (days >> 16) & 0xff,
    0, 0,
    4, 11, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(offsetRow.rows[0]?.dto, "2026-12-23T16:41:48.123+00:00");
  assert.equal(offsetRow.rows[0]?.n, 11);

  const offsetNull = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "dto", type: [0x2b, 3] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    0,
    4, 13, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(offsetNull.rows[0]?.dto, null);
  assert.equal(offsetNull.rows[0]?.n, 13);

  const datetime = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "dt", type: [0x6f, 8] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    8,
    datetimeDays & 0xff, (datetimeDays >> 8) & 0xff, (datetimeDays >> 16) & 0xff, (datetimeDays >> 24) & 0xff,
    ticks & 0xff, (ticks >> 8) & 0xff, (ticks >> 16) & 0xff, (ticks >> 24) & 0xff,
    4, 15, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(String(datetime.rows[0]?.dt).startsWith("2026-12-23T16:41:48"), true, String(datetime.rows[0]?.dt));
  assert.equal(datetime.rows[0]?.n, 15);

  const datetimeNull = parseTokens(Uint8Array.from([
    ...twoColMeta({ name: "dt", type: [0x6f, 8] }, { name: "n", type: [0x26, 4] }),
    0xd1,
    0,
    4, 17, 0, 0, 0,
    ...done(),
  ]));
  assert.equal(datetimeNull.rows[0]?.dt, null);
  assert.equal(datetimeNull.rows[0]?.n, 17);
});

test("SQL batch ALL_HEADERS carries the live transaction descriptor", () => {
  const descriptor = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
  const batch = buildSqlBatch("SELECT 1", descriptor);
  assert.deepEqual([...batch.subarray(10, 18)], [1, 2, 3, 4, 5, 6, 7, 8]);
});
