import assert from "node:assert/strict";
import test from "node:test";
import type { Analysis, LiveTable } from "../../src/guard/types.ts";
import { prepareSqlServerRollback } from "../../src/guard/rollback/sqlserver.ts";

type Obj = Record<string, unknown>;
type Dml = Extract<Analysis, { kind: "dml" }>;

const sig = "ABCDEF12".repeat(8);
const table: LiveTable = { schema: "dbo", name: "items", kind: "table", columns: [] };
const utf16 = (text: string) =>
  text.split("").map((c) => {
    const n = c.charCodeAt(0);
    return (n & 255).toString(16).padStart(2, "0") + (n >>> 8).toString(16).padStart(2, "0");
  }).join("");

const frame = (field: string, raw: string | null, carrier = raw) => ({
  [`b_${field}`]: raw === null ? null : `0x${raw}`,
  [`v_${field}`]: carrier === null ? null : `0x${carrier}`,
});

test("sqlserver delete rollback emits a verifiable inverse from mocked reads", async () => {
  const catalog = {
    signature: sig,
    doc: JSON.stringify({
      schema: "dbo",
      name: "items",
      columns: [{
        name: "id",
        base: "bigint",
        nullable: false,
        pk: 1,
        computed: false,
        identity: false,
        width: 8,
        padded: true,
      }, {
        name: "note",
        base: "nvarchar",
        nullable: true,
        pk: 0,
        computed: false,
        identity: false,
        width: 80,
        padded: true,
        collation: "Latin1_General_100_BIN2",
      }],
    }),
  };
  const rows: Obj[] = [{
    row_total: 1,
    byte_total: 200,
    invalid: 0,
    occupied: 0,
    lossy: 0,
    ...frame("o_0", "0020000000000001", utf16("9007199254740993")),
    ...frame("o_1", utf16("hello")),
  }];
  let reads = 0;
  const session = {
    rollbackRead: async (_sql: string, _args: unknown[]) => {
      reads += 1;
      if (reads === 1 || reads === 3) return [catalog];
      if (reads === 2) return rows;
      throw new Error("unexpected read");
    },
  };
  const dml: Dml = {
    kind: "dml",
    operation: "delete",
    refs: [],
    conflictUpdate: false,
    replace: false,
    target: { schema: "dbo", name: "items" },
    plan: null,
  };
  const artifact = await prepareSqlServerRollback(
    session,
    dml,
    "DELETE FROM dbo.items WHERE id = ?",
    ["9007199254740993"],
    table,
    3,
    "ss-dec-1",
    "2026-12-12T00:00:00Z",
  );
  assert.equal(artifact.scope, "rows");
  assert.equal(artifact.rowCount, 1);
  assert.match(artifact.sql, /INSERT/i);
  assert.match(artifact.sql, /CLAIX|rollback/i);
  assert.equal(reads, 3);
});
