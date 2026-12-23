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
    "DELETE FROM items WHERE id = @p1",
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
  assert.deepEqual(artifact.probes?.rows[0]?.key, ["0020000000000001"]);
  assert.deepEqual(artifact.probes?.rows[0]?.displayKey, ["9007199254740993"]);
});

test("sqlserver identity restore switches IDENTITY_INSERT on in the same sp_executesql batch as the INSERT (M10)", async () => {
  const catalog = {
    signature: sig,
    doc: JSON.stringify({
      schema: "dbo",
      name: "items",
      columns: [
        { name: "id", base: "bigint", nullable: false, pk: 1, computed: false, identity: false, width: 8, padded: true },
        { name: "seq", base: "int", nullable: false, pk: 0, computed: false, identity: true, width: 4, padded: true, seed: "1", increment_value: "1" },
      ],
    }),
  };
  const rows: Obj[] = [{
    row_total: 1,
    byte_total: 100,
    invalid: 0,
    occupied: 0,
    lossy: 0,
    ...frame("o_0", "0000000000000007", utf16("7")),
    ...frame("o_1", "00000005", utf16("5")),
  }];
  let reads = 0;
  const session = {
    rollbackRead: async () => {
      reads += 1;
      if (reads === 1 || reads === 3) return [catalog];
      if (reads === 2) return rows;
      throw new Error("unexpected read");
    },
  };
  const dml: Dml = { kind: "dml", operation: "delete", refs: [], conflictUpdate: false, replace: false, target: { schema: "dbo", name: "items" }, plan: null };
  const artifact = await prepareSqlServerRollback(session, dml, "DELETE FROM dbo.items WHERE id = 7", [], table, 3, "ss-dec-2", "2026-12-12T00:00:00Z");
  const batches = [...artifact.sql.matchAll(/EXEC sys\.sp_executesql N'((?:[^']|'')*)'/g)].map((m) => m[1].replaceAll("''", "'"));
  const write = batches.find((batch) => /INSERT INTO/.test(batch));
  assert.ok(write, artifact.sql);
  const on = write.indexOf("SET IDENTITY_INSERT [dbo].[items] ON;");
  const insert = write.indexOf("INSERT INTO");
  const off = write.indexOf("SET IDENTITY_INSERT [dbo].[items] OFF;");
  assert.ok(on >= 0 && on < insert && insert < off, write);
  assert.equal(batches.filter((batch) => /IDENTITY_INSERT/.test(batch)).length, 1);
  assert.doesNotMatch(artifact.sql, /claix_identity_enabled/);
});

test("sqlserver verify compares keys by exact byte length (M15)", async () => {
  const { verifyRollbackPlan } = await import("../../src/guard/rollback/verify.ts");
  const seen: string[] = [];
  const session = {
    catalog: async () => [],
    rollbackRead: async (sql: string) => {
      seen.push(sql);
      return [{ c_0: "0x0100", c_1: "0x61" }];
    },
  } as never;
  const plan = { dialect: "sqlserver", schema: "dbo", table: "t", columns: ["k", "v"], pk: ["k"], rows: [{ key: ["0100"], before: ["0100", "62"], after: ["0100", "61"] }] } as const;
  const result = await verifyRollbackPlan(session, structuredClone(plan) as never);
  assert.equal(result.status, "ready_to_revert");
  assert.match(seen[0], /CONVERT\(varbinary\(max\), \[k\]\) = CONVERT\(varbinary\(max\), 0x0100\) AND DATALENGTH\(CONVERT\(varbinary\(max\), \[k\]\)\) = 2/);
  await assert.rejects(verifyRollbackPlan(session, { ...structuredClone(plan), rows: [{ key: ["01); DROP"], before: null, after: null }] } as never));
});

test("sqlserver drift reports the readable primary key, not the captured hex image", async () => {
  const { verifyRollbackPlan } = await import("../../src/guard/rollback/verify.ts");
  const session = {
    catalog: async () => [],
    rollbackRead: async () => [{ c_0: "0x00000002", c_1: "0x39" }],
  } as never;
  const plan = {
    dialect: "sqlserver",
    schema: "dbo",
    table: "orders",
    columns: ["id", "amount"],
    pk: ["id"],
    pkTypes: ["int"],
    rows: [{ key: ["00000002"], displayKey: ["2"], before: ["00000002", "34"], after: ["00000002", "38"] }],
  };
  const result = await verifyRollbackPlan(session, plan as never);
  assert.equal(result.status, "drifted");
  assert.deepEqual(result.drifted, [["2"]]);
});
