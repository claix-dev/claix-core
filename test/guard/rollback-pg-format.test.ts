import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { analyzePg } from "../../src/guard/pg.ts";
import { prepareRollback } from "../../src/guard/rollback/prepare.ts";
import { verifyRollbackPlan } from "../../src/guard/rollback/verify.ts";
import { pgSession, type Session } from "../../src/guard/session.ts";
import { type Analysis, Denied } from "../../src/guard/types.ts";

type Row = Record<string, unknown>;
type Prepared = Awaited<ReturnType<typeof prepareRollback>>;

const db = new PGlite();
await db.exec(`
  create table fmt (id int primary key, at timestamptz not null, d date not null, span interval not null, amount numeric(10,2));
  insert into fmt values (1, '2024-03-10 06:30:00.123456+00', '2024-02-29', '1 year 2 mons 3 days 04:05:06.789', 12.30);
  create table nopk (note text);
  insert into nopk values ('a'), ('b');
  create table keyed (id int primary key, note text);
  insert into keyed values (1, 'x');
`);

const AGENT_SESSION = [
  "SET LOCAL TimeZone = 'America/New_York'",
  "SET LOCAL DateStyle = 'SQL, DMY'",
  "SET LOCAL IntervalStyle = 'postgres_verbose'",
];

async function inTx<T>(work: (session: Session, seen: string[]) => Promise<T>, setup: string[] = AGENT_SESSION): Promise<T> {
  return await db.transaction(async (tx) => {
    for (const statement of setup) await tx.exec(statement);
    const seen: string[] = [];
    const session = pgSession(async (sql, params) => {
      seen.push(sql);
      return (await tx.query(sql, params.map((value) => value === undefined ? null : value))).rows as Row[];
    });
    return await work(session, seen);
  });
}

async function prepare(sql: string, options: { allowLossy?: boolean; setup?: string[] } = {}): Promise<Prepared> {
  const analysis = await analyzePg(sql, []) as Extract<Analysis, { kind: "dml" | "structural" }>;
  if (analysis.kind === "structural") {
    // Structural capture opens its own transaction; PGlite cannot nest them.
    return await prepareRollback({
      dialect: "postgres",
      sql,
      params: [],
      analysis,
      decisionId: "pg-format-0001",
      maxRows: 50,
      retentionDays: 7,
      open: (work) => inTx(work, options.setup),
      allowLossy: options.allowLossy,
    });
  }
  return await inTx(async (session) => {
    const target = analysis.target;
    const [table] = await session.catalog([{ schema: target.schema ?? "public", name: target.name }], []);
    return await prepareRollback({
      dialect: "postgres",
      sql,
      params: [],
      analysis,
      decisionId: "pg-format-0001",
      maxRows: 50,
      retentionDays: 7,
      session,
      table,
      open: (work) => inTx(work),
      allowLossy: options.allowLossy,
    });
  }, options.setup);
}

const decode = (cell: string | null) => cell === null ? null : Buffer.from(cell, "hex").toString("utf8");
const snapshot = async () =>
  (await db.query<Row>("select id, at::text as at, d::text as d, span::text as span, amount::text as amount from fmt order by id")).rows;

test("capture pins the PostgreSQL output format and restores the session settings (L13)", async () => {
  await db.exec("SET IntervalStyle = 'iso_8601'; SET TimeZone = 'UTC'; SET DateStyle = 'ISO, YMD'");
  const original = await snapshot();
  const after = await inTx(async (session) => {
    const table = (await session.catalog([{ schema: "public", name: "fmt" }], []))[0];
    const sql = "delete from fmt where id = 1";
    const prepared = await prepareRollback({
      dialect: "postgres", sql, params: [], analysis: await analyzePg(sql, []) as Extract<Analysis, { kind: "dml" }>,
      decisionId: "pg-format-0002", maxRows: 50, retentionDays: 7, session, table, open: (work) => inTx(work),
    });
    const [settings] = (await session.rollbackRead!("SELECT current_setting('IntervalStyle') AS i, current_setting('TimeZone') AS z, current_setting('DateStyle') AS d", []));
    return { prepared, settings };
  });
  assert.deepEqual(after.settings, { i: "postgres_verbose", z: "America/New_York", d: "SQL, DMY" });
  assert.equal(after.prepared.status, "ready");
  if (after.prepared.status !== "ready") return;
  const before = after.prepared.artifact.probes!.rows[0].before!.map(decode);
  assert.deepEqual(before, ["1", "2024-03-10 06:30:00.123456+00", "2024-02-29", "P1Y2M3DT4H5M6.789S", "12.30"]);
  await db.exec("delete from fmt where id = 1");
  await db.exec(after.prepared.artifact.sql);
  assert.deepEqual(await snapshot(), original);
});

test("capture refuses IntervalStyle sql_standard (L13)", async () => {
  await assert.rejects(
    prepare("update fmt set amount = 2 where id = 1", { setup: ["SET LOCAL IntervalStyle = 'sql_standard'"] }),
    (error: unknown) => error instanceof Denied && error.code === "rollback_ambiguous_dml",
  );
});

test("verify reads under the capture format and uses a typed primary key predicate (M15)", async () => {
  const prepared = await prepare("update fmt set amount = 99 where id = 1");
  assert.equal(prepared.status, "ready");
  if (prepared.status !== "ready") return;
  const probes = prepared.artifact.probes!;
  assert.deepEqual(probes.pkTypes, ['pg_catalog."int4"']);
  await db.exec("update fmt set amount = 99 where id = 1");
  const { result, seen } = await inTx(async (session, seen) => ({ result: await verifyRollbackPlan(session, probes), seen }));
  assert.equal(result.status, "ready_to_revert");
  const select = seen.find((sql) => /FROM "public"\."fmt" WHERE/.test(sql));
  assert.match(select ?? "", /"id" = pg_catalog\.convert_from\(pg_catalog\.decode\(\$1, 'hex'\), 'UTF8'\)::pg_catalog\."int4" AND /);
  const tampered = { ...probes, pkTypes: ["int4); drop table fmt; --"] };
  const fallback = await inTx(async (session, seen) => ({ result: await verifyRollbackPlan(session, tampered), seen }));
  assert.equal(fallback.result.status, "ready_to_revert");
  assert.doesNotMatch(fallback.seen.join("\n"), /drop table/i);
  await db.exec("update fmt set amount = 12.30 where id = 1");
});

test("a lossy structural inverse is denied unless the guard sets allow_lossy (M8)", async () => {
  for (const sql of ["truncate table public.nopk"]) {
    await assert.rejects(
      prepare(sql),
      (error: unknown) => error instanceof Denied && error.code === "rollback_unsupported_ddl" && /allow_lossy/.test(error.reason),
      sql,
    );
    const allowed = await prepare(sql, { allowLossy: true });
    assert.equal(allowed.status, "ready", sql);
    if (allowed.status === "ready") assert.equal(allowed.artifact.scope, "schema_lossy", sql);
  }
  const rows = await prepare("truncate table public.keyed");
  assert.equal(rows.status === "ready" && rows.artifact.scope, "rows");
});
