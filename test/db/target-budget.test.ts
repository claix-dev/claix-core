import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import {
  closeAllTargets,
  commitFailure,
  DbError,
  noteCommit,
  type Target,
  withSqliteReader,
  withWriteBudget,
} from "../../src/db/target.ts";

const never = () => new Promise<never>(() => {});

test("M4: a write budget that expires before COMMIT reports write_timeout and closes the connection", async () => {
  let aborted = false;
  const gate = { sent: false };
  await assert.rejects(
    withWriteBudget(gate, () => { aborted = true; }, never(), 30),
    (error: unknown) => error instanceof DbError && error.code === "write_timeout",
  );
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(aborted, true);
});

test("M4: once COMMIT was sent, a timeout or lost connection is outcome_unknown, never a failure", async () => {
  const gate = { sent: false };
  noteCommit(gate, "update t set note = 1");
  assert.equal(gate.sent, false);
  noteCommit(gate, "COMMIT");
  assert.equal(gate.sent, true);
  await assert.rejects(
    withWriteBudget(gate, () => {}, never(), 30),
    (error: unknown) => error instanceof DbError && error.code === "outcome_unknown",
  );
  const lost = Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
  assert.equal((commitFailure(gate, lost) as DbError).code, "outcome_unknown");
  // Before COMMIT, or with an answer from the server, the error stays what it was.
  assert.equal(commitFailure({ sent: false }, lost), lost);
  const answered = Object.assign(new Error("serialization failure"), { code: "40001" });
  assert.equal(commitFailure(gate, answered), answered);
});

test("L4: closeAllTargets closes sessions still open at shutdown", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-close-"));
  const file = path.join(dir, "app.sqlite");
  const db = new DatabaseSync(file);
  db.exec("create table t (id integer primary key)");
  db.close();
  const target = { settings: { engine: "sqlite", path: file, database: "main", schema: "main" }, policy: { allowPrivate: true, allowMetadata: true } } as Target;
  const running = withSqliteReader(target, { statementMs: 20_000, budgetMs: 20_000 }, (conn) =>
    conn.query("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) AS n FROM c"));
  const started = Date.now();
  const outcome = running.then(() => "finished", () => "closed");
  // Shutdown may arrive while the reader process is still starting.
  await new Promise((resolve) => setTimeout(resolve, 50));
  await closeAllTargets({ drainMs: 50 });
  assert.equal(await outcome, "closed");
  assert.ok(Date.now() - started < 12_000, "closed long before the 20 second statement budget");
});
