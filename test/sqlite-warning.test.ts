import assert from "node:assert/strict";
import test from "node:test";
import { loadNodeSqlite } from "../src/sqlite-load.ts";

test("node:sqlite loads without emitting the SQLite ExperimentalWarning", () => {
  const seen: string[] = [];
  const onWarning = (warning: Error) => {
    seen.push(`${warning.name} ${warning.message}`);
  };
  process.on("warning", onWarning);
  try {
    const sqlite = loadNodeSqlite();
    assert.equal(typeof sqlite.DatabaseSync, "function");
  } finally {
    process.off("warning", onWarning);
  }
  assert.equal(seen.some((line) => /ExperimentalWarning/i.test(line) && /sqlite/i.test(line)), false, seen.join("\n"));
});
