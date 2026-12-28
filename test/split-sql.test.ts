import assert from "node:assert/strict";
import test from "node:test";
import { splitSqlStatements, stripConcurrently } from "../src/guard/ddl/split-sql.ts";

test("splitSqlStatements keeps dollar quotes, BEGIN/END bodies and quoted semicolons", () => {
  const sql = `
CREATE FUNCTION refund_note() RETURNS text LANGUAGE plpgsql AS $$
BEGIN
  RETURN 'a;b';
END;
$$;
CREATE TRIGGER t BEFORE INSERT ON refunds FOR EACH ROW BEGIN SELECT 1; END;
DROP INDEX idx_r;
`;
  const statements = splitSqlStatements(sql);
  assert.equal(statements.length, 3);
  assert.match(statements[0], /\$\$/);
  assert.match(statements[0], /RETURN 'a;b'/);
  assert.match(statements[1], /BEGIN SELECT 1; END/);
  assert.equal(statements[2], "DROP INDEX idx_r");
});

test("stripConcurrently removes CONCURRENTLY for transactional task undo", () => {
  assert.equal(stripConcurrently("CREATE INDEX CONCURRENTLY idx_r ON refunds (id)"), "CREATE INDEX idx_r ON refunds (id)");
  assert.equal(stripConcurrently("DROP INDEX CONCURRENTLY idx_r"), "DROP INDEX idx_r");
});
