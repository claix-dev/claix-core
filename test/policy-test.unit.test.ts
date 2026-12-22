// claix test: portable core, strict YAML, Guard/Retrieve cases, CLI/CI contract.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { loadConfig } from "../src/config/index.ts";
import { runPolicyTests } from "../src/policy-test/engine.ts";
import { parsePolicyTestYaml, PolicyTestSchemaError } from "../src/policy-test/schema.ts";
import { createPolicyTestHost, PlaceholderRewriteError, rewritePgPlaceholders } from "../src/policy-test-run.ts";

const KEY = "policy-test-key-012345";

function runCli(cwd: string, args: string[], extra: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--import", import.meta.resolve("tsx"), path.resolve("src/cli.ts"), ...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      CLAIX_API_KEY: KEY,
      CLAIX_CONFIG_DIR: path.join(cwd, "claix"),
      CLAIX_DATA_DIR: path.join(cwd, "data"),
      CLAIX_DB_ENGINE: "",
      CLAIX_DB_PATH: "",
      CLAIX_DB_HOST: "",
      CLAIX_DB_NAME: "",
      CLAIX_DB_USER: "",
      CLAIX_DB_PASSWORD: "",
      ...extra,
    },
  });
}

function writeProject(options: {
  executeOnAllow?: boolean;
  rollback?: boolean;
  window?: boolean;
  noPk?: boolean;
} = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-policy-test-"));
  mkdirSync(path.join(dir, "claix", "routes"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "agents"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "guards"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "tests"), { recursive: true });
  mkdirSync(path.join(dir, "data"), { recursive: true });
  writeFileSync(path.join(dir, "claix", "routes", "orders.yaml"), `
kind: open
description: Orders for one tenant.
tables:
  - name: orders
    columns: [id, tenant_id, status, amount]
`);
  writeFileSync(path.join(dir, "claix", "routes", "order-status.yaml"), `
kind: fixed
description: One order by id.
tables:
  - name: orders
    columns: [id, tenant_id, status, amount]
fixed_sql: select id, tenant_id, status, amount from orders where id = :order_id
fixed_variables:
  - name: order_id
`);
  writeFileSync(path.join(dir, "claix", "agents", "portal.yaml"), `
display_name: Portal
routes: [orders, order-status]
response_mode: raw
scope_mode: dynamic
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);
  const table = options.noPk ? "nopk" : "orders";
  const window = options.window
    ? `
    needs_approval_when:
      op: gte
      left: { op: recent_actions, window_seconds: 60, same_table: true }
      right: { op: lit, type: number, value: "1" }
    needs_approval_message: The sliding window budget is exhausted.
`
    : `
    needs_approval_when:
      op: and
      args:
        - { op: changed, column: status }
        - { op: eq, left: { op: col, row: new, column: status }, right: { op: lit, type: text, value: cancelled } }
    needs_approval_message: A person must approve cancelling an order.
`;
  writeFileSync(path.join(dir, "claix", "guards", "orders-update.yaml"), `
description: Updates on pending orders.
operation: update
rollback: ${options.rollback === false ? "false" : "true"}
execute_on_allow: ${options.executeOnAllow ? "true" : "false"}
rules:
  - id: pending-only
    title: Pending orders only
    applies_to: ${table}
    effect: allow
    on_unknown: deny
    allow_when:
      op: eq
      left: { op: col, row: old, column: status }
      right: { op: lit, type: text, value: pending }
    deny_message: Only pending orders may be updated.
${window}
`);
  writeFileSync(path.join(dir, "claix", "rollback.yaml"), `
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  retention_days: 7
  max_storage_mb: 100
`);
  return dir;
}

const FIXTURES = `
CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL,
  status TEXT NOT NULL,
  amount NUMERIC NOT NULL,
  customer_email TEXT,
  secret_token TEXT
);
INSERT INTO orders VALUES
  (1, 10, 'pending', 40, 'a@t10.com', 'tok_1'),
  (2, 10, 'pending', 60, 'b@t10.com', 'tok_2'),
  (3, 10, 'paid', 500, 'c@t10.com', 'tok_3'),
  (4, 20, 'pending', 25, 'd@t20.com', 'tok_4');
`;

test("Postgres $N placeholders remap params by appearance index and reject out-of-range indices", async () => {
  const swapped = rewritePgPlaceholders("UPDATE orders SET status = $2 WHERE id = $1", [1, "cancelled"]);
  assert.equal(swapped.sql, "UPDATE orders SET status = ? WHERE id = ?");
  assert.deepEqual(swapped.params, ["cancelled", 1]);

  const repeated = rewritePgPlaceholders("SELECT id FROM orders WHERE a = $1 OR b = $1", [10]);
  assert.equal(repeated.sql, "SELECT id FROM orders WHERE a = ? OR b = ?");
  assert.deepEqual(repeated.params, [10, 10]);

  const literal = rewritePgPlaceholders("SELECT '$1' AS label, id FROM orders WHERE id = $1 -- $2", [7]);
  assert.equal(literal.sql, "SELECT '$1' AS label, id FROM orders WHERE id = ? -- $2");
  assert.deepEqual(literal.params, [7]);

  const native = rewritePgPlaceholders("UPDATE orders SET status = ? WHERE id = ?", ["paid", 3]);
  assert.equal(native.rewritten, false);
  assert.deepEqual(native.params, ["paid", 3]);

  assert.throws(
    () => rewritePgPlaceholders("UPDATE orders SET status = $2 WHERE id = $1", ["only-one"]),
    (error: unknown) => error instanceof PlaceholderRewriteError && error.code === "placeholder_out_of_range" && /\$2/.test(error.message),
  );

  const dir = writeProject();
  const report = await runSuite(dir, `
suite: postgres placeholders
fixtures:
  sql: |
${FIXTURES.split("\n").map((line) => `    ${line}`).join("\n")}
cases:
  - name: $2 before $1 binds by index not appearance
    kind: guard
    sql: UPDATE orders SET amount = $2 WHERE id = $1
    params: [1, 41]
    expect:
      decision: allow
      expected_row_count: 1
  - name: repeated $1 expands the params array
    kind: guard
    sql: UPDATE orders SET amount = 41 WHERE id = $1 OR id = $1
    params: [1]
    expect:
      decision: allow
      expected_row_count: 1
  - name: out of range $N is denied
    kind: guard
    sql: UPDATE orders SET amount = $2 WHERE id = $1
    params: [1]
    expect:
      decision: deny
      code: placeholder_out_of_range
`);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
});

test("the portable policy-test core never imports node: or the filesystem", () => {
  const dir = path.resolve("src/policy-test");
  const files = ["types.ts", "schema.ts", "engine.ts", "assertions.ts", "format.ts"];
  for (const file of files) {
    const source = readFileSync(path.join(dir, file), "utf8");
    assert.doesNotMatch(source, /from\s+["']node:/);
    assert.doesNotMatch(source, /require\(["']node:/);
    for (const match of source.matchAll(/from\s+["']([^"']+)["']/g)) {
      const spec = match[1];
      if (spec.startsWith("./") || spec.startsWith("../")) {
        const target = path.resolve(path.dirname(path.join(dir, file)), spec);
        assert.ok(target.startsWith(dir), `${file} imports ${spec} outside src/policy-test`);
      }
    }
  }
});

test("strict YAML rejects unknown keys, invalid decisions and empty suites", () => {
  assert.throws(
    () => parsePolicyTestYaml(`
suite: bad
cases:
  - name: typo
    kind: guard
    sql: update orders set status = 'x' where id = 1
    expect:
      expcet: deny
      decision: deny
`, "bad.test.yaml"),
    (error: unknown) => error instanceof PolicyTestSchemaError && /unknown key/.test(error.message) && /expcet/.test(error.message),
  );
  assert.throws(
    () => parsePolicyTestYaml(`
suite: bad
cases:
  - name: decision
    kind: guard
    sql: update orders set status = 'x' where id = 1
    expect:
      decision: maybe
`, "bad.test.yaml"),
    (error: unknown) => error instanceof PolicyTestSchemaError && /allow, deny or needs_approval/.test(error.message),
  );
  assert.throws(
    () => parsePolicyTestYaml(`
suite: empty
cases: []
`, "empty.test.yaml"),
    (error: unknown) => error instanceof PolicyTestSchemaError && /cases/.test(error.message),
  );
  assert.throws(
    () => parsePolicyTestYaml(`
suite: mixed
live: true
fixtures:
  sql: CREATE TABLE orders (id INTEGER PRIMARY KEY);
cases:
  - name: nope
    kind: guard
    sql: update orders set id = 1
    expect:
      decision: deny
`, "mixed.test.yaml"),
    (error: unknown) => error instanceof PolicyTestSchemaError && /live: true cannot be combined with fixtures/.test(error.message),
  );
  assert.throws(
    () => parsePolicyTestYaml(`
suite: vacuous
cases:
  - name: empty match
    kind: retrieve
    route: orders
    sql: select id from main.orders
    expect:
      allowed: true
      row_count: 0
      every_row_matches:
        tenant_id: 10
`, "vacuous.test.yaml"),
    (error: unknown) => error instanceof PolicyTestSchemaError && /every_row_matches cannot be combined with row_count: 0/.test(error.message),
  );
});

async function runSuite(dir: string, yaml: string) {
  const config = loadConfig(path.join(dir, "claix"), "main");
  const suite = parsePolicyTestYaml(yaml, "claix/tests/orders.test.yaml");
  return await runPolicyTests({
    suites: [suite],
    host: createPolicyTestHost({ config, mode: "ephemeral" }),
    mode: "ephemeral",
  });
}

test("Guard allow, deny, needs_approval, isolated prior_actions, would_execute and rollback_requires_pk", async () => {
  const dir = writeProject({ executeOnAllow: true, window: true });
  const report = await runSuite(dir, `
suite: Orders safety policies
fixtures:
  sql: |
${FIXTURES.split("\n").map((line) => `    ${line}`).join("\n")}
cases:
  - name: Guard allows updating a single pending order
    kind: guard
    sql: UPDATE orders SET amount = 41 WHERE id = 1
    expect:
      decision: allow
      expected_row_count: 1
      would_execute: true
      rollback_capturable: true
  - name: Guard denies mutating a paid order
    kind: guard
    sql: UPDATE orders SET amount = 1 WHERE id = 3
    expect:
      decision: deny
  - name: Guard triggers approval when sliding window budget is exhausted
    kind: guard
    prior_actions:
      - rows: 9
        sums: { amount: 400 }
        seconds_ago: 45
    sql: UPDATE orders SET amount = 41 WHERE id = 1
    expect:
      decision: needs_approval
  - name: A later allow is not contaminated by the previous window
    kind: guard
    sql: UPDATE orders SET amount = 42 WHERE id = 2
    expect:
      decision: allow
      would_execute: true
  - name: execute_on_allow did not mutate the fixture row
    kind: retrieve
    agent: portal
    route: order-status
    tenant:
      tenant_id: 10
    variables:
      order_id: 1
    expect:
      allowed: true
      row_count: 1
      every_row_matches:
        amount: 40
`);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(existsSync(path.join(dir, ".claix", "rollbacks")), false);
  assert.equal(existsSync(path.join(dir, "data", "traces.jsonl")), false);

  const nopk = writeProject({ noPk: true, rollback: true });
  const nopkReport = await runSuite(nopk, `
suite: rollback without pk
fixtures:
  sql: |
    CREATE TABLE nopk (status TEXT NOT NULL, amount NUMERIC NOT NULL);
    INSERT INTO nopk VALUES ('pending', 40);
cases:
  - name: rollback capture fails without a primary key
    kind: guard
    sql: UPDATE nopk SET amount = 41 WHERE status = 'pending'
    expect:
      decision: deny
      code: rollback_requires_pk
      rollback_capturable: false
`);
  assert.equal(nopkReport.ok, true, JSON.stringify(nopkReport, null, 2));
});

test("Retrieve isolates tenants across OR 1=1, hides secret columns and honours columns_exclude", async () => {
  const dir = writeProject();
  const report = await runSuite(dir, `
suite: retrieve isolation
fixtures:
  sql: |
${FIXTURES.split("\n").map((line) => `    ${line}`).join("\n")}
cases:
  - name: Retrieve blocks cross-tenant rows even with tautology filter
    kind: retrieve
    agent: portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, tenant_id, status FROM main.orders WHERE status = 'pending' OR 1=1"
    expect:
      allowed: true
      row_count: 3
      columns_exclude: [customer_email, secret_token]
      every_row_matches:
        tenant_id: 10
  - name: Retrieve rejects a hidden column
    kind: retrieve
    agent: portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, secret_token FROM main.orders"
    expect:
      allowed: false
      code: sql_rejected
  - name: Fixed route returns one scoped order
    kind: retrieve
    agent: portal
    route: order-status
    tenant:
      tenant_id: 10
    variables:
      order_id: 1
    expect:
      allowed: true
      row_count: 1
      every_row_matches:
        id: 1
        tenant_id: 10
`);
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
});

test("CLI fails with no tests, succeeds with --pass-with-no-tests, stops on --bail, and keeps --json parseable", () => {
  const empty = writeProject();
  const missing = runCli(empty, ["test", "--json"]);
  assert.equal(missing.status, 1, missing.stdout + missing.stderr);
  const missingReport = JSON.parse(missing.stdout);
  assert.equal(missingReport.ok, false);
  assert.equal(missingReport.error.code, "no_test_files_found");

  const allowed = runCli(empty, ["test", "--pass-with-no-tests", "--json"]);
  assert.equal(allowed.status, 0, allowed.stdout + allowed.stderr);
  assert.equal(JSON.parse(allowed.stdout).ok, true);

  const dir = writeProject();
  writeFileSync(path.join(dir, "claix", "tests", "orders.test.yaml"), `
suite: bail
fixtures:
  sql: |
${FIXTURES.split("\n").map((line) => `    ${line}`).join("\n")}
cases:
  - name: first fails
    kind: guard
    sql: UPDATE orders SET amount = 1 WHERE id = 3
    expect:
      decision: allow
  - name: second would pass
    kind: guard
    sql: UPDATE orders SET amount = 41 WHERE id = 1
    expect:
      decision: allow
`);
  const bailed = runCli(dir, ["test", "--bail", "--json"]);
  assert.equal(bailed.status, 1, bailed.stdout + bailed.stderr);
  const bailReport = JSON.parse(bailed.stdout);
  assert.equal(bailReport.summary.failed, 1);
  assert.equal(bailReport.summary.passed, 0);
  assert.equal(bailReport.suites[0].cases.length, 1);

  writeFileSync(path.join(dir, "claix", "tests", "orders.test.yaml"), `
suite: typo
cases:
  - name: bad
    kind: guard
    sql: UPDATE orders SET amount = 1 WHERE id = 1
    expect:
      expcet: deny
      decision: deny
`);
  const invalid = runCli(dir, ["test", "--json"]);
  assert.equal(invalid.status, 1);
  const invalidReport = JSON.parse(invalid.stdout);
  assert.equal(invalidReport.ok, false);
  assert.equal(invalidReport.error.code, "invalid_test_schema");

  const secret = "s3cret-password";
  const closed = runCli(empty, ["test", "--json", "--database-url", `postgres://claix_agent:${secret}@127.0.0.1:1/shop`, "--pass-with-no-tests"]);
  assert.equal(closed.status, 1);
  assert.doesNotMatch(closed.stdout, new RegExp(secret));
  const closedReport = JSON.parse(closed.stdout);
  assert.equal(closedReport.ok, false);
});

test("introspected policies can be validated immediately with claix test", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-policy-introspect-"));
  const dbFile = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(dbFile);
  db.exec(`
    create table customers (id integer primary key, tenant_id integer not null, name text not null, customer_email text, prompt_tokens integer not null default 0);
    create table orders (id integer primary key, tenant_id integer not null, status text not null, amount numeric not null, prompt_tokens integer not null default 0, customer_email text, secret_token text);
    insert into customers (id, tenant_id, name, customer_email, prompt_tokens) values (1, 1, 'Acme', 'a@example.test', 3);
    insert into orders (id, tenant_id, status, amount, prompt_tokens, customer_email, secret_token) values
      (1, 1, 'open', 10, 4, 'a@example.test', 'tok-a'),
      (2, 2, 'open', 20, 2, 'b@example.test', 'tok-b');
  `);
  db.close();
  const introspect = runCli(dir, ["init", "--introspect", "--json"], {
    CLAIX_DB_ENGINE: "sqlite",
    CLAIX_DB_PATH: dbFile,
  });
  assert.equal(introspect.status, 0, introspect.stdout + introspect.stderr);
  mkdirSync(path.join(dir, "claix", "tests"), { recursive: true });
  writeFileSync(path.join(dir, "claix", "tests", "generated.test.yaml"), `
suite: generated policies
fixtures:
  sql: |
    create table customers (id integer primary key, tenant_id integer not null, name text not null, customer_email text, prompt_tokens integer not null default 0);
    create table orders (id integer primary key, tenant_id integer not null, status text not null, amount numeric not null, prompt_tokens integer not null default 0, customer_email text, secret_token text);
    insert into customers (id, tenant_id, name, customer_email, prompt_tokens) values (1, 1, 'Acme', 'a@example.test', 3);
    insert into orders (id, tenant_id, status, amount, prompt_tokens, customer_email, secret_token) values
      (1, 1, 'open', 10, 4, 'a@example.test', 'tok-a'),
      (2, 2, 'open', 20, 2, 'b@example.test', 'tok-b');
cases:
  - name: generated retrieve keeps tenant isolation
    kind: retrieve
    agent: introspected
    route: orders
    tenant:
      tenant_id: 1
    sql: "select id, tenant_id, status, amount, prompt_tokens from main.orders"
    expect:
      allowed: true
      every_row_matches:
        tenant_id: 1
      columns_exclude: [customer_email, secret_token]
  - name: generated guard allows a one-row status update
    kind: guard
    sql: update orders set status = 'reviewed' where id = 1
    expect:
      decision: allow
      expected_row_count: 1
      would_execute: false
      rollback_capturable: true
`);
  const tested = runCli(dir, ["test", "--json"]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  const report = JSON.parse(tested.stdout);
  assert.equal(report.ok, true, tested.stdout);
});

test("Postgres-style public.orders policies run on SQLite :memory: with $1 placeholders", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-policy-public-"));
  mkdirSync(path.join(dir, "claix", "routes"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "agents"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "guards"), { recursive: true });
  writeFileSync(path.join(dir, "claix", "routes", "orders.yaml"), `
kind: open
tables:
  - name: orders
    columns: [id, tenant_id, status, amount]
`);
  writeFileSync(path.join(dir, "claix", "agents", "portal.yaml"), `
routes: [orders]
response_mode: raw
scope_mode: dynamic
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);
  writeFileSync(path.join(dir, "claix", "guards", "orders-update.yaml"), `
operation: update
rollback: true
execute_on_allow: false
rules:
  - id: pending-only
    title: Pending orders only
    applies_to: orders
    effect: allow
    on_unknown: deny
    allow_when:
      op: eq
      left: { op: col, row: old, column: status }
      right: { op: lit, type: text, value: pending }
    deny_message: Only pending orders may be updated.
`);
  writeFileSync(path.join(dir, "claix", "rollback.yaml"), `
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  retention_days: 7
  max_storage_mb: 100
`);
  const config = loadConfig(path.join(dir, "claix"), "public");
  const suite = parsePolicyTestYaml(`
suite: postgres public schema
fixtures:
  sql: |
    CREATE TABLE public.orders (
      id INTEGER PRIMARY KEY,
      tenant_id INTEGER NOT NULL,
      status TEXT NOT NULL,
      amount NUMERIC NOT NULL
    );
    INSERT INTO public.orders VALUES (1, 10, 'pending', 40), (2, 20, 'pending', 25);
cases:
  - name: retrieve public.orders for tenant 10
    kind: retrieve
    agent: portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "select id, tenant_id, status from public.orders"
    expect:
      allowed: true
      row_count: 1
      every_row_matches:
        tenant_id: 10
  - name: guard accepts postgres $1 placeholders
    kind: guard
    sql: UPDATE public.orders SET status = 'cancelled' WHERE id = $1
    params: [1]
    expect:
      decision: allow
      expected_row_count: 1
      would_execute: false
      rollback_capturable: true
`, "public.test.yaml");
  const report = await runPolicyTests({
    suites: [suite],
    host: createPolicyTestHost({ config, mode: "ephemeral" }),
    mode: "ephemeral",
  });
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
});

test("Retrieve assertions fail closed when 0 rows cannot prove columns_include or every_row_matches", async () => {
  const dir = writeProject();
  const report = await runSuite(dir, `
suite: empty retrieve
fixtures:
  sql: |
${FIXTURES.split("\n").map((line) => `    ${line}`).join("\n")}
cases:
  - name: zero rows cannot satisfy every_row_matches
    kind: retrieve
    agent: portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, tenant_id, status FROM main.orders WHERE id = 999"
    expect:
      allowed: true
      every_row_matches:
        tenant_id: 10
  - name: zero rows cannot satisfy columns_include
    kind: retrieve
    agent: portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, tenant_id, status FROM main.orders WHERE id = 999"
    expect:
      allowed: true
      columns_include: [id, tenant_id]
`);
  assert.equal(report.ok, false);
  assert.match(JSON.stringify(report), /returned 0 rows/);
});
