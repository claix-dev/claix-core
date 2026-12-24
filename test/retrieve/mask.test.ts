// Deterministic PII masks: YAML fail-closed, SQL parity on SQLite, anti-oracle rewrite.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { ConfigError, loadConfig } from "../../src/config/index.ts";
import { doctorPolicies } from "../../src/doctor/policies.ts";
import { MASK_PRESETS, maskSql, type MaskPreset } from "../../src/retrieve/mask.ts";
import { applyMaskProjection, applyRowScope, compileScopeDocument } from "../../src/retrieve/scope-rewrite.ts";
import { emitRoute } from "../../src/introspect/emit-yaml.ts";
import { classifyTable } from "../../src/introspect/classify.ts";

const INPUTS: (string | null)[] = [
  "alice@example.com",
  "a@b.co",
  "no-at-sign",
  "@leading.com",
  "trailing@",
  "",
  "ñandú@dominio.es",
  "4111222233334444",
  "1234",
  "+34611223344",
  "12345",
  "cus_123456789",
  "short",
  null,
];

const EXPECTED: Record<MaskPreset, (string | null)[]> = {
  redact: INPUTS.map((value) => value == null ? null : "[REDACTED]"),
  email: [
    "a***@example.com",
    "a***@b.co",
    "[REDACTED]",
    "[REDACTED]",
    "[REDACTED]",
    "[REDACTED]",
    "ñ***@dominio.es",
    "[REDACTED]",
    "[REDACTED]",
    "[REDACTED]",
    "[REDACTED]",
    "[REDACTED]",
    "[REDACTED]",
    null,
  ],
  last4: [
    "****.com",
    "****b.co",
    "****sign",
    "****.com",
    "****ing@",
    "****",
    "****o.es",
    "****4444",
    "****",
    "****3344",
    "****",
    "****6789",
    "****",
    null,
  ],
  phone: [
    "al***om",
    "***",
    "no***gn",
    "@l***om",
    "tr***g@",
    "***",
    "ña***es",
    "41***44",
    "***",
    "+3***44",
    "***",
    "cu***89",
    "***",
    null,
  ],
  prefix: [
    "alic***",
    "***",
    "no-a***",
    "@lea***",
    "trai***",
    "***",
    "ñand***",
    "4111***",
    "***",
    "+346***",
    "***",
    "cus_***",
    "***",
    null,
  ],
};

function configWith(routeYaml: string, agentYaml?: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-mask-cfg-"));
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  writeFileSync(path.join(dir, "routes", "orders.yaml"), routeYaml);
  if (agentYaml) {
    mkdirSync(path.join(dir, "agents"), { recursive: true });
    writeFileSync(path.join(dir, "agents", "portal.yaml"), agentYaml);
  }
  return dir;
}

function issuesOf(dir: string): string {
  try {
    loadConfig(dir, "main");
    return "";
  } catch (error) {
    assert.ok(error instanceof ConfigError);
    return error.issues.map((issue) => issue.message).join("\n");
  }
}

test("route YAML accepts table masks and column mask objects", () => {
  const dir = configWith(`
kind: open
tables:
  - name: orders
    columns:
      - id
      - name: customer_email
        mask: email
    masks:
      card_number: last4
`);
  const issues = issuesOf(dir + "");
  assert.match(issues, /card_number/);
  const ok = configWith(`
kind: open
tables:
  - name: orders
    columns: [id, customer_email, card_number]
    masks:
      customer_email: email
      card_number: last4
`);
  const config = loadConfig(ok, "main");
  assert.equal(config.routes[0].tables[0].columns.find((column) => column.name === "customer_email")?.mask, "email");
  assert.equal(config.routes[0].tables[0].columns.find((column) => column.name === "card_number")?.mask, "last4");
  assert.deepEqual(config.routes[0].tables[0].columns.map((column) => column.name), ["id", "customer_email", "card_number"]);
});

test("claix validate rejects unknown masks, unexposed columns and tenant_id", () => {
  assert.match(issuesOf(configWith(`
kind: open
tables:
  - name: orders
    columns: [id, customer_email]
    masks:
      customer_email: scramble
`)), /unknown mask "scramble".*redact, email, last4, phone, prefix/);
  assert.match(issuesOf(configWith(`
kind: open
tables:
  - name: orders
    columns: [id, status]
    masks:
      customer_email: email
`)), /not in the exposed columns/);
  assert.match(issuesOf(configWith(`
kind: open
tables:
  - name: orders
    columns: [id, tenant_id]
    masks:
      tenant_id: redact
`)), /tenant_id is the partition column/);
  assert.match(issuesOf(configWith(`
kind: open
tables:
  - name: orders
    columns: [id, tenant_id, customer_email]
    masks:
      tenant_id: prefix
`, `
routes: [orders]
scope_mode: static
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: 10
`)), /tenant_id/);
});

test("doctor still audits SELECT on the real masked column names", () => {
  const dir = configWith(`
kind: open
tables:
  - name: orders
    columns: [id, customer_email]
    masks:
      customer_email: email
`);
  const config = loadConfig(dir, "main");
  const policies = doctorPolicies(config);
  assert.deepEqual(policies.retrieveRoutes[0].tables[0].columns, ["id", "customer_email"]);
});

test("introspect comments show the masks syntax for PII columns", () => {
  const table = classifyTable({
    schema: "main",
    name: "orders",
    kind: "table",
    columns: [
      { name: "id", data_type: "integer", nullable: false, is_generated: false, is_identity_or_serial: true, has_default: true },
      { name: "customer_email", data_type: "text", nullable: true, is_generated: false, is_identity_or_serial: false, has_default: false },
      { name: "password_hash", data_type: "text", nullable: false, is_generated: false, is_identity_or_serial: false, has_default: false },
    ],
    primary_key: ["id"],
    foreign_keys: [],
  });
  const route = emitRoute(table, "main", "claix");
  assert.ok(route);
  assert.match(route!.content, /password_hash \(secret\)/);
  assert.match(route!.content, /masks: \{ customer_email: email \}/);
  assert.doesNotMatch(route!.content, /columns: \[.*customer_email/);
});

test("SQLite mask SQL matches the preset matrix, including NULL, empty and Unicode", () => {
  const db = new DatabaseSync(":memory:");
  db.exec("create table samples (id integer primary key, value text)");
  const insert = db.prepare("insert into samples (id, value) values (?, ?)");
  INPUTS.forEach((value, index) => insert.run(index + 1, value));
  for (const preset of MASK_PRESETS) {
    const sql = `select ${maskSql(preset, `"value"`, "sqlite")} as masked from samples order by id`;
    const rows = db.prepare(sql).all() as { masked: string | null }[];
    assert.deepEqual(rows.map((row) => row.masked), EXPECTED[preset], preset);
  }
  db.close();
});

test("scoped rewrite masks inside the derived table so outer LIKE cannot see the raw email", () => {
  const scope = compileScopeDocument({
    rules: [{ tables: ["main.orders"], any_of: [{ tenant_id: 10 }] }],
  });
  assert.ok(scope && scope !== "invalid");
  const columns = new Map([["main.orders", ["id", "tenant_id", "customer_email"]]]);
  const masks = new Map([["main.orders", new Map([["customer_email", "email" as const]])]]);
  const rewritten = applyRowScope(
    "select customer_email from main.orders where customer_email like 'ali%'",
    "sqlite",
    scope!,
    "main",
    columns,
    masks,
  );
  assert.equal(rewritten.ok, true, rewritten.ok ? "" : rewritten.reason);
  if (!rewritten.ok) return;
  assert.match(rewritten.sql, /CASE WHEN "customer_email" IS NULL THEN NULL/);
  assert.match(rewritten.sql, /AS "customer_email"/);
  assert.match(rewritten.sql, /WHERE "tenant_id" = 10/);
  assert.doesNotMatch(rewritten.sql, /SELECT "id", "tenant_id", "customer_email" FROM/);
});

test("anti-oracle: LIKE, equality and CASE only see the masked email; tenant filter stays on the real tenant_id", () => {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    create table orders (id integer primary key, tenant_id integer not null, customer_email text);
    insert into orders values (1, 10, 'alice@example.com'), (2, 20, 'alice@other.com'), (3, 10, null);
  `);
  const scope = compileScopeDocument({
    rules: [{ tables: ["main.orders"], any_of: [{ tenant_id: 10 }] }],
  });
  assert.ok(scope && scope !== "invalid");
  const columns = new Map([["main.orders", ["id", "tenant_id", "customer_email"]]]);
  const masks = new Map([["main.orders", new Map([["customer_email", "email" as const]])]]);
  const run = (sql: string) => {
    const rewritten = applyRowScope(sql, "sqlite", scope!, "main", columns, masks);
    assert.equal(rewritten.ok, true, rewritten.ok ? "" : rewritten.reason);
    if (!rewritten.ok) return [];
    return db.prepare(rewritten.sql).all() as Record<string, unknown>[];
  };
  assert.equal(run("select customer_email from main.orders where customer_email like 'ali%'").length, 0);
  assert.equal(run("select customer_email from main.orders where customer_email = 'alice@example.com'").length, 0);
  const flagged = run("select case when customer_email like 'ali%' then 1 else 0 end as hit from main.orders");
  assert.ok(flagged.length >= 1);
  assert.ok(flagged.every((row) => Number(row.hit) === 0));
  const visible = run("select id, tenant_id, customer_email from main.orders");
  assert.deepEqual(visible.map((row) => row.tenant_id), [10, 10]);
  assert.equal(visible.find((row) => Number(row.id) === 1)?.customer_email, "a***@example.com");
  assert.equal(visible.find((row) => Number(row.id) === 3)?.customer_email, null);
  db.close();
});

test("unscoped mask projection still wraps the base table", () => {
  const rewritten = applyMaskProjection(
    "select customer_email from main.orders where customer_email = 'alice@example.com'",
    "sqlite",
    "main",
    new Map([["main.orders", ["customer_email"]]]),
    new Map([["main.orders", new Map([["customer_email", "email"]])]]),
  );
  assert.equal(rewritten.ok, true, rewritten.ok ? "" : rewritten.reason);
  if (!rewritten.ok) return;
  assert.match(rewritten.sql, /\(SELECT CASE WHEN "customer_email"/);
});

test("email masks fail closed on a second @, spaces or line breaks", () => {
  const db = new DatabaseSync(":memory:");
  db.exec("create table samples (id integer primary key, value text)");
  const inputs = [
    "secret_part@internal.corp@evil.com",
    "a@@b.com",
    "alice @acme.com",
    "alice@acme.com\n",
    "alice@acme.com",
  ];
  inputs.forEach((value, index) => db.prepare("insert into samples (id, value) values (?, ?)").run(index + 1, value));
  const rows = db.prepare(`select ${maskSql("email", `"value"`, "sqlite")} as masked from samples order by id`).all() as { masked: string }[];
  assert.deepEqual(rows.map((row) => row.masked), ["[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]", "a***@acme.com"]);
  db.close();
});

test("CHAR padding is trimmed before prefix, last4 and phone measure the value", () => {
  const db = new DatabaseSync(":memory:");
  db.exec("create table pins (id integer primary key, pin text, empty text)");
  db.prepare("insert into pins values (1, ?, NULL)").run("1234      ");
  const row = db.prepare(`
    select ${maskSql("prefix", `"pin"`, "sqlite")} as prefix,
           ${maskSql("last4", `"pin"`, "sqlite")} as last4,
           ${maskSql("phone", `"pin"`, "sqlite")} as phone,
           ${maskSql("prefix", `"empty"`, "sqlite")} as empty_prefix
    from pins
  `).get() as { prefix: string; last4: string; phone: string; empty_prefix: string | null };
  assert.equal(row.prefix, "***");
  assert.equal(row.last4, "****");
  assert.equal(row.phone, "***");
  assert.equal(row.empty_prefix, null);
  db.close();
});

test("mask rewrite keeps a Prisma-style camelCase catalog name", () => {
  const rewritten = applyMaskProjection(
    'select "customerEmail" from public.claix_camel_probe',
    "postgresql",
    "public",
    new Map([["public.claix_camel_probe", ["id", "customerEmail"]]]),
    new Map([["public.claix_camel_probe", new Map([["customeremail", "email"]])]]),
  );
  assert.equal(rewritten.ok, true, rewritten.ok ? "" : rewritten.reason);
  if (!rewritten.ok) return;
  assert.match(rewritten.sql, /"customerEmail"/);
  assert.equal(rewritten.sql.includes('"customeremail"'), false);
});

test("YAML masks match mixed-case column names", () => {
  const dir = configWith(`
kind: open
tables:
  - name: orders
    columns: [ID, Tenant_Id, Customer_Email]
    masks:
      customer_email: email
`);
  const config = loadConfig(dir, "main");
  assert.equal(config.routes[0].tables[0].columns.find((column) => column.name === "Customer_Email")?.mask, "email");
});
