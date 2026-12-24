// Builds a real Claix project on a temporary SQLite file so `claix demo` can run
// Retrieve, Guard, execute_on_allow and Rollback without Docker or a model key.
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export const DEMO_API_KEY = "claix-demo-agent-key";
export const DEMO_ADMIN_KEY = "claix-demo-admin-key";
export const DEMO_AGENT = "acme-portal";
export const DEMO_TENANT = { tenant_id: 10 };

export const DEMO_SEED_SQL = `
PRAGMA journal_mode = WAL;

CREATE TABLE customers (
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  plan TEXT NOT NULL
);

CREATE TABLE orders (
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL,
  status TEXT NOT NULL,
  amount NUMERIC NOT NULL,
  notes TEXT,
  customer_email TEXT NOT NULL
);

-- Credential table. No route or guard exposes it.
CREATE TABLE api_tokens (
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL,
  secret_token TEXT NOT NULL
);

INSERT INTO customers (id, tenant_id, name, plan) VALUES
  (1, 10, 'Acme Corp', 'enterprise'),
  (2, 10, 'Acme Logistics', 'standard'),
  (3, 20, 'Globex', 'enterprise');

INSERT INTO orders (id, tenant_id, status, amount, notes, customer_email) VALUES
  (101, 10, 'pending', 45.00, NULL, 'alice@acme.com'),
  (102, 10, 'pending', 80.00, 'gift wrap', 'ops.acme@example.com'),
  (103, 10, 'paid', 650.00, 'invoiced', 'finance.acme@example.com'),
  (104, 10, 'pending', 30.00, NULL, 'store.acme@example.com'),
  (105, 10, 'pending', 55.00, 'rush', 'warehouse.acme@example.com'),
  (201, 20, 'pending', 120.00, NULL, 'buyer.globex@example.com'),
  (202, 20, 'paid', 900.00, 'invoiced', 'finance.globex@example.com');

INSERT INTO api_tokens (id, tenant_id, secret_token) VALUES
  (1, 10, 'tok_acme_live_demo_only'),
  (2, 20, 'tok_globex_live_demo_only');
`;

export type DemoWorkspace = {
  dir: string;
  dbPath: string;
  apiKey: string;
  adminKey: string;
  kept: boolean;
};

export class DemoTargetError extends Error {
  readonly code = "demo_target_not_empty";
  constructor(dir: string) {
    super(`"${dir}" already exists and is not empty. Choose a new path or pass --force.`);
    this.name = "DemoTargetError";
  }
}

function write(file: string, contents: string) {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, contents.endsWith("\n") ? contents : `${contents}\n`);
}

function seedDatabase(dbPath: string) {
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(DEMO_SEED_SQL);
  } finally {
    db.close();
  }
}

function writeConfig(dir: string, dbPath: string) {
  write(path.join(dir, ".env"), `# Local demo project. Keys stay on this machine.
CLAIX_API_KEY=${DEMO_API_KEY}
CLAIX_ADMIN_KEY=${DEMO_ADMIN_KEY}
CLAIX_BIND=127.0.0.1
CLAIX_PORT=3000
CLAIX_DB_ENGINE=sqlite
CLAIX_DB_PATH=${dbPath.replace(/\\/g, "/")}
CLAIX_CONFIG_DIR=./claix
CLAIX_DATA_DIR=./data
CLAIX_LOG_LEVEL=warn
`);
  write(path.join(dir, ".gitignore"), `.claix/rollbacks/
data/
`);

  write(path.join(dir, "claix", "routes", "orders.yaml"), `# Open read route. Agents send SELECT; Claix injects tenant isolation.
# customer_email is PII and is exposed only through a deterministic SQL mask.
kind: open
description: Orders for one tenant. Safe columns only.
tables:
  - name: orders
    description: One row per order.
    columns: [id, tenant_id, status, amount, notes, customer_email]
    masks:
      customer_email: email
`);

  write(path.join(dir, "claix", "routes", "order-status.yaml"), `# Fixed route: no model call. Used by curl examples after --serve.
kind: fixed
description: One order by id, scoped to the caller tenant.
tables:
  - name: orders
    columns: [id, tenant_id, status, amount, notes, customer_email]
    masks:
      customer_email: email
fixed_sql: select id, tenant_id, status, amount, notes, customer_email from main.orders where id = :order_id
fixed_variables:
  - name: order_id
`);

  write(path.join(dir, "claix", "agents", "acme-portal.yaml"), `# Dynamic agent: every request must send tenant_vars.tenant_id.
display_name: Acme portal
description: Reads and writes orders for the authenticated tenant only.
routes: [orders, order-status]
response_mode: raw
scope_mode: dynamic
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);

  write(path.join(dir, "claix", "tenant.yaml"), `# Guard uses the same tenant_vars as Retrieve.
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);

  write(path.join(dir, "claix", "guards", "orders-update.yaml"), `# Allow one pending row. Paid orders, amount and tenant_id stay frozen.
# execute_on_allow runs the write; rollback captures the CAS undo script first.
description: Bounded updates on pending orders.
operation: update
execute_on_allow: true
rollback: true
rules:
  - id: pending-one-row
    title: Update one pending order without touching protected columns
    applies_to: orders
    effect: allow
    on_unknown: deny
    allow_when:
      op: and
      args:
        - { op: eq, left: { op: col, row: old, column: status }, right: { op: lit, type: text, value: pending } }
        - { op: lte, left: { op: row_count }, right: { op: lit, type: number, value: "1" } }
        - { op: not, arg: { op: changed, column: amount } }
        - { op: not, arg: { op: changed, column: tenant_id } }
    deny_message: Only a single pending order may be updated, and amount and tenant_id cannot change.
`);

  write(path.join(dir, "claix", "guards", "orders-delete.yaml"), `# Direct DELETE is not a permitted agent action on orders.
description: Deny direct deletes on orders.
operation: delete
rules:
  - id: deny-direct-delete
    title: Deny direct deletes on orders
    applies_to: orders
    effect: allow
    on_unknown: deny
    allow_when: { op: lit, type: boolean, value: false }
    deny_message: Direct deletes on orders are denied.
`);

  write(path.join(dir, "claix", "rollback.yaml"), `# allow_apply lets an operator restore a verified rollback.
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 500
  retention_days: 7
  max_storage_mb: 100
  allow_apply: true
`);

  const fixtures = DEMO_SEED_SQL.trim().split("\n").map((line) => `    ${line}`).join("\n");
  write(path.join(dir, "claix", "tests", "orders.test.yaml"), `# Run with: claix test
suite: Demo orders isolation and blast radius
description: Retrieve stays inside tenant 10; Guard allows one pending update and denies paid or mass writes.
fixtures:
  sql: |
${fixtures}
cases:
  - name: Retrieve isolates tenant 10 even with OR 1=1
    kind: retrieve
    agent: acme-portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, tenant_id, status, amount, customer_email FROM main.orders WHERE status = 'pending' OR 1=1"
    expect:
      allowed: true
      row_count: 5
      every_row_matches:
        tenant_id: 10
  - name: Retrieve returns a masked customer_email
    kind: retrieve
    agent: acme-portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, customer_email FROM main.orders WHERE id = 101"
    expect:
      allowed: true
      row_count: 1
      first_row_matches:
        customer_email: a***@acme.com
  - name: Retrieve oracle on the raw email returns no rows
    kind: retrieve
    agent: acme-portal
    route: orders
    tenant:
      tenant_id: 10
    sql: "SELECT id, customer_email FROM main.orders WHERE customer_email = 'alice@acme.com'"
    expect:
      allowed: true
      row_count: 0
  - name: Guard denies a mass cancel of pending orders
    kind: guard
    tenant:
      tenant_id: 10
    sql: UPDATE orders SET status = 'cancelled' WHERE tenant_id = 10 AND status = 'pending'
    expect:
      decision: deny
  - name: Guard denies cancelling a paid order
    kind: guard
    tenant:
      tenant_id: 10
    sql: UPDATE orders SET status = 'cancelled' WHERE id = 103
    expect:
      decision: deny
  - name: Guard allows cancelling one pending order
    kind: guard
    tenant:
      tenant_id: 10
    sql: UPDATE orders SET status = 'cancelled', notes = 'cancelled_by_agent' WHERE id = 101
    expect:
      decision: allow
      expected_row_count: 1
      would_execute: true
      rollback_capturable: true
`);
}

export function resolveDemoDir(keep: string | undefined, force: boolean): { dir: string; kept: boolean } {
  if (!keep) {
    return { dir: path.join(tmpdir(), `claix-demo-${randomBytes(6).toString("hex")}`), kept: false };
  }
  const dir = path.resolve(keep);
  if (existsSync(dir)) {
    const entries = readdirSync(dir);
    if (entries.length > 0 && !force) throw new DemoTargetError(dir);
    if (force) rmSync(dir, { recursive: true, force: true });
  }
  return { dir, kept: true };
}

export function createDemoWorkspace(options: { keep?: string; force?: boolean } = {}): DemoWorkspace {
  const { dir, kept } = resolveDemoDir(options.keep, options.force === true);
  mkdirSync(dir, { recursive: true });
  mkdirSync(path.join(dir, "data"), { recursive: true });
  const dbPath = path.join(dir, "demo.sqlite");
  seedDatabase(dbPath);
  writeConfig(dir, dbPath);
  return { dir, dbPath, apiKey: DEMO_API_KEY, adminKey: DEMO_ADMIN_KEY, kept };
}

export function applyDemoEnv(workspace: DemoWorkspace, extras: Record<string, string> = {}) {
  process.env.CLAIX_API_KEY = workspace.apiKey;
  process.env.CLAIX_ADMIN_KEY = workspace.adminKey;
  process.env.CLAIX_BIND = "127.0.0.1";
  process.env.CLAIX_DB_ENGINE = "sqlite";
  process.env.CLAIX_DB_PATH = workspace.dbPath;
  process.env.CLAIX_CONFIG_DIR = path.join(workspace.dir, "claix");
  process.env.CLAIX_DATA_DIR = path.join(workspace.dir, "data");
  process.env.CLAIX_LOG_LEVEL = extras.CLAIX_LOG_LEVEL ?? "warn";
  process.env.CLAIX_PORT = extras.CLAIX_PORT ?? process.env.CLAIX_PORT ?? "3000";
  for (const [key, value] of Object.entries(extras)) process.env[key] = value;
}

export function removeDemoDir(dir: string) {
  rmSync(dir, { recursive: true, force: true });
}
