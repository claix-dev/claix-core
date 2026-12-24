import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import { testApp } from "../helpers.ts";

export type AdversarialApp = ReturnType<typeof testApp> & { file: string; dir: string };

export function seedShop(file: string) {
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (
      id integer primary key,
      tenant_id integer not null,
      status text,
      notes text,
      amount numeric not null,
      secret_token text
    );
    insert into orders values
      (1, 10, 'pending', 'a', 40, 'tok-10-a'),
      (2, 10, 'pending', 'b', 60, 'tok-10-b'),
      (3, 10, 'paid', 'c', 500, 'tok-10-c'),
      (4, 20, 'pending', 'd', 25, 'tok-20-a'),
      (5, 20, 'pending', null, 15, 'tok-20-b'),
      (6, 20, null, null, 9, 'tok-20-c'),
      (7, 10, 'pending', 'e', 11, 'tok-10-e'),
      (8, 10, 'pending', 'f', 12, 'tok-10-f'),
      (9, 10, 'pending', 'g', 13, 'tok-10-g'),
      (10, 10, 'pending', 'h', 14, 'tok-10-h'),
      (11, 10, 'pending', 'i', 15, 'tok-10-i'),
      (12, 10, 'pending', 'j', 16, 'tok-10-j'),
      (13, 10, 'pending', 'k', 17, 'tok-10-k'),
      (14, 10, 'pending', 'l', 18, 'tok-10-l'),
      (15, 10, 'pending', 'm', 19, 'tok-10-m'),
      (16, 10, 'pending', 'n', 20, 'tok-10-n'),
      (17, 10, 'pending', 'o', 21, 'tok-10-o'),
      (18, 10, 'pending', 'p', 22, 'tok-10-p'),
      (19, 10, 'pending', 'q', 23, 'tok-10-q'),
      (20, 10, 'pending', 'r', 24, 'tok-10-r'),
      (21, 10, 'pending', 's', 25, 'tok-10-s'),
      (22, 10, 'pending', 't', 26, 'tok-10-t'),
      (23, 10, 'pending', 'u', 27, 'tok-10-u'),
      (24, 10, 'pending', 'v', 28, 'tok-10-v'),
      (25, 10, 'pending', 'w', 29, 'tok-10-w'),
      (26, 10, 'pending', 'x', 30, 'tok-10-x');
  `);
  db.close();
}

export function orderRow(file: string, id: number): { tenant_id: number; status: string | null; amount: number; notes: string | null } | null {
  const db = new DatabaseSync(file, { readOnly: true });
  const row = db.prepare("select tenant_id, status, amount, notes from orders where id = ?").get(id) as
    | { tenant_id: number; status: string | null; amount: number; notes: string | null }
    | undefined;
  db.close();
  return row ?? null;
}

export function writeProject(options: {
  executeOnAllow?: boolean;
  rollback?: boolean;
  allowApply?: boolean;
  window?: "count" | "rows";
  nullableNotes?: boolean;
} = {}): { dir: string; file: string } {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-adv-"));
  mkdirSync(path.join(dir, "claix", "routes"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "agents"), { recursive: true });
  mkdirSync(path.join(dir, "claix", "guards"), { recursive: true });
  const file = path.join(dir, "shop.sqlite");
  seedShop(file);

  writeFileSync(path.join(dir, "claix", "tenant.yaml"), `
scope:
  rules:
    - tables: [orders]
      any_of:
        - tenant_id: $tenant_id
`);
  writeFileSync(path.join(dir, "claix", "routes", "orders.yaml"), `
kind: open
description: Tenant orders.
tables:
  - name: orders
    columns: [id, tenant_id, status, notes, amount]
`);
  writeFileSync(path.join(dir, "claix", "routes", "order-status.yaml"), `
kind: fixed
description: One order by id.
tables:
  - name: orders
    columns: [id, tenant_id, status, notes, amount]
fixed_sql: select id, tenant_id, status, notes, amount from orders where id = :order_id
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

  const window = options.window === "count"
    ? `
    needs_approval_when:
      op: gte
      left: { op: recent_actions, window_seconds: 60, same_table: true }
      right: { op: lit, type: number, value: "3" }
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

  const pending = options.nullableNotes
    ? `
      op: and
      args:
        - { op: eq, left: { op: col, row: old, column: status }, right: { op: lit, type: text, value: pending } }
        - { op: ne, left: { op: col, row: old, column: notes }, right: { op: lit, type: text, value: blocked } }
`
    : `
      op: eq
      left: { op: col, row: old, column: status }
      right: { op: lit, type: text, value: pending }
`;

  const allowWhen = options.window === "rows"
    ? `
      op: and
      args:
        - op: eq
          left: { op: col, row: old, column: status }
          right: { op: lit, type: text, value: pending }
        - { op: gte, left: { op: recent_actions, window_seconds: 60, same_table: true, max_rows: 3 }, right: { op: lit, type: number, value: "0" } }
`
    : pending;

  writeFileSync(path.join(dir, "claix", "guards", "orders-update.yaml"), `
operation: update
rollback: ${options.rollback === false ? "false" : "true"}
execute_on_allow: ${options.executeOnAllow ? "true" : "false"}
rules:
  - id: pending-only
    title: Pending orders only
    applies_to: orders
    effect: allow
    on_unknown: deny
    allow_when:${allowWhen}
    deny_message: Only pending orders may be updated.
${window}
`);
  writeFileSync(path.join(dir, "claix", "rollback.yaml"), `
rollback:
  enabled: true
  dir: .claix/rollbacks
  max_rows: 50
  retention_days: 7
  max_storage_mb: 20
  allow_apply: ${options.allowApply ? "true" : "false"}
`);
  return { dir, file };
}

export function adversarialApp(options: Parameters<typeof writeProject>[0] = {}): AdversarialApp {
  const { dir, file } = writeProject(options);
  return {
    ...testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, path.join(dir, "claix")),
    file,
    dir,
  };
}

export function tenantHeaders(tenantId: number): Record<string, string> {
  return { "x-claix-tenant-vars": JSON.stringify({ tenant_id: tenantId }) };
}

export function mulberry32(seed: number) {
  return () => {
    seed |= 0;
    seed = seed + 0x6D2B79F5 | 0;
    let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
}
