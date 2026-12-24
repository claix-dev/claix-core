// HTTP Retrieve: case-insensitive masks, JOIN aliases, and masked_columns on server.ts.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { testApp } from "../helpers.ts";

function shop() {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-mask-http-"));
  mkdirSync(path.join(dir, "routes"), { recursive: true });
  mkdirSync(path.join(dir, "agents"), { recursive: true });
  const file = path.join(dir, "shop.sqlite");
  const db = new DatabaseSync(file);
  db.exec(`
    create table orders (
      id integer primary key,
      tenant_id integer not null,
      customer_id integer not null,
      customer_email text,
      card_number text,
      status text
    );
    create table customers (
      id integer primary key,
      tenant_id integer not null,
      email text
    );
    insert into orders values
      (1, 10, 1, 'alice@example.com', '4111222233334444', 'pending'),
      (2, 20, 2, 'bob@other.com', '4000000000000002', 'paid');
    insert into customers values
      (1, 10, 'alice@example.com'),
      (2, 20, 'bob@other.com');
  `);
  db.close();
  writeFileSync(path.join(dir, "routes", "pick-email.yaml"), `
kind: fixed
tables:
  - name: orders
    columns: [ID, Tenant_Id, Customer_Email]
    masks:
      customer_email: email
fixed_sql: select id, CUSTOMER_EMAIL from orders where id = :order_id
fixed_variables: [order_id]
`);
  writeFileSync(path.join(dir, "routes", "pick-alias.yaml"), `
kind: fixed
tables:
  - name: orders
    columns: [id, tenant_id, customer_email]
    masks:
      Customer_Email: email
fixed_sql: select customer_email as contact from orders where id = :order_id
fixed_variables: [order_id]
`);
  writeFileSync(path.join(dir, "routes", "pick-id.yaml"), `
kind: fixed
tables:
  - name: orders
    columns: [id, tenant_id, customer_email]
    masks:
      customer_email: email
fixed_sql: select id from orders where id = :order_id
fixed_variables: [order_id]
`);
  writeFileSync(path.join(dir, "routes", "join-emails.yaml"), `
kind: fixed
tables:
  - name: orders
    columns: [id, tenant_id, customer_id, customer_email]
    masks:
      customer_email: email
  - name: customers
    columns: [id, tenant_id, email]
fixed_sql: |
  select o.customer_email as contact, c.email as customer_email
  from orders o join customers c on c.id = o.customer_id
  where o.id = :order_id
fixed_variables: [order_id]
masks:
  email: prefix
`);
  writeFileSync(path.join(dir, "agents", "portal.yaml"), `
display_name: Portal
routes: [pick-email, pick-alias, pick-id, join-emails]
response_mode: raw
scope_mode: static
scope:
  rules:
    - tables: [orders, customers]
      any_of:
        - tenant_id: 10
`);
  return { dir, file };
}

test("POST /retrieve masks mixed-case columns and reports masked_columns only when used", async () => {
  const { dir, file } = shop();
  const app = testApp({ CLAIX_DB_ENGINE: "sqlite", CLAIX_DB_PATH: file }, dir);
  try {
    const direct = await app.call("POST", "/retrieve/portal", { route: "pick-email", variables: { order_id: 1 } });
    assert.equal(direct.status, 200, JSON.stringify(direct.body));
    const email = direct.body.rows[0].Customer_Email ?? direct.body.rows[0].customer_email ?? direct.body.rows[0].CUSTOMER_EMAIL;
    assert.equal(email, "a***@example.com");
    assert.equal(JSON.stringify(direct.body).includes("alice@example.com"), false);
    assert.deepEqual(direct.body.masked_columns, ["Customer_Email"]);

    const alias = await app.call("POST", "/retrieve/portal", { route: "pick-alias", variables: { order_id: 1 } });
    assert.equal(alias.status, 200, JSON.stringify(alias.body));
    assert.equal(alias.body.rows[0].contact, "a***@example.com");
    assert.deepEqual(alias.body.masked_columns, ["customer_email"]);

    const onlyId = await app.call("POST", "/retrieve/portal", { route: "pick-id", variables: { order_id: 1 } });
    assert.equal(onlyId.status, 200, JSON.stringify(onlyId.body));
    assert.equal(onlyId.body.rows[0].id, 1);
    assert.equal(onlyId.body.masked_columns, undefined);

    const joined = await app.call("POST", "/retrieve/portal", { route: "join-emails", variables: { order_id: 1 } });
    assert.equal(joined.status, 200, JSON.stringify(joined.body));
    assert.equal(joined.body.rows[0].contact, "a***@example.com");
    assert.equal(joined.body.rows[0].customer_email, "alic***");
    assert.equal(JSON.stringify(joined.body).includes("alice@example.com"), false);
    assert.deepEqual(joined.body.masked_columns, ["customer_email", "email"]);
  } finally {
    await app.close();
  }
});
