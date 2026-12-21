// Guard authoring and data-map generation with a scripted model and a real catalog (PGlite).
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { PGlite } from "@electric-sql/pglite";
import YAML from "yaml";
import { loadConfig } from "../src/config/index.ts";
import { PG_CATALOG, parsePgCatalog, pgCatalogParams } from "../src/db/catalog.ts";
import { generateDataMap, parseDataMapRequest } from "../src/datamap/generate.ts";
import { authorGuard, parseAuthorRequest } from "../src/guard/author/handler.ts";
import { startFakeModel } from "./fake-model.ts";
import { QUICKSTART, testApp } from "./helpers.ts";

const db = new PGlite();
const ready = db.exec(`${readFileSync(path.join(QUICKSTART, "../seed/postgres.sql"), "utf8").replace(/^(create role|grant).*$/gim, "")}
comment on column orders.status is 'open, paid or cancelled';`);
const catalog = async (_target: unknown, tables: string[] = []) => {
  await ready;
  return parsePgCatalog((await db.query(PG_CATALOG, pgCatalogParams(tables))).rows[0] as Record<string, unknown>);
};

let reply: (system: string, user: string) => unknown = () => ({});
const calls: { system: string; user: string }[] = [];
const fake = await startFakeModel(({ system, user }) => {
  calls.push({ system, user });
  return JSON.stringify(reply(system, user));
});
after(() => fake.close());

const DB = { CLAIX_DB_ENGINE: "postgres", CLAIX_DB_HOST: "localhost", CLAIX_DB_NAME: "shop", CLAIX_DB_USER: "claix_agent", CLAIX_DB_PASSWORD: "x", CLAIX_DB_SSL: "disable" };
const LLM = { USER_LLM_KEY: "local", USER_LLM_BASE_URL: fake.url, USER_LLM_MODEL: "fake" };

function workspace() {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-author-"));
  cpSync(QUICKSTART, dir, { recursive: true });
  return { dir, ...testApp({ ...DB, ...LLM }, dir) };
}

const amountRule = (limit: string, column = "amount") => ({
  title: `Small orders up to ${limit}`,
  explanation: `Agents may place orders up to ${limit}.`,
  applies_to: ["public.orders"],
  deny_when: { op: "lte", left: { op: "col", row: "new", column }, right: { op: "lit", type: "number", value: limit } },
  on_unknown: "deny",
  deny_message: `Orders above ${limit} need a person.`,
  examples: { denied: ["insert into orders (customer_id, amount) values (1, 900)"], allowed: ["insert into orders (customer_id, amount) values (1, 50)"] },
  source_text: `up to ${limit}`,
  effect: "allow",
});

test("author: a new guard is checked, retried once when a rule does not fit, and saved", async () => {
  const { dir, ctx } = workspace();
  calls.length = 0;
  reply = (_system, user) => user.includes("It had invalid rules")
    ? { name: "Small orders", summary: "Agents place small orders.", rules: [amountRule("500")], unsupported: [], questions: [] }
    : { name: "Small orders", summary: "Agents place small orders.", rules: [amountRule("500", "total")], unsupported: [], questions: [] };

  const out = await authorGuard(ctx, parseAuthorRequest({ operation: "insert", prompt: "Agents may place orders up to 500.", name: "small-orders", save: true }), catalog);
  assert.equal(out.status, "ok");
  assert.equal(calls.length, 2, "one retry after checkPolicyRule rejected column total");
  assert.match(calls[0].user, /TABLE public\.orders/);
  assert.match(calls[0].user, /open, paid or cancelled/, "column comments reach the model");
  assert.equal(out.saved, true);
  const file = YAML.parse(readFileSync(path.join(dir, "guards", "small-orders.yaml"), "utf8"));
  assert.equal(file.operation, "insert");
  assert.equal(file.rules[0].effect, "allow");
  assert.ok(file.rules[0].allow_when, "saved YAML uses allow_when, not deny_when");
  assert.equal(file.rules[0].deny_when, undefined);
  assert.equal(file.rules[0].id, "small-orders-up-to-500");
  assert.ok(ctx.config.guards.some((guard) => guard.name === "small-orders"), "the running config picked it up");
});

test("author: an edit keeps rule ids, disabled rules and the guard name", async () => {
  const { dir, ctx } = workspace();
  const original = YAML.parse(readFileSync(path.join(dir, "guards", "orders-delete.yaml"), "utf8"));
  original.rules.push({ id: "old-off", title: "Old switched-off rule", applies_to: "orders", deny_when: { op: "row_count" }, enabled: false });
  writeFileSync(path.join(dir, "guards", "orders-delete.yaml"), YAML.stringify(original));
  const keepTitle = ctx.config.guards.find((guard) => guard.name === "orders-delete")!.rules[0].rule.title;

  reply = (system) => {
    assert.match(system, /edits a guard that already exists/);
    return {
      name: "whatever", summary: "Deletes stay targeted.", prompt: "Delete open orders one at a time.", rules: [{
        ...amountRule("1"),
        title: keepTitle,
        applies_to: ["public.orders"],
        deny_when: { op: "lte", left: { op: "row_count" }, right: { op: "lit", type: "number", value: "1" } },
        examples: { denied: ["delete from orders"], allowed: ["delete from orders where id = 2"] },
      }],
      unsupported: [], questions: [], drop_disabled: [],
    };
  };
  const out = await authorGuard(ctx, parseAuthorRequest({ guard: "orders-delete", prompt: "Only targeted deletes.", save: true }), catalog);
  assert.equal(out.guard, "orders-delete");
  assert.equal(out.edit, true);
  const saved = YAML.parse(readFileSync(path.join(dir, "guards", "orders-delete.yaml"), "utf8"));
  assert.equal(saved.rules[0].id, original.rules[0].id, "a rule with the same title keeps its id");
  assert.ok(saved.rules.some((rule: any) => rule.id === "old-off" && rule.enabled === false), "disabled rules survive an edit");
  assert.equal(saved.prompt, "Delete open orders one at a time.");
});

for (const ext of [".yaml", ".yml", ".json"]) {
  test(`author H2/L1: editing a ${ext} guard keeps enabled, rollback and execute settings and the same file`, async () => {
    const { dir, ctx } = workspace();
    const original = YAML.parse(readFileSync(path.join(dir, "guards", "orders-delete.yaml"), "utf8"));
    const settings = { enabled: false, rollback: true, rollback_scope: "rows_only", rollback_max_rows: 7, execute_on_allow: true, tables: ["public.orders"] };
    const body = { ...original, ...settings };
    rmSync(path.join(dir, "guards", "orders-delete.yaml"));
    const file = path.join(dir, "guards", `orders-delete${ext}`);
    writeFileSync(file, ext === ".json" ? JSON.stringify(body) : YAML.stringify(body));
    const reloaded = loadConfig(dir, ctx.config.defaultSchema);
    ctx.config = reloaded;
    const keepTitle = reloaded.guards.find((guard) => guard.name === "orders-delete")!.rules[0].rule.title;

    reply = () => ({
      name: "x", summary: "Targeted deletes.", prompt: "Only targeted deletes.", unsupported: [], questions: [], drop_disabled: [],
      rules: [{
        ...amountRule("1"),
        title: keepTitle,
        applies_to: ["public.orders"],
        deny_when: { op: "lte", left: { op: "row_count" }, right: { op: "lit", type: "number", value: "1" } },
        examples: { denied: ["delete from orders"], allowed: ["delete from orders where id = 2"] },
      }],
    });
    const out = await authorGuard(ctx, parseAuthorRequest({ guard: "orders-delete", prompt: "Only targeted deletes.", save: true }), catalog);
    assert.equal(out.saved, true, out.save_error);
    assert.equal(out.file, `guards/orders-delete${ext}`);
    assert.equal(existsSync(path.join(dir, "guards", "orders-delete.yaml")), ext === ".yaml");
    const saved = ext === ".json" ? JSON.parse(readFileSync(file, "utf8")) : YAML.parse(readFileSync(file, "utf8"));
    for (const [key, value] of Object.entries(settings)) assert.deepEqual(saved[key], value, key);
    const after = ctx.config.guards.find((guard) => guard.name === "orders-delete")!;
    assert.equal(after.enabled, false, "an edit never re-enables a switched-off guard");
    assert.equal(after.executeOnAllow, true);
    assert.equal(after.rollbackEnabled, true);
  });
}

test("author: refusals are clear and nothing is overwritten by accident", async () => {
  const { ctx, callAdmin: call } = workspace();
  reply = () => ({ name: "Orders insert", summary: "", rules: [amountRule("10")], unsupported: [{ text: "only on weekdays for VIPs", reason: "VIP is not in the schema" }], questions: ["Which currency?"] });
  const clash = await authorGuard(ctx, parseAuthorRequest({ operation: "insert", prompt: "orders up to 10", name: "orders-insert", save: true }), catalog);
  assert.equal(clash.status, "partial");
  assert.equal(clash.saved, false);
  assert.match(clash.save_error ?? "", /already exists/);

  assert.equal((await call("POST", "/guards/author", { prompt: "x" })).body.error, "missing_prompt");
  assert.equal((await call("POST", "/guards/author", { prompt: "orders up to 10" })).body.error, "missing_operation");
  assert.equal((await call("POST", "/guards/author", { prompt: "orders up to 10", guard: "nope" })).body.error, "guard_not_found");
  const noKey = await testApp(DB).callAdmin("POST", "/guards/author", { operation: "insert", prompt: "orders up to 10" });
  assert.equal(noKey.body.error, "user_llm_key_required");
  assert.equal((await testApp(DB).callAdmin("POST", "/data-map", {})).body.error, "user_llm_key_required");
  assert.equal((await call("POST", "/data-map", { tables: "orders" })).status, 400);
});

test("data map: descriptions from the model, foreign keys as approved relations, saved as YAML", async () => {
  const { dir, ctx, call } = workspace();
  reply = (system, user) => {
    assert.match(system, /never write SQL/);
    assert.match(user, /Write descriptions in English/);
    return {
      tables: [
        { name: "public.orders", description: "Orders placed by customers.", columns: [{ name: "amount", description: "Total in euros.", sensitivity_hint: "none" }] },
        { name: "public.customers", description: "Companies that buy.", columns: [{ name: "credit_limit", description: "Max open balance.", sensitivity_hint: "high" }] },
      ],
      relations: [{ from_table: "public.orders", from_column: "customer_id", to_table: "public.customers", to_column: "id" }],
      glossary: [{ term: "Open order", definition: "Not paid yet." }],
    };
  };
  const out = await generateDataMap(ctx, parseDataMapRequest({}, "public"), catalog);
  assert.equal(out.tables, 2);
  assert.equal(out.relations, 1, "the suggested relation duplicates the foreign key and is dropped");
  assert.equal(out.saved, true);
  const map = YAML.parse(readFileSync(path.join(dir, "data-map.yaml"), "utf8"));
  assert.equal(map.format_version, 1);
  assert.equal(map.relations[0].origin, "foreign_key");
  const customers = map.tables.find((table: any) => table.name === "public.customers");
  assert.equal(customers.columns.find((column: any) => column.name === "credit_limit").sensitivity_hint, "high");

  customers.description = "Our B2B customers.";
  customers.review_status = "approved";
  writeFileSync(path.join(dir, "data-map.yaml"), YAML.stringify(map));
  const again = await generateDataMap(ctx, parseDataMapRequest({ tables: ["customers"] }, "public"), catalog);
  assert.equal(again.changed, true, "a narrower catalog has another hash");
  const rerun = YAML.parse(readFileSync(path.join(dir, "data-map.yaml"), "utf8"));
  assert.equal(rerun.tables[0].description, "Our B2B customers.", "an approved description survives regeneration");
  assert.ok(existsSync(path.join(dir, "data-map.yaml")));
  const status = (await call("GET", "/status")).body.config.data_map;
  assert.equal(status.valid, true);
  assert.equal(status.tables, 1);
  writeFileSync(path.join(dir, "data-map.yaml"), "format_version: 99\n");
  assert.equal((await call("GET", "/status")).body.config.data_map.valid, false);
});

