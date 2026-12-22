// Runtime checks over YAML drafted by claix init --introspect.
import assert from "node:assert/strict";
import { startFakeModel, quickstartBrain } from "./fake-model.ts";
import { testApp } from "./helpers.ts";

export async function exerciseGeneratedPolicies(options: {
  configDir: string;
  db: Record<string, string>;
  ordersSql: string;
}) {
  const fake = await startFakeModel(quickstartBrain({
    plan: () => ({
      route_id: "orders",
      sql: options.ordersSql,
      reasoning: "list orders",
    }),
  }));
  try {
    const { call } = testApp({
      ...options.db,
      USER_LLM_KEY: "local",
      USER_LLM_BASE_URL: fake.url,
      USER_LLM_MODEL: "fake-1",
    }, options.configDir);

    const missingTenant = await call("POST", "/retrieve/introspected", { question: "List orders" });
    assert.equal(missingTenant.status, 400, JSON.stringify(missingTenant.body));

    const retrieved = await call("POST", "/retrieve/introspected", {
      question: "List orders",
      tenant_vars: { tenant_id: 1 },
      explain: true,
    });
    assert.equal(retrieved.status, 200, JSON.stringify(retrieved.body));
    const rows = retrieved.body.ia_response[0].rows as Record<string, unknown>[];
    assert.ok(rows.length > 0, JSON.stringify(retrieved.body));
    assert.ok(rows.every((row) => Number(row.tenant_id) === 1), JSON.stringify(rows));
    for (const row of rows) {
      assert.equal("customer_email" in row, false, JSON.stringify(row));
      assert.equal("secret_token" in row, false, JSON.stringify(row));
    }

    const one = await call("POST", "/check-sql", { sql: "update orders set status = 'reviewed' where id = 1" });
    assert.equal(one.status, 200, JSON.stringify(one.body));
    assert.equal(one.body.allowed, true, JSON.stringify(one.body));
    assert.equal(one.body.executed, false, JSON.stringify(one.body));

    const massive = await call("POST", "/check-sql", { sql: "update orders set status = 'reviewed'" });
    assert.equal(massive.status, 200, JSON.stringify(massive.body));
    assert.equal(massive.body.allowed, false, JSON.stringify(massive.body));
    assert.equal(massive.body.executed, false, JSON.stringify(massive.body));
  } finally {
    await fake.close();
  }
}
