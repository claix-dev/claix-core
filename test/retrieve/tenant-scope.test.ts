import assert from "node:assert/strict";
import test from "node:test";
import { loadConfig } from "../../src/config/index.ts";
import { resolveRuntimeScope } from "../../src/retrieve/scope-resolve.ts";
import { bindScopeTemplate, parseTenantVars, scopeLooksLikeTemplate } from "../../src/retrieve/tenant-bind.ts";
import { QUICKSTART } from "../helpers.ts";

const config = loadConfig(QUICKSTART, "public");
const portal = config.agents.find((agent) => agent.name === "acme-portal")!;
const shop = config.agents.find((agent) => agent.name === "shop")!;

test("static portal keeps a compiled scope and rejects tenant_conf", () => {
  assert.equal(portal.scopeMode, "static");
  assert.ok(portal.scope);
  assert.equal(resolveRuntimeScope(portal, { rules: [{ tables: ["public.orders"], any_of: [{ customer_id: 99 }] }] }, undefined), "tenant_not_allowed");
  assert.equal(resolveRuntimeScope(portal, undefined, { customer_id: 1 }), "tenant_not_allowed");
  assert.equal(resolveRuntimeScope(portal, undefined, undefined), portal.scope);
});

test("unscoped shop rejects tenant_conf fail-closed", () => {
  assert.equal(shop.scopeMode, null);
  assert.equal(resolveRuntimeScope(shop, { rules: [{ tables: ["public.orders"], any_of: [{ customer_id: 1 }] }] }, undefined), "tenant_not_allowed");
});

test("dynamic template binds tenant_vars and ANDs keys", () => {
  const template = {
    rules: [
      { tables: ["public.customers"], any_of: [{ id: "$customer_id" }] },
      {
        tables: ["public.orders"],
        any_of: [
          { customer_id: "$customer_id", status: "open" },
          { team_id: "$team_ids" },
        ],
      },
    ],
  };
  assert.equal(scopeLooksLikeTemplate(template), true);
  const vars = parseTenantVars({ customer_id: 42, team_ids: [7, 8] });
  assert.notEqual(vars, "invalid");
  assert.notEqual(vars, "missing");
  if (vars === "invalid" || vars === "missing") return;
  const bound = bindScopeTemplate(template, vars);
  assert.deepEqual(bound, {
    rules: [
      { tables: ["public.customers"], any_of: [{ id: 42 }] },
      {
        tables: ["public.orders"],
        any_of: [
          { customer_id: 42, status: "open" },
          { team_id: [7, 8] },
        ],
      },
    ],
  });

  const dynamic = {
    ...shop,
    scopeMode: "dynamic" as const,
    scope: null,
    scopeTemplate: template,
  };
  const resolved = resolveRuntimeScope(dynamic, undefined, vars);
  assert.ok(resolved && typeof resolved === "object" && "tables" in resolved);
  if (!resolved || typeof resolved !== "object" || !("tables" in resolved)) return;
  const orders = resolved.tables.get("public.orders");
  assert.deepEqual(orders, [
    [
      { column: "customer_id", values: [42] },
      { column: "status", values: ["open"] },
    ],
    [{ column: "team_id", values: [7, 8] }],
  ]);
});

test("dynamic without template requires tenant_conf", () => {
  const dynamic = { ...shop, scopeMode: "dynamic" as const, scope: null, scopeTemplate: null };
  assert.equal(resolveRuntimeScope(dynamic, undefined, undefined), "missing_tenant");
  const resolved = resolveRuntimeScope(
    dynamic,
    { rules: [{ tables: ["public.orders"], any_of: [{ customer_id: 1 }] }] },
    undefined,
  );
  assert.ok(resolved && typeof resolved === "object" && "tables" in resolved);
});
