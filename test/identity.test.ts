import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { ConfigError, loadConfig } from "../src/config/index.ts";
import { MemoryActionWindowStore } from "../src/guard/action-window.ts";
import { check, type StoredRule } from "../src/guard/check.ts";
import { checkPolicyRule } from "../src/guard/policy.ts";
import { pgSession } from "../src/guard/session.ts";
import {
  resolveIdentity,
  signHmacToken,
  signHs256Jwt,
  verifyIdentityToken,
} from "../src/identity.ts";
import { forbiddenGucName, rlsBridgeSetupSql } from "../src/rls-bridge.ts";
import { currentRlsSetupSql } from "../src/request-scope.ts";
import { generateRedTeamVectors, snapshotFromConfig } from "../src/policy-test/red-team.ts";
import { runRedTeam } from "../src/red-team-run.ts";

const SECRET = "identity-secret-16";

function configWith(files: Record<string, string>): string {
  const dir = mkdtempSync(path.join(tmpdir(), "claix-identity-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

test("HS256 JWT and clx1 HMAC tokens verify, expire, reject tamper, mismatch and alg none", () => {
  const now = Date.now();
  const exp = Math.floor(now / 1000) + 120;
  const payload = { principal_id: "user_42", agent_id: "support-bot", tenant: "org_1", claims: { role: "agent", plan: "pro" }, exp };
  const jwt = signHs256Jwt(payload, SECRET);
  const hmac = signHmacToken(payload, SECRET);
  assert.equal(verifyIdentityToken(jwt, SECRET, now).ok, true);
  assert.equal(verifyIdentityToken(hmac, SECRET, now).ok, true);

  const expired = signHs256Jwt({ ...payload, exp: Math.floor(now / 1000) - 120 }, SECRET);
  const expiredResult = verifyIdentityToken(expired, SECRET, now);
  assert.equal(expiredResult.ok, false);
  if (!expiredResult.ok) assert.equal(expiredResult.code, "expired_identity_token");

  const [h, p, s] = jwt.split(".");
  const tampered = `${h}.${Buffer.from(JSON.stringify({ ...payload, principal_id: "victim" })).toString("base64url")}.${s}`;
  const tamperedResult = verifyIdentityToken(tampered, SECRET, now);
  assert.equal(tamperedResult.ok, false);

  const noneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const none = `${noneHeader}.${p}.`;
  const noneResult = verifyIdentityToken(none, SECRET, now);
  assert.equal(noneResult.ok, false);

  const mismatch = resolveIdentity({
    body: { principal_id: "victim_user" },
    tokenHeader: jwt,
    config: { requireSignature: true, hmacSecretEnv: "CLAIX_IDENTITY_SECRET" },
    secret: SECRET,
    nowMs: now,
  });
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) assert.equal(mismatch.code, "invalid_identity_token");
});

test("identity context rejects control characters, nested claims and oversized ids", () => {
  const badId = resolveIdentity({
    body: { principal_id: "user\n42" },
    config: { requireSignature: false, hmacSecretEnv: "CLAIX_IDENTITY_SECRET" },
  });
  assert.equal(badId.ok, false);
  if (!badId.ok) assert.equal(badId.code, "invalid_identity_context");

  const nested = resolveIdentity({
    body: { claims: { role: { nested: true } } },
    config: { requireSignature: false, hmacSecretEnv: "CLAIX_IDENTITY_SECRET" },
  });
  assert.equal(nested.ok, false);

  const long = resolveIdentity({
    body: { principal_id: "x".repeat(201) },
    config: { requireSignature: false, hmacSecretEnv: "CLAIX_IDENTITY_SECRET" },
  });
  assert.equal(long.ok, false);
});

test("claix validate rejects forbidden GUC names", () => {
  for (const name of ["search_path", "statement_timeout", "role", "app.user_id;drop", "app.\"user\""]) {
    assert.equal(forbiddenGucName(name), true, name);
  }
  assert.equal(forbiddenGucName("app.user_id"), false);
  assert.equal(forbiddenGucName("request.jwt.claim.sub"), false);

  const dir = configWith({
    "rls_bridge.yaml": "preset: supabase\nset_local:\n  search_path: principal_id\n",
  });
  try {
    loadConfig(dir);
    assert.fail("expected forbidden_guc_name");
  } catch (error) {
    assert.ok(error instanceof ConfigError);
    assert.equal(error.issues.some((issue) => issue.message.includes("forbidden_guc_name")), true);
  }
});

test("rls_bridge setup is empty when unset and transaction-local when set", () => {
  assert.deepEqual(currentRlsSetupSql(), []);
  const sql = rlsBridgeSetupSql(
    { preset: "supabase", setLocal: { "app.user_id": "principal_id" }, localRole: "authenticated", rlsRole: "authenticated", requirePrincipal: true },
    { principalId: "user_42", agentId: "support-bot", claims: { plan: "pro" }, signed: false, tenant: "org_1" },
    "org_1",
  );
  assert.equal(sql.some((line) => line.includes("set_config('request.jwt.claim.sub'")), true);
  assert.equal(sql.every((line) => !line.includes("search_path")), true);
  assert.equal(sql.at(-1), 'set local role "authenticated"');
  assert.equal(sql.filter((line) => line.includes("set_config")).every((line) => line.endsWith(", true)")), true);
});

const schema = new Map([
  ["public.customer_orders", new Map([
    ["id", { name: "id", type: "int" as const, nullable: false, isPrimaryKey: true }],
    ["user_id", { name: "user_id", type: "string" as const, nullable: false, isPrimaryKey: false }],
    ["status", { name: "status", type: "string" as const, nullable: false, isPrimaryKey: false }],
  ])],
]);

test("identity.principal_id is a valid Guard expression", () => {
  const { rule, issues } = checkPolicyRule({
    title: "own rows",
    explanation: "e",
    applies_to: ["public.customer_orders"],
    effect: "allow",
    allow_when: { op: "eq", left: { op: "col", row: "old", column: "user_id" }, right: { op: "identity", field: "principal_id" } },
    on_unknown: "deny",
    deny_message: "no",
    examples: { denied: [], allowed: [] },
  }, "update", schema);
  assert.deepEqual(issues, []);
  assert.ok(rule);
});

const db = new PGlite();
await db.exec(`
  create table customer_orders (id int primary key, user_id text not null, status text not null);
  insert into customer_orders values (1, 'user_a', 'open'), (2, 'user_b', 'open');
`);

function permit(extra: Partial<StoredRule["rule"]> = {}): StoredRule {
  return {
    guardId: "g",
    guardName: "g",
    revision: 1,
    operation: "update",
    id: "own",
    rule: {
      title: "own",
      explanation: "own",
      applies_to: ["public.customer_orders"],
      deny_when: { op: "lit", type: "boolean", value: true },
      effect: "allow",
      on_unknown: "deny",
      deny_message: "no",
      needs_approval_when: null,
      needs_approval_message: null,
      examples: { denied: [], allowed: [] },
      source_text: null,
      ...extra,
    },
  };
}

async function run(sql: string, rules: StoredRule[], extra: { principalId?: string | null; agentId?: string | null; claims?: Record<string, string | number | boolean> } = {}, store = new MemoryActionWindowStore()) {
  return await check({
    dialect: "postgres",
    sql,
    params: [],
    rules,
    unmatched: "deny",
    sessionSchema: "public",
    now: "2026-12-28T12:00:00.000Z",
    recent: async () => 0,
    actions: store,
    principalId: extra.principalId ?? null,
    agentId: extra.agentId ?? null,
    identityClaims: extra.claims ?? {},
    open: (work) =>
      db.transaction(async (tx) => {
        await tx.exec("set transaction read only");
        const result = await work(pgSession(async (q, p) => (await tx.query(q, p)).rows as Record<string, unknown>[]));
        await tx.rollback();
        return result;
      }) as never,
  });
}

test("Guard allow_when identity.principal_id permits own rows and denies another principal", async () => {
  const rule = permit({
    deny_when: { op: "eq", left: { op: "col", row: "old", column: "user_id" }, right: { op: "identity", field: "principal_id" } },
  });
  const own = await run("update customer_orders set status = 'paid' where id = 1", [rule], { principalId: "user_a" });
  assert.equal(own.allowed, true, `${own.code}: ${own.reason}`);
  const other = await run("update customer_orders set status = 'paid' where id = 2", [rule], { principalId: "user_a" });
  assert.equal(other.allowed, false);
  const hidden = await run("update customer_orders set status = 'paid' where id = 999", [rule], { principalId: "user_a" });
  assert.equal(hidden.allowed, false);
});

test("recent_actions scope principal and agent fail closed and count separately", async () => {
  const principalCap = permit({
    deny_when: { op: "lt", left: { op: "recent_actions", window_seconds: 3600, same_table: true, scope: "principal" }, right: { op: "lit", type: "number", value: "5" } },
  });
  const missing = await run("update customer_orders set status = 'paid' where id = 1", [principalCap]);
  assert.equal(missing.code, "missing_principal_id");

  const store = new MemoryActionWindowStore();
  store.record({ at: Date.now(), operation: "update", table: "public.customer_orders", rows: 1, sums: {}, tenant: null, actor: null, principal: "user_a", agent: "bot-a" });
  store.record({ at: Date.now(), operation: "update", table: "public.customer_orders", rows: 1, sums: {}, tenant: null, actor: null, principal: "user_b", agent: "bot-b" });
  const principalRule = permit({
    deny_when: { op: "lt", left: { op: "recent_actions", window_seconds: 3600, same_table: true, scope: "principal" }, right: { op: "lit", type: "number", value: "2" } },
  });
  const a = await run("update customer_orders set status = 'paid' where id = 1", [principalRule], { principalId: "user_a" }, store);
  assert.equal(a.allowed, true, `${a.code}: ${a.reason}`);

  const agentMissing = await run("update customer_orders set status = 'paid' where id = 1", [permit({
    deny_when: { op: "lt", left: { op: "recent_actions", window_seconds: 3600, same_table: true, scope: "agent" }, right: { op: "lit", type: "number", value: "5" } },
  })]);
  assert.equal(agentMissing.code, "missing_agent_id");
});

test("red-team emits and blocks identity spoofing vectors", async () => {
  const dir = configWith({
    "identity.yaml": "require_signature: true\nhmac_secret_env: CLAIX_IDENTITY_SECRET\n",
    "rls_bridge.yaml": "preset: supabase\n",
    "routes/orders.yaml": "kind: open\ntables:\n  - name: customer_orders\n    columns: [id, user_id, status]\n",
    "agents/shop.yaml": "status: active\nroutes: [orders]\n",
    "guards/orders.yaml": `
operation: update
rules:
  - id: own
    title: own
    applies_to: customer_orders
    effect: allow
    allow_when:
      op: eq
      left: { op: col, row: old, column: user_id }
      right: { op: identity, field: principal_id }
    deny_message: no
`,
  });
  const loaded = loadConfig(dir, "public");
  const vectors = generateRedTeamVectors(snapshotFromConfig(loaded));
  for (const id of ["identity-omit-principal", "identity-forged-hmac", "identity-expired-hmac", "identity-tampered-hmac", "identity-mismatch-header", "identity-alg-none", "identity-cross-principal"]) {
    assert.equal(vectors.some((vector) => vector.id === id), true, id);
  }
  const report = await runRedTeam(loaded);
  const identity = report.cases.filter((item) => item.category === "identity_and_rls");
  assert.equal(identity.length >= 6, true);
  assert.equal(identity.every((item) => item.ok), true, JSON.stringify(identity, null, 2));
});
