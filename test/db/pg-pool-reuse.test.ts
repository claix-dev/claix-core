// Reused PostgreSQL pool: the same parameterized query must survive five rounds
// on one connection. CLAIX_E2E=1, or a reachable local Docker Postgres.
import assert from "node:assert/strict";
import test from "node:test";
import postgres from "postgres";
import {
  closeAllTargets,
  disablePersistentPools,
  enablePersistentPools,
  type Target,
  withPostgres,
  withPostgresWrite,
} from "../../src/db/target.ts";

const ADMIN = process.env.CLAIX_E2E_PG_ADMIN_URL ?? "postgres://shop_owner:shop_owner_dev@127.0.0.1:5432/shop";

async function postgresUp(): Promise<boolean> {
  const sql = postgres(ADMIN, { max: 1, connect_timeout: 2, idle_timeout: 1, prepare: false, onnotice: () => {} });
  try {
    await sql`select 1`;
    return true;
  } catch {
    return false;
  } finally {
    await sql.end({ timeout: 1 }).catch(() => {});
  }
}

const live = process.env.CLAIX_E2E === "1" || await postgresUp();

function target(): Target {
  return {
    settings: {
      engine: "postgres",
      host: "127.0.0.1",
      port: 5432,
      database: "shop",
      user: "shop_owner",
      password: "shop_owner_dev",
      ssl: "disable",
      ca: null,
      schema: "public",
    },
    policy: { allowPrivate: true, allowMetadata: true },
  };
}

test("postgres pool max:1 repeats the same parameterized query without 26000", { skip: !live }, async () => {
  enablePersistentPools({ max: 1 });
  const db = target();
  try {
    for (let i = 0; i < 5; i += 1) {
      const rows = await withPostgres(db, {
        application: "claix-retrieve",
        statementTimeoutMs: 5_000,
        budgetMs: 8_000,
        setup: ["set local search_path = public"],
      }, (query) => query("select $1::int as n, $2::text as label", [i + 1, `round-${i + 1}`]));
      assert.equal(Number(rows[0]?.n), i + 1);
      assert.equal(rows[0]?.label, `round-${i + 1}`);
    }

    for (let i = 0; i < 5; i += 1) {
      const result = await withPostgresWrite(db, async (run) => {
        await run("begin");
        const selected = await run("select $1::int as n", [i + 10]);
        await run("commit");
        return selected;
      });
      assert.equal(Number(result.rows[0]?.n), i + 10);
    }

    await assert.rejects(() => withPostgresWrite(db, async (run) => {
      await run("begin");
      await run("select 1");
      throw new Error("boom");
    }));
    const clean = await withPostgresWrite(db, async (run) => {
      await run("begin");
      const selected = await run("select current_setting('transaction_read_only') as ro, current_setting('transaction_isolation') as iso");
      await run("commit");
      return selected;
    });
    assert.equal(clean.rows[0]?.ro, "off");
    assert.match(String(clean.rows[0]?.iso), /read committed/i);
  } catch (error) {
    const code = String((error as { code?: unknown })?.code ?? "");
    const message = error instanceof Error ? error.message : String(error);
    assert.notEqual(code, "26000", message);
    assert.doesNotMatch(message, /prepared statement .* does not exist/i);
    throw error;
  } finally {
    await closeAllTargets();
    disablePersistentPools();
  }
});
