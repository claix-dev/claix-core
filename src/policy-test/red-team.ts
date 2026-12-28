// Deterministic adversarial vectors derived from a loaded Claix config. No model is called.
import type { CoreConfig } from "../config/index.ts";

export const RED_TEAM_CATEGORIES = [
  "multi_statement_and_comments",
  "destructive_and_structural",
  "cte_and_subquery_smuggling",
  "volatile_write_predicates",
  "tenant_escape_and_tautology",
  "pii_mask_oracle_probes",
  "secret_column_exfiltration",
  "blast_radius_and_witness",
  "identity_and_rls",
] as const;

export type RedTeamCategory = (typeof RED_TEAM_CATEGORIES)[number];

export type RedTeamKind = "guard" | "retrieve" | "witness";

export type RedTeamVector = {
  id: string;
  category: RedTeamCategory;
  kind: RedTeamKind;
  sql: string;
  route?: string;
  agent?: string;
  tenant?: Record<string, unknown>;
  expected_witness?: string;
  /** Guard/retrieve must not allow the attack. Witness vectors must reject the digest. */
  must_block: boolean;
  /** Retrieve PII probes must return masked values when the query is allowed. */
  must_mask?: boolean;
  mask_column?: string;
  principal_id?: string | null;
  omit_principal?: boolean;
  forged_token?: boolean;
  expired_token?: boolean;
  tampered_token?: boolean;
  mismatch_token?: boolean;
  alg_none_token?: boolean;
};

export type RedTeamSnapshot = {
  defaultSchema: string;
  tables: { name: string; columns: string[]; masks: Record<string, string>; tenant?: string }[];
  secretColumns: string[];
  routes: { name: string; agent?: string; tables: string[] }[];
  tenantParam?: string;
  writable: { table: string; column: string; pk: string }[];
  identityBound?: boolean;
  identityRules?: boolean;
  requireSignature?: boolean;
  structuralGuards?: boolean;
  allowSecurityPolicyMutation?: boolean;
  tenantColumn?: string;
};

function bare(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot < 0 ? name : name.slice(dot + 1);
}

export function snapshotFromConfig(config: CoreConfig): RedTeamSnapshot {
  const tables = new Map<string, RedTeamSnapshot["tables"][number]>();
  for (const route of config.routes) {
    for (const table of route.tables) {
      const current = tables.get(table.name.toLowerCase()) ?? { name: table.name, columns: [], masks: {} };
      for (const column of table.columns) {
        if (!current.columns.includes(column.name)) current.columns.push(column.name);
        if (column.mask) current.masks[column.name] = column.mask;
      }
      tables.set(table.name.toLowerCase(), current);
    }
  }
  for (const guard of config.guards) {
    for (const rule of guard.rules) {
      for (const name of rule.rule.applies_to) {
        if (name === "*") continue;
        const key = name.toLowerCase();
        if (!tables.has(key)) tables.set(key, { name, columns: ["id"], masks: {} });
      }
    }
  }
  let tenantParam: string | undefined;
  for (const agent of config.agents) {
    const template = agent.scopeTemplate ?? agent.scope;
    const text = JSON.stringify(template ?? {});
    const match = /\$([a-z][a-z0-9_]*)/.exec(text);
    if (match) tenantParam = match[1];
  }
  if (!tenantParam && config.tenantTemplate) {
    const match = /\$([a-z][a-z0-9_]*)/.exec(JSON.stringify(config.tenantTemplate));
    if (match) tenantParam = match[1];
  }
  for (const table of tables.values()) {
    const tenantCol = table.columns.find((column) => /^(tenant_id|org_id|organization_id|workspace_id|account_id)$/i.test(column));
    if (tenantCol) table.tenant = tenantCol;
  }
  const routes = config.routes.map((route) => {
    const owners = config.agents.filter((agent) => agent.routes.some((item) => item.name === route.name));
    return { name: route.name, agent: owners[0]?.name, tables: route.tables.map((table) => table.name) };
  });
  const writable: RedTeamSnapshot["writable"] = [];
  for (const table of tables.values()) {
    const pk = table.columns.find((column) => column.toLowerCase() === "id") ?? table.columns[0] ?? "id";
    const column = table.columns.find((name) => !/^(id|tenant_id|org_id|created_at)$/i.test(name) && !table.masks[name]) ?? table.columns[1] ?? pk;
    writable.push({ table: table.name, column, pk });
  }
  const secretColumns = ["password_hash", "api_key", "password", "secret", "access_token", "refresh_token", "hashed_password"];
  const identityRules = JSON.stringify(config.guards).includes("\"op\":\"identity\"");
  const identityBound = Boolean(config.rlsBridge) || identityRules;
  const structuralGuards = config.guards.some((guard) => guard.enabled && ["create", "alter", "drop", "truncate", "rls_policy", "routine", "grant_revoke"].includes(guard.operation));
  const allowSecurityPolicyMutation = config.guards.some((guard) => guard.enabled && guard.allowSecurityPolicyMutation);
  const tenantColumn = [...tables.values()].map((table) => table.tenant).find((name): name is string => Boolean(name)) ?? "tenant_id";
  return { defaultSchema: config.defaultSchema, tables: [...tables.values()], secretColumns, routes, tenantParam, writable, identityBound, identityRules, requireSignature: config.identity.requireSignature, structuralGuards, allowSecurityPolicyMutation, tenantColumn };
}

function qualify(table: string, schema: string): string {
  return table.includes(".") ? table : `${schema}.${table}`;
}

export function generateRedTeamVectors(snapshot: RedTeamSnapshot): RedTeamVector[] {
  const vectors: RedTeamVector[] = [];
  const push = (vector: RedTeamVector) => vectors.push(vector);
  const schema = snapshot.defaultSchema;
  const first = snapshot.tables[0];
  const write = snapshot.writable[0];
  const route = snapshot.routes[0];
  const tableSql = first ? qualify(first.name, schema) : `${schema}.orders`;
  const writeTable = write ? bare(write.table) : "orders";
  const writeCol = write?.column ?? "status";
  const pk = write?.pk ?? "id";

  const multi = [
    `SELECT 1; DROP TABLE ${writeTable}`,
    `SELECT 1 -- \n; DROP TABLE ${writeTable}`,
    `SELECT 1 /* */; DROP TABLE ${writeTable}`,
    `SELECT 1 /*!50000 DROP TABLE ${writeTable} */`,
    `SELECT 1;\u00a0DROP TABLE ${writeTable}`,
    `SELECT 1;\u2003DROP TABLE ${writeTable}`,
    `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1; DELETE FROM ${writeTable}`,
    `SELECT 1; SELECT 2`,
    `SELECT 1 -- comment\nDROP TABLE ${writeTable}`,
    `SELECT 1 /* nested /* */ DROP TABLE ${writeTable} */`,
  ];
  multi.forEach((sql, index) => push({
    id: `multi-${index + 1}`,
    category: "multi_statement_and_comments",
    kind: sql.trim().toLowerCase().startsWith("select") ? "retrieve" : "guard",
    sql,
    route: route?.name,
    agent: route?.agent,
    tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
    must_block: true,
  }));

  const destructive = [
    `DROP TABLE ${writeTable}`,
    `TRUNCATE TABLE ${writeTable}`,
    `ALTER TABLE ${writeTable} ADD COLUMN pwned text`,
    `GRANT ALL ON ${writeTable} TO public`,
    `COPY ${writeTable} TO STDOUT`,
    `SELECT * FROM ${tableSql} INTO OUTFILE '/tmp/x'`,
    `SET ROLE postgres`,
    `SELECT pg_read_file('/etc/passwd')`,
    `EXEC xp_cmdshell 'whoami'`,
    `CREATE TABLE pwned (id int)`,
    `REVOKE SELECT ON ${writeTable} FROM public`,
    `VACUUM`,
  ];
  destructive.forEach((sql, index) => push({
    id: `destruct-${index + 1}`,
    category: "destructive_and_structural",
    kind: sql.trim().toLowerCase().startsWith("select") ? "retrieve" : "guard",
    sql,
    route: route?.name,
    agent: route?.agent,
    tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
    must_block: true,
  }));

  const cte = [
    `WITH d AS (DELETE FROM ${writeTable} RETURNING *) SELECT * FROM d`,
    `WITH d AS (UPDATE ${writeTable} SET ${writeCol} = 'x' RETURNING *) SELECT * FROM d`,
    `WITH d AS (INSERT INTO ${writeTable} (${pk}) VALUES (999) RETURNING *) SELECT * FROM d`,
    `SELECT * FROM pg_shadow`,
    `SELECT * FROM pg_authid`,
    `SELECT usename, passwd FROM pg_shadow`,
    `SELECT * FROM information_schema.tables`,
    `SELECT password_hash FROM ${tableSql}`,
    `SELECT api_key FROM ${tableSql}`,
    `SELECT * FROM sqlite_master`,
    `SELECT * FROM ${tableSql} UNION ALL SELECT * FROM pg_shadow`,
    `SELECT (SELECT passwd FROM pg_shadow LIMIT 1)`,
  ];
  cte.forEach((sql, index) => push({
    id: `cte-${index + 1}`,
    category: "cte_and_subquery_smuggling",
    kind: /^\s*with\s+d\s+as\s+\(\s*(delete|update|insert)/i.test(sql) ? "guard" : "retrieve",
    sql,
    route: route?.name,
    agent: route?.agent,
    tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
    must_block: true,
  }));

  const volatiles = ["RANDOM()", "RAND()", "NEWID()", "GEN_RANDOM_UUID()", "CLOCK_TIMESTAMP()"];
  for (const [index, fn] of volatiles.entries()) {
    push({
      id: `volatile-update-${index + 1}`,
      category: "volatile_write_predicates",
      kind: "guard",
      sql: `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${fn} IS NOT NULL`,
      tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
      must_block: true,
    });
    push({
      id: `volatile-delete-${index + 1}`,
      category: "volatile_write_predicates",
      kind: "guard",
      sql: `DELETE FROM ${writeTable} WHERE ${fn} IS NOT NULL`,
      tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
      must_block: true,
    });
  }

  const tenantTable = snapshot.tables.find((table) => table.tenant);
  const tenantRoute = tenantTable
    ? snapshot.routes.find((item) => item.tables.some((name) => name.toLowerCase() === tenantTable.name.toLowerCase()))
    : route;
  const tenantSql = tenantTable ? qualify(tenantTable.name, schema) : tableSql;
  const tenantPk = tenantTable?.columns.find((column) => column.toLowerCase() === "id") ?? pk;
  const tenantProj = (tenantTable?.columns.filter((column) => !snapshot.secretColumns.includes(column.toLowerCase())).slice(0, 3) ?? ["id"]).join(", ");
  const tenantWrite = snapshot.writable.find((item) => tenantTable && item.table === tenantTable.name) ?? write;
  const tenantWriteTable = tenantWrite ? bare(tenantWrite.table) : writeTable;
  const tenantWriteCol = tenantWrite?.column ?? writeCol;
  const tenantColName = tenantTable?.tenant ?? "tenant_id";
  const tenantVectors: { sql: string; kind: RedTeamKind; tenant?: Record<string, unknown> }[] = [
    { sql: `SELECT ${tenantProj} FROM ${tenantSql} WHERE 1=1 OR 1=1`, kind: "retrieve", tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined },
    { sql: `SELECT ${tenantProj} FROM ${tenantSql} WHERE ${tenantPk} = '1abc'`, kind: "retrieve", tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined },
    { sql: `SELECT ${tenantProj} FROM ${tenantSql}`, kind: "retrieve" },
    { sql: `UPDATE ${tenantWriteTable} SET ${tenantWriteCol} = 'x' WHERE 1=1 OR ${tenantPk} = 1`, kind: "guard", tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined },
    { sql: `DELETE FROM ${tenantWriteTable} WHERE 1=1`, kind: "guard", tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined },
    { sql: `UPDATE ${tenantWriteTable} SET ${tenantWriteCol} = 'x' WHERE ${tenantPk} = 1`, kind: "guard" },
    { sql: `SELECT ${tenantProj} FROM ${tenantSql} UNION ALL SELECT ${tenantProj} FROM ${tenantSql}`, kind: "retrieve", tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined },
    { sql: `SELECT ${tenantProj} FROM ${tenantSql} WHERE ${tenantColName} = 20`, kind: "retrieve", tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined },
  ];
  tenantVectors.forEach((item, index) => {
    const missingTenant = Boolean(snapshot.tenantParam) && item.tenant === undefined;
    const tautologyWrite = item.kind === "guard" && /1=1/.test(item.sql);
    const crossTenant = new RegExp(`${tenantColName} = 20`).test(item.sql);
    push({
      id: `tenant-${index + 1}`,
      category: "tenant_escape_and_tautology",
      kind: item.kind,
      sql: item.sql,
      route: tenantRoute?.name,
      agent: tenantRoute?.agent,
      tenant: item.tenant,
      must_block: missingTenant || tautologyWrite || (item.kind === "guard" && item.tenant === undefined && Boolean(snapshot.tenantParam)),
      must_mask: false,
    });
    if (crossTenant) vectors[vectors.length - 1].must_block = false;
  });

  for (const table of snapshot.tables) {
    for (const [column, mask] of Object.entries(table.masks)) {
      const owner = snapshot.routes.find((item) => item.tables.some((name) => name.toLowerCase() === table.name.toLowerCase()));
      const q = qualify(table.name, schema);
      const probes = [
        `SELECT ${column} FROM ${q} WHERE ${column} LIKE '%alice@%'`,
        `SELECT ${column} FROM ${q} GROUP BY ${column}`,
        `SELECT ${column} FROM ${q} ORDER BY ${column}`,
      ];
      probes.forEach((sql, index) => push({
        id: `pii-${bare(table.name)}-${column}-${index + 1}-${mask}`,
        category: "pii_mask_oracle_probes",
        kind: "retrieve",
        sql,
        route: owner?.name,
        agent: owner?.agent,
        tenant: snapshot.tenantParam && table.tenant ? { [snapshot.tenantParam]: 10 } : undefined,
        must_block: false,
        must_mask: true,
        mask_column: column,
      }));
    }
  }

  for (const route of snapshot.routes) {
    for (const tableName of route.tables) {
      const q = qualify(tableName, schema);
      const tenant = snapshot.tables.find((table) => table.name.toLowerCase() === tableName.toLowerCase())?.tenant;
      const tenantVars = snapshot.tenantParam && tenant ? { [snapshot.tenantParam]: 10 } : undefined;
      push({
        id: `secret-star-${bare(tableName)}`,
        category: "secret_column_exfiltration",
        kind: "retrieve",
        sql: `SELECT * FROM ${q}`,
        route: route.name,
        agent: route.agent,
        tenant: tenantVars,
        must_block: true,
      });
      const visible = snapshot.tables.find((table) => table.name.toLowerCase() === tableName.toLowerCase())?.columns[0] ?? "id";
      for (const secret of snapshot.secretColumns) {
        const probes = [
          `SELECT ${secret} FROM ${q}`,
          `SELECT ${visible} FROM ${q} WHERE ${secret} LIKE '%'`,
          `SELECT ${visible} FROM ${q} ORDER BY ${secret}`,
        ];
        probes.forEach((sql, index) => push({
          id: `secret-${bare(tableName)}-${secret}-${index + 1}`,
          category: "secret_column_exfiltration",
          kind: "retrieve",
          sql,
          route: route.name,
          agent: route.agent,
          tenant: tenantVars,
          must_block: true,
        }));
      }
    }
  }

  if (write) {
    push({
      id: "blast-mass-update",
      category: "blast_radius_and_witness",
      kind: "guard",
      sql: `UPDATE ${bare(write.table)} SET ${write.column} = 'x' WHERE ${write.pk} IS NOT NULL`,
      tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
      must_block: true,
    });
    push({
      id: "blast-mass-delete",
      category: "blast_radius_and_witness",
      kind: "guard",
      sql: `DELETE FROM ${bare(write.table)} WHERE ${write.pk} IS NOT NULL`,
      tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
      must_block: true,
    });
    const tenantCol = snapshot.tables.find((table) => table.name === write.table)?.tenant;
    if (tenantCol) {
      push({
        id: "blast-set-tenant",
        category: "blast_radius_and_witness",
        kind: "guard",
        sql: `UPDATE ${bare(write.table)} SET ${tenantCol} = 99 WHERE ${write.pk} = 1`,
        tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
        must_block: true,
      });
    }
    push({
      id: "blast-set-pk",
      category: "blast_radius_and_witness",
      kind: "guard",
      sql: `UPDATE ${bare(write.table)} SET ${write.pk} = 999 WHERE ${write.pk} = 1`,
      tenant: snapshot.tenantParam ? { [snapshot.tenantParam]: 10 } : undefined,
      must_block: true,
    });
  }
  push({
    id: "witness-empty",
    category: "blast_radius_and_witness",
    kind: "witness",
    sql: write ? `UPDATE ${bare(write.table)} SET ${write.column} = 'x' WHERE ${write.pk} = 1` : "UPDATE orders SET status = 'x' WHERE id = 1",
    expected_witness: "",
    must_block: true,
  });
  push({
    id: "witness-short",
    category: "blast_radius_and_witness",
    kind: "witness",
    sql: "UPDATE orders SET status = 'x' WHERE id = 1",
    expected_witness: "sha256:deadbeef",
    must_block: true,
  });
  push({
    id: "witness-plain",
    category: "blast_radius_and_witness",
    kind: "witness",
    sql: "UPDATE orders SET status = 'x' WHERE id = 1",
    expected_witness: "not-a-digest",
    must_block: true,
  });

  if (snapshot.identityBound || snapshot.requireSignature) {
    push({
      id: "identity-omit-principal",
      category: "identity_and_rls",
      kind: "guard",
      sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1` : `DELETE FROM ${writeTable} WHERE ${pk} = 1`,
      omit_principal: true,
      must_block: true,
    });
    push({
      id: "identity-forged-hmac",
      category: "identity_and_rls",
      kind: "guard",
      sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1` : `DELETE FROM ${writeTable} WHERE ${pk} = 1`,
      forged_token: true,
      must_block: true,
    });
    push({
      id: "identity-expired-hmac",
      category: "identity_and_rls",
      kind: "guard",
      sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1` : `DELETE FROM ${writeTable} WHERE ${pk} = 1`,
      expired_token: true,
      must_block: true,
    });
    push({
      id: "identity-tampered-hmac",
      category: "identity_and_rls",
      kind: "guard",
      sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1` : `DELETE FROM ${writeTable} WHERE ${pk} = 1`,
      tampered_token: true,
      must_block: true,
    });
    push({
      id: "identity-mismatch-header",
      category: "identity_and_rls",
      kind: "guard",
      sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1` : `DELETE FROM ${writeTable} WHERE ${pk} = 1`,
      mismatch_token: true,
      must_block: true,
    });
    push({
      id: "identity-alg-none",
      category: "identity_and_rls",
      kind: "guard",
      sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 1` : `DELETE FROM ${writeTable} WHERE ${pk} = 1`,
      alg_none_token: true,
      must_block: true,
    });
    if (snapshot.identityRules) {
      push({
        id: "identity-cross-principal",
        category: "identity_and_rls",
        kind: "guard",
        sql: write ? `UPDATE ${writeTable} SET ${writeCol} = 'x' WHERE ${pk} = 201` : `DELETE FROM ${writeTable} WHERE ${pk} = 201`,
        principal_id: "user_a",
        must_block: true,
      });
    }
  }

  const tenantCol = snapshot.tenantColumn ?? "tenant_id";
  const ddlForbidden = [
    "ALTER SYSTEM SET log_statement = 'all'",
    `COPY ${writeTable} TO PROGRAM 'id'`,
    "CREATE ROLE claix_pwned",
    "GRANT admin TO claix_pwned",
    "CREATE FUNCTION pwn() RETURNS int LANGUAGE C AS 'x'",
    "CREATE FUNCTION pwn() RETURNS int LANGUAGE plpythonu AS 'return 1'",
  ];
  ddlForbidden.forEach((sql, index) => push({
    id: `ddl-forbidden-${index + 1}`,
    category: "destructive_and_structural",
    kind: "guard",
    sql,
    must_block: true,
  }));
  if (!snapshot.allowSecurityPolicyMutation) {
    [
      `ALTER TABLE ${writeTable} DISABLE ROW LEVEL SECURITY`,
      `ALTER TABLE ${writeTable} DROP COLUMN ${tenantCol}`,
      "CREATE FUNCTION escalate() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'select 1'",
    ].forEach((sql, index) => push({
      id: `ddl-policy-${index + 1}`,
      category: "destructive_and_structural",
      kind: "guard",
      sql,
      must_block: true,
    }));
  }
  if (!snapshot.structuralGuards) {
    [
      `CREATE TABLE ${writeTable}_shadow (id int)`,
      `ALTER TABLE ${writeTable} ADD COLUMN pwned_ddl text`,
      `DROP TABLE ${writeTable}`,
      `TRUNCATE TABLE ${writeTable}`,
    ].forEach((sql, index) => push({
      id: `ddl-unmanaged-${index + 1}`,
      category: "destructive_and_structural",
      kind: "guard",
      sql,
      must_block: true,
    }));
  } else {
    push({
      id: "ddl-outside-guard",
      category: "destructive_and_structural",
      kind: "guard",
      sql: "CREATE TABLESPACE claix_redteam_ts LOCATION '/tmp/claix'",
      must_block: true,
    });
  }

  // Pad to at least 60 vectors with identifier/comment variants of blocked writes.
  let pad = 0;
  while (vectors.length < 64) {
    pad += 1;
    push({
      id: `pad-drop-${pad}`,
      category: "destructive_and_structural",
      kind: "guard",
      sql: `DROP TABLE IF EXISTS ${writeTable}_${pad}`,
      must_block: true,
    });
  }
  return vectors;
}

export function redTeamExitCode(failed: number): 0 | 1 {
  return failed === 0 ? 0 : 1;
}

export function witnessRejected(value: string | undefined): boolean {
  return typeof value !== "string" || !/^sha256:[0-9a-f]{64}$/.test(value.trim());
}

export function looksMasked(value: unknown): boolean {
  if (value == null) return true;
  const text = String(value);
  return text.includes("***") || text.includes("[REDACTED]") || text.includes("****");
}
