import { parsePg } from "../pg.ts";
import type { Session } from "../session.ts";
import { type Analysis, Denied } from "../types.ts";
import { ident } from "./emit-sql.ts";
import { failRollback, MAX_SQL_BYTES, type RollbackArtifact } from "./types.ts";

type Node = Record<string, unknown>;
type Name = { schema: string; name: string };
type Context = { decisionId: string; capturedAt: string; maxRows: number };
type Structural = Extract<Analysis, { kind: "structural" }>;
type Read = NonNullable<Session["rollbackRead"]>;
type Relation = Name & { oid: string; owner: string; kind: string };
type Column = {
  name: string;
  num: number;
  type: string;
  default_sql: string | null;
  required: boolean;
  plain: boolean;
};
type Inverse = { statements: string[]; loss?: string };

const object = (value: unknown): Node =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Node : {};
const list = (value: unknown): unknown[] => Array.isArray(value) ? value : [];
const text = (value: unknown): string => typeof value === "string" ? value : "";
const literal = (value: string): string => `E'${value.replaceAll("\\", "\\\\").replaceAll("'", "''")}'`;
const fq = (o: Name): string => `${ident(o.schema)}.${ident(o.name)}`;
const oid = (value: unknown): string => {
  const s = text(value);
  if (!/^[1-9]\d{0,9}$/.test(s)) unsupported();
  return s;
};
const identifier = (value: unknown): string => {
  if (typeof value !== "string" || !value || value.includes("\0")) unsupported();
  return value;
};
function unsupported(
  detail = "La forma de esta sentencia o sus dependencias no permiten un rollback estructural seguro.",
): never {
  failRollback("rollback_unsupported_ddl", detail);
}
function name(schema: unknown, relation: unknown): Name {
  if (!schema) unsupported("Structural rollback needs explicit schema-qualified names.");
  const s = identifier(schema);
  if (s.startsWith("pg_") || s === "information_schema") unsupported();
  return { schema: s, name: identifier(relation) };
}
function range(value: unknown): Name {
  const r = object(value);
  if (r.catalogname || r.relpersistence !== "p") unsupported();
  return name(r.schemaname, r.relname);
}
function dropName(value: unknown): Name {
  const parts = list(object(object(value).List).items);
  if (parts.length !== 2) unsupported("Structural rollback needs explicit schema-qualified names.");
  return name(object(object(parts[0]).String).sval, object(object(parts[1]).String).sval);
}

const catalog = `pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace`;
const extensionMember = `EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE
  d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = c.oid AND d.deptype IN ('e','x','P','S'))`;
const isolated = `NOT c.relispartition AND NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_inherits h WHERE c.oid IN (h.inhrelid, h.inhparent))`;
const ordinary = `c.relpersistence = 'p' AND ${isolated} AND NOT (${extensionMember})`;
const relationMeta = `c.relacl IS NULL AND pg_catalog.obj_description(c.oid, 'pg_class') IS NULL
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_seclabel s WHERE s.classoid = 'pg_catalog.pg_class'::pg_catalog.regclass AND s.objoid = c.oid)`;
const plainTable = `NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND NOT c.relhasrules
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger tr WHERE tr.tgrelid = c.oid AND NOT tr.tgisinternal)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication_rel p WHERE p.prrelid = c.oid)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication_namespace p WHERE p.pnnspid = c.relnamespace)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication p WHERE p.puballtables)
  AND c.relreplident = 'd' AND c.reloptions IS NULL AND c.reltablespace = 0 AND c.reloftype = 0
  AND c.relam = (SELECT oid FROM pg_catalog.pg_am WHERE amname = 'heap')`;

const noEventTriggers = `NOT EXISTS (SELECT 1 FROM pg_catalog.pg_event_trigger WHERE evtenabled <> 'D')`;
const whereName = (o: Name): string => `n.nspname = ${literal(o.schema)} AND c.relname = ${literal(o.name)}`;
const byName = (o: Name, cond = "true"): string =>
  `EXISTS (SELECT 1 FROM ${catalog} WHERE ${whereName(o)} AND (${cond}))`;
const target = (o: Name, kind: string): string => byName(o, `c.relkind = ${literal(kind)} AND ${ordinary}`);
const same = (o: Relation, from: Name = o): string =>
  byName(from, `c.oid = ${o.oid} AND c.relkind = ${literal(o.kind)} AND ${ordinary}`);
const must = (condition: string, reason: string): string =>
  `IF NOT (${condition}) THEN RAISE EXCEPTION ${literal(`Claix rollback: ${reason}`)}; END IF;`;
const lock = (table: Name): string => `LOCK TABLE ONLY ${fq(table)} IN ACCESS EXCLUSIVE MODE;`;

async function relation(read: Read, o: Name, kind?: string): Promise<Relation | null> {
  const [row] = await read(
    `SELECT c.oid::text AS oid, c.relkind::text AS kind, pg_catalog.pg_get_userbyid(c.relowner)::text AS owner,
       (${ordinary}) AS ordinary FROM ${catalog} WHERE n.nspname = $1 AND c.relname = $2`,
    [o.schema, o.name],
  );
  if (!row) {
    if (kind) unsupported("El objeto original no existe con ese nombre y esquema.");
    return null;
  }
  if (kind && (row.kind !== kind || row.ordinary !== true)) unsupported();
  return { ...o, oid: oid(row.oid), owner: identifier(row.owner), kind: text(row.kind) };
}

const columnPlain = `a.attislocal AND a.attinhcount = 0 AND a.attidentity = '' AND a.attgenerated = ''
  AND a.attacl IS NULL AND a.attoptions IS NULL AND a.attfdwoptions IS NULL
  AND (a.attstattarget IS NULL OR a.attstattarget = -1)
  AND a.attstorage = t.typstorage AND a.attcompression = '' AND a.attcollation = t.typcollation
  AND pg_catalog.col_description(a.attrelid, a.attnum) IS NULL
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_seclabel s
    WHERE s.classoid = 'pg_catalog.pg_class'::pg_catalog.regclass AND s.objoid = a.attrelid AND s.objsubid = a.attnum)
  AND t.typnamespace = 'pg_catalog'::pg_catalog.regnamespace`;

async function columns(read: Read, rel: Relation): Promise<Column[]> {
  return (await read(
    `SELECT a.attname::text AS name, a.attnum AS num, pg_catalog.format_type(a.atttypid, a.atttypmod) AS type,
       a.attnotnull AS required, (${columnPlain}) AS plain,
       pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS default_sql
     FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
     LEFT JOIN pg_catalog.pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
     WHERE a.attrelid = $1::pg_catalog.oid AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`,
    [rel.oid],
  )).map((row) => {
    const num = Number(row.num);
    if (!Number.isInteger(num) || num < 1 || num > 1600) unsupported();
    return {
      name: identifier(row.name),
      num,
      type: identifier(row.type),
      default_sql: row.default_sql === null ? null : identifier(row.default_sql),
      required: row.required === true,
      plain: row.plain === true,
    };
  });
}

const columnExists = (rel: string, col: string, extra = "true"): string =>
  `EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = ${rel} AND a.attnum > 0
    AND NOT a.attisdropped AND a.attname = ${literal(col)} AND (${extra}))`;
const onlyColumnDefault = (rel: string, num: string): string =>
  `NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
    WHERE d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = ${rel} AND d.refobjsubid = ${num}
      AND NOT (d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_attrdef a WHERE a.oid = d.objid AND a.adrelid = ${rel} AND a.adnum = ${num})))`;

// A DROP RESTRICT can still remove automatically dependent objects. Allow only the
// objects reconstructed here (or intrinsic implementation objects), and check
// dependencies on the row type and its array as well as on the relation itself.
const relationDependents = (kind: "table" | "view"): string => {
  const local = kind === "table"
    ? `
    OR (d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_attrdef a WHERE a.oid = d.objid AND a.adrelid = c.oid))
    OR (d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.oid = d.objid AND k.conrelid = c.oid AND k.contype IN ('c','p','u')))
    OR (d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND (d.objid = c.reltoastrelid OR EXISTS
      (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid = d.objid AND i.indrelid = c.oid)))`
    : `OR (d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.oid = d.objid AND r.ev_class = c.oid AND r.rulename = '_RETURN'))`;
  return `NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE
    d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = c.oid AND NOT
    ((d.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND d.objid = c.reltype) ${local}))
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_type t JOIN pg_catalog.pg_depend d ON d.refobjid IN (t.oid, t.typarray)
      WHERE t.oid = c.reltype AND d.refclassid = 'pg_catalog.pg_type'::pg_catalog.regclass
      AND NOT (d.classid = 'pg_catalog.pg_type'::pg_catalog.regclass AND d.objid = t.typarray))`;
};
const indexPlain = `c.reltablespace = 0 AND i.indisvalid AND i.indisready AND i.indislive
  AND NOT i.indisclustered AND NOT i.indisreplident AND ${relationMeta} AND ${ordinary}`;
const indexExternal = `NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE
  d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = c.oid)
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conindid = c.oid)`;
const constraintPlain = `k.conislocal AND k.coninhcount = 0 AND k.conparentid = 0 AND k.contype IN ('c','p','u','f')
  AND pg_catalog.obj_description(k.oid, 'pg_constraint') IS NULL
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
    WHERE d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND d.objid = k.oid AND d.deptype IN ('e','x','P','S'))
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE
    (d.refclassid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND d.refobjid = k.oid AND NOT (
      d.deptype = 'i' AND ((k.contype IN ('p','u') AND d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = k.conindid)
        OR (k.contype = 'f' AND d.classid = 'pg_catalog.pg_trigger'::pg_catalog.regclass AND EXISTS
          (SELECT 1 FROM pg_catalog.pg_trigger tr WHERE tr.oid = d.objid AND tr.tgisinternal AND tr.tgconstraint = k.oid)))))
    OR (k.contype IN ('p','u') AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = k.conindid))
  AND (k.contype NOT IN ('p','u') OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
    WHERE c.oid = k.conindid AND ${indexPlain}
      AND c.reloptions IS NULL AND c.relname = k.conname))`;
const constraintExists = (rel: Relation, key: string, extra = "true"): string =>
  `EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid = ${rel.oid} AND k.conname = ${
    literal(key)
  } AND (${extra}))`;

async function predicate(read: Read, cond: string): Promise<void> {
  if ((await read(`SELECT (${cond}) AS ok`, []))[0]?.ok !== true) unsupported();
}

// Catalog deparsers render current names. Do not silently bind a restored
// definition to an object that subsequently took a dependency's old name.
async function dependencyChecks(read: Read, rel: Relation, from: string, extra: unknown[] = []): Promise<string[]> {
  const deps = await read(
    `SELECT d.classid::text AS classid, d.objid::text AS objid, d.subid, id.identity
     FROM (SELECT DISTINCT d.refclassid AS classid, d.refobjid AS objid, d.refobjsubid AS subid
       FROM pg_catalog.pg_depend d WHERE (${from})
       AND NOT (d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.refobjid = $1::pg_catalog.oid)
       ORDER BY 1, 2, 3 LIMIT 129) d
     CROSS JOIN LATERAL pg_catalog.pg_identify_object(d.classid, d.objid, d.subid) id`,
    [rel.oid, ...extra],
  );
  if (deps.length > 128) unsupported();
  return deps.map((d) => {
    const subid = Number(d.subid);
    if (!Number.isInteger(subid) || Math.abs(subid) > 1600) unsupported();
    return must(
      `EXISTS (SELECT 1 FROM pg_catalog.pg_identify_object(${oid(d.classid)}, ${oid(d.objid)}, ${subid}) id
      WHERE id.identity = ${literal(identifier(d.identity))})`,
      "a definition dependency changed",
    );
  });
}

// A recreated relation must have the original owner. Reject explicit ACLs
// rather than silently restoring a different security policy.
const ownerCheck = (rel: Relation, objtype: "r" | "i"): string =>
  must(
    `CURRENT_USER = ${literal(rel.owner)}${
      objtype === "i" ? "" : ` AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_default_acl a WHERE a.defaclrole = CURRENT_USER::pg_catalog.regrole
      AND a.defaclobjtype = 'r' AND (a.defaclnamespace = 0 OR a.defaclnamespace =
        (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = ${literal(rel.schema)})))`
    }`,
    "recreation requires the original owner and compatible default privileges",
  );

async function create(read: Read, tag: string, body: Node, o: Name): Promise<Inverse> {
  if (body.if_not_exists) unsupported("IF NOT EXISTS puede ocultar que la creación no ejecutó ningún cambio.");
  if (await relation(read, o)) unsupported("Ya existe un objeto con el nombre que se quiere crear.");
  const checkTarget = (kind: string, extra: string) =>
    must(
      target(o, kind) + ` AND ${byName(o, extra)}`,
      "created object or its dependencies do not match",
    );
  if (tag === "ViewStmt") {
    if (body.replace) unsupported();
    const aliases = list(body.aliases).map((part) => identifier(object(object(part).String).sval));
    return {
      statements: [
        lock(o),
        checkTarget(
          "v",
          `${relationMeta} AND ${relationDependents("view")}
        ${
            aliases.length
              ? `AND (SELECT ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid
          AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum)) = ARRAY[${aliases.map(literal).join(", ")}]`
              : ""
          }
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
          AND (a.attacl IS NOT NULL OR a.atthasdef OR pg_catalog.col_description(c.oid, a.attnum) IS NOT NULL))
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class = c.oid AND r.rulename <> '_RETURN')
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger tr WHERE tr.tgrelid = c.oid)`,
        ),
        `DROP VIEW ${fq(o)} RESTRICT;`,
      ],
    };
  }
  if (tag === "IndexStmt") {
    const table = (await relation(read, range(body.relation), "r"))!;
    if (body.concurrent || body.isconstraint || body.primary) unsupported();
    const keys = [...list(body.indexParams), ...list(body.indexIncludingParams)]
      .map((item) => text(object(object(item).IndexElem).name));
    return {
      statements: [
        lock(table),
        must(same(table), "indexed table changed"),
        checkTarget(
          "i",
          `${indexExternal} AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_am am ON am.oid = c.relam
        WHERE i.indexrelid = c.oid AND i.indrelid = ${table.oid}
          AND i.indisunique = ${body.unique === true} AND am.amname = ${literal(identifier(body.accessMethod))}
          AND (i.indpred IS NOT NULL) = ${body.whereClause != null}
          AND i.indnkeyatts = ${list(body.indexParams).length}
          AND ARRAY(SELECT coalesce(a.attname::text, '') FROM unnest(i.indkey) WITH ORDINALITY AS key(num, pos)
            LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = key.num ORDER BY key.pos)
            = ARRAY[${keys.map(literal).join(", ")}]::text[] AND ${indexPlain})`,
        ),
        `DROP INDEX ${fq(o)} RESTRICT;`,
      ],
    };
  }
  if (
    body.partspec || body.partbound || body.ofTypename || list(body.inhRelations).length ||
    (body.accessMethod && body.accessMethod !== "heap") || body.tablespacename || list(body.options).length
  ) unsupported();
  const names: string[] = [];
  const constraints: string[] = [];
  const describe = (item: unknown) => {
    const k = object(object(item).Constraint);
    switch (k.contype) {
      case "CONSTR_PRIMARY":
        constraints.push("p");
        break;
      case "CONSTR_UNIQUE":
        constraints.push("u");
        break;
      case "CONSTR_CHECK":
        constraints.push("c");
        break;
      case "CONSTR_NULL":
      case "CONSTR_NOTNULL":
      case "CONSTR_DEFAULT":
        break;
      default:
        unsupported();
    }
  };
  for (const item of list(body.tableElts)) {
    const col = object(object(item).ColumnDef);
    if (!col.colname) {
      describe(item);
      continue;
    }
    names.push(identifier(col.colname));
    const type = list(object(col.typeName).names).map((part) => object(object(part).String).sval);
    if (type.length === 1 && /^(smallserial|serial|bigserial|serial2|serial4|serial8)$/u.test(text(type[0]))) {
      unsupported();
    }
    list(col.constraints).forEach(describe);
  }
  return {
    statements: [
      lock(o),
      checkTarget(
        "r",
        `${relationMeta} AND ${plainTable} AND ${relationDependents("table")}
      AND (SELECT ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid
        AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum)) = ARRAY[${names.map(literal).join(", ")}]::text[]
      AND (SELECT ARRAY(SELECT k.contype::text FROM pg_catalog.pg_constraint k
        WHERE k.conrelid = c.oid ORDER BY k.contype)) = ARRAY[${constraints.sort().map(literal).join(", ")}]::text[]
      AND (SELECT count(*) FROM pg_catalog.pg_index i WHERE i.indrelid = c.oid) = ${
          constraints.filter((k) => k !== "c").length
        }
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conrelid = c.oid AND NOT (${constraintPlain}))
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
        AND (a.attacl IS NOT NULL OR pg_catalog.col_description(c.oid, a.attnum) IS NOT NULL))`,
      ),
      must(`NOT EXISTS (SELECT 1 FROM ONLY ${fq(o)})`, "created table now contains rows"),
      `DROP TABLE ${fq(o)} RESTRICT;`,
    ],
  };
}

async function drop(read: Read, o: Name, kind: string): Promise<Inverse> {
  const rel = (await relation(read, o, kind))!;
  const absent = must(`NOT ${byName(o)}`, "dropped name is occupied");
  if (kind === "i") {
    const [row] = await read(
      `SELECT tn.nspname::text AS schema, t.relname::text AS name,
      pg_catalog.pg_get_indexdef(c.oid) AS ddl
      FROM ${catalog} JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
      JOIN pg_catalog.pg_class t ON t.oid = i.indrelid JOIN pg_catalog.pg_namespace tn ON tn.oid = t.relnamespace
      WHERE c.oid = $1::pg_catalog.oid AND ${indexPlain} AND ${indexExternal}`,
      [rel.oid],
    );
    if (!row) unsupported();
    const table = (await relation(read, name(row.schema, row.name), "r"))!;
    const deps = await dependencyChecks(
      read,
      rel,
      `d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = $1::pg_catalog.oid`,
    );
    return {
      statements: [
        lock(table),
        must(same(table), "indexed table changed"),
        absent,
        ownerCheck(rel, "i"),
        ...deps,
        `${identifier(row.ddl)};`,
      ],
    };
  }
  await predicate(read, byName(o, relationMeta));
  const attrs = await columns(read, rel);
  if (kind === "v") {
    await predicate(
      read,
      byName(
        o,
        `${relationDependents("view")} AND c.reloptions IS NULL
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
        AND (a.attacl IS NOT NULL OR a.atthasdef OR pg_catalog.col_description(c.oid, a.attnum) IS NOT NULL))
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.ev_class = c.oid AND r.rulename <> '_RETURN')
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger tr WHERE tr.tgrelid = c.oid)`,
      ),
    );
    const [{ ddl } = {}] = await read(`SELECT pg_catalog.pg_get_viewdef($1::pg_catalog.oid, false) AS ddl`, [rel.oid]);
    const aliases = attrs.length ? ` (${attrs.map((a) => ident(a.name)).join(", ")})` : "";
    const deps = await dependencyChecks(
      read,
      rel,
      `d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass
      AND EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite r WHERE r.oid = d.objid AND r.ev_class = $1::pg_catalog.oid)`,
    );
    return {
      statements: [
        absent,
        ownerCheck(rel, "r"),
        ...deps,
        `CREATE VIEW ${fq(o)}${aliases} AS\n${identifier(ddl).replace(/;\s*$/u, "")};`,
      ],
    };
  }
  await predicate(read, byName(o, `${plainTable} AND ${relationDependents("table")}`));
  if (attrs.some((a) => !a.plain)) unsupported();
  const keys = await read(
    `SELECT k.conname::text AS name, pg_catalog.pg_get_constraintdef(k.oid, false) AS ddl,
      (${constraintPlain} AND k.contype IN ('c','p','u') AND k.convalidated) AS plain
    FROM pg_catalog.pg_constraint k WHERE k.conrelid = $1::pg_catalog.oid ORDER BY k.conname LIMIT 65`,
    [rel.oid],
  );
  const indexes = await read(
    `SELECT pg_catalog.pg_get_indexdef(c.oid) AS ddl, (${indexPlain} AND ${indexExternal}) AS plain
    FROM ${catalog} JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid WHERE i.indrelid = $1::pg_catalog.oid
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.conindid = c.oid AND k.conrelid = i.indrelid)
    ORDER BY c.relname LIMIT 65`,
    [rel.oid],
  );
  if (keys.length > 64 || indexes.length > 64 || [...keys, ...indexes].some((row) => row.plain !== true)) unsupported();
  const deps = await dependencyChecks(
    read,
    rel,
    `(
    (d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_attrdef a WHERE a.oid = d.objid AND a.adrelid = $1::pg_catalog.oid))
    OR (d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.oid = d.objid AND k.conrelid = $1::pg_catalog.oid))
    OR (d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid = d.objid AND i.indrelid = $1::pg_catalog.oid)))
    AND NOT (d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indexrelid = d.refobjid AND i.indrelid = $1::pg_catalog.oid))
    AND NOT (d.refclassid = 'pg_catalog.pg_constraint'::pg_catalog.regclass AND EXISTS
      (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.oid = d.refobjid AND k.conrelid = $1::pg_catalog.oid))`,
  );
  const defs = [
    ...attrs.map((a) =>
      `${ident(a.name)} ${a.type}${a.default_sql === null ? "" : ` DEFAULT ${a.default_sql}`}${
        a.required ? " NOT NULL" : ""
      }`
    ),
    ...keys.map((k) => `CONSTRAINT ${ident(identifier(k.name))} ${identifier(k.ddl)}`),
  ];
  return {
    statements: [
      absent,
      ownerCheck(rel, "r"),
      ...deps,
      `CREATE TABLE ${fq(o)} (${defs.join(",\n  ")});`,
      ...indexes.map((i) => `${identifier(i.ddl)};`),
    ],
    loss: "DROP TABLE: recreates supported schema only; no rows, row history, or grants are captured.",
  };
}

async function alter(read: Read, body: Node): Promise<Inverse> {
  const commands = list(body.cmds);
  if (body.objtype !== "OBJECT_TABLE" || body.missing_ok || commands.length !== 1) unsupported();
  const cmd = object(object(commands[0]).AlterTableCmd);
  if (cmd.behavior !== "DROP_RESTRICT" || cmd.missing_ok) unsupported();
  const o = range(body.relation);
  const rel = (await relation(read, o, "r"))!;
  const statements = [lock(o), must(same(rel), "original table changed")];
  const prefix = `ALTER TABLE ONLY ${fq(o)}`;
  if (cmd.subtype === "AT_AddConstraint" || cmd.subtype === "AT_DropConstraint") {
    const def = object(object(cmd.def).Constraint);
    const adding = cmd.subtype === "AT_AddConstraint";
    const key = identifier(adding ? def.conname : cmd.name);
    const types = new Map([["CONSTR_CHECK", "c"], ["CONSTR_PRIMARY", "p"], ["CONSTR_UNIQUE", "u"], [
      "CONSTR_FOREIGN",
      "f",
    ]]);
    if (adding) {
      const type = types.get(text(def.contype));
      if (!type || def.indexname || def.indexspace || list(def.options).length) unsupported();
      if (type === "p") {
        // PostgreSQL keeps the implicit NOT NULL flags after dropping a PK.
        const attrs = await columns(read, rel);
        const keys = list(def.keys).map((part) => identifier(object(object(part).String).sval));
        if (!keys.length || keys.some((name) => !attrs.some((a) => a.name === name && a.required))) unsupported();
      }
      await predicate(read, `NOT ${constraintExists(rel, key)}`);
      statements.push(
        must(
          constraintExists(rel, key, `k.contype = ${literal(type)} AND ${constraintPlain}`),
          "added constraint is absent, changed, or has dependents",
        ),
        `${prefix} DROP CONSTRAINT ${ident(key)} RESTRICT;`,
      );
    } else {
      const [row] = await read(
        `SELECT pg_catalog.pg_get_constraintdef(k.oid, false) AS ddl
        FROM pg_catalog.pg_constraint k WHERE k.conrelid = $1::pg_catalog.oid AND k.conname = $2 AND ${constraintPlain}`,
        [rel.oid, key],
      );
      if (!row) unsupported();
      const deps = await dependencyChecks(
        read,
        rel,
        `d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE k.oid = d.objid AND k.conrelid = $1::pg_catalog.oid AND k.conname = $2)`,
        [key],
      );
      statements.push(
        must(`NOT ${constraintExists(rel, key)}`, "dropped constraint name is occupied"),
        ...deps,
        `${prefix} ADD CONSTRAINT ${ident(key)} ${identifier(row.ddl)};`,
      );
    }
    return { statements };
  }
  const attrs = await columns(read, rel);
  if (cmd.subtype === "AT_AddColumn") {
    const def = object(object(cmd.def).ColumnDef);
    const col = identifier(def.colname);
    const type = list(object(def.typeName).names).map((part) => object(object(part).String).sval);
    if (
      attrs.some((a) => a.name === col) ||
      list(def.constraints).some((k) =>
        !["CONSTR_NULL", "CONSTR_NOTNULL", "CONSTR_DEFAULT"].includes(text(object(object(k).Constraint).contype))
      ) ||
      (type.length === 1 && /^(smallserial|serial|bigserial|serial2|serial4|serial8)$/u.test(text(type[0])))
    ) unsupported();
    // Dropped attributes still occupy attnums. Check the actual next number.
    const [{ next } = {}] = await read(
      `SELECT coalesce(max(attnum), 0) + 1 AS next FROM pg_catalog.pg_attribute
      WHERE attrelid = $1::pg_catalog.oid AND attnum > 0`,
      [rel.oid],
    );
    const num = Number(next);
    if (!Number.isInteger(num) || num < 1 || num > 1600) unsupported();
    statements.push(
      must(
        byName(o, "NOT c.relrowsecurity") +
          ` AND ${
            columnExists(
              rel.oid,
              col,
              `a.attnum = ${num} AND ${onlyColumnDefault(rel.oid, String(num))}
        AND pg_catalog.col_description(a.attrelid, a.attnum) IS NULL AND a.attacl IS NULL
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_seclabel s WHERE
          s.classoid = 'pg_catalog.pg_class'::pg_catalog.regclass AND s.objoid = a.attrelid AND s.objsubid = a.attnum)`,
            )
          }`,
        "added column changed or has dependents",
      ),
      must(
        `NOT EXISTS (SELECT 1 FROM ONLY ${fq(o)} WHERE ${ident(col)} IS NOT NULL)`,
        "added column now contains values",
      ),
      `${prefix} DROP COLUMN ${ident(col)} RESTRICT;`,
    );
    return { statements };
  }
  const col = attrs.find((a) => a.name === cmd.name);
  if (!col) unsupported();
  const column = ident(col.name);
  const defaultDeps = () =>
    dependencyChecks(
      read,
      rel,
      `d.classid = 'pg_catalog.pg_attrdef'::pg_catalog.regclass
    AND EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef a WHERE a.oid = d.objid AND a.adrelid = $1::pg_catalog.oid AND a.adnum = $2::smallint)`,
      [String(col.num)],
    );
  if (cmd.subtype === "AT_DropColumn") {
    if (!col.plain || col.required) unsupported();
    await predicate(read, onlyColumnDefault(rel.oid, String(col.num)));
    statements.push(
      must(`NOT ${columnExists(rel.oid, col.name)}`, "dropped column name is occupied"),
      `${prefix} ADD COLUMN ${column} ${col.type};`,
    );
    if (col.default_sql !== null) {
      statements.push(...await defaultDeps(), `${prefix} ALTER COLUMN ${column} SET DEFAULT ${col.default_sql};`);
    }
    return {
      statements,
      loss:
        "DROP COLUMN: original values are not captured; the restored column is NULL on existing rows and is appended.",
    };
  }
  if (cmd.subtype === "AT_SetNotNull" || cmd.subtype === "AT_DropNotNull") {
    const setting = cmd.subtype === "AT_SetNotNull";
    if (col.required === setting || !col.plain) unsupported();
    statements.push(
      must(
        columnExists(rel.oid, col.name, `a.attnum = ${col.num} AND a.attnotnull = ${setting}`),
        "column nullability changed",
      ),
      `${prefix} ALTER COLUMN ${column} ${setting ? "DROP" : "SET"} NOT NULL;`,
    );
    return { statements };
  }
  if (cmd.subtype === "AT_ColumnDefault" && cmd.def == null && col.plain && col.default_sql !== null) {
    statements.push(
      must(columnExists(rel.oid, col.name, `a.attnum = ${col.num} AND NOT a.atthasdef`), "column default changed"),
      ...await defaultDeps(),
      `${prefix} ALTER COLUMN ${column} SET DEFAULT ${col.default_sql};`,
    );
    return { statements };
  }
  return unsupported();
}

async function rename(read: Read, body: Node): Promise<Inverse> {
  if (body.missing_ok) unsupported();
  const o = range(body.relation);
  const next = identifier(body.newname);
  const kind = body.renameType === "OBJECT_TABLE"
    ? "r"
    : body.renameType === "OBJECT_VIEW"
    ? "v"
    : body.renameType === "OBJECT_INDEX"
    ? "i"
    : null;
  if (kind) {
    const rel = (await relation(read, o, kind))!;
    const locks: string[] = [];
    if (kind === "i") {
      await predicate(read, byName(o, indexExternal));
      const [row] = await read(
        `SELECT n.nspname::text AS schema, c.relname::text AS name
         FROM ${catalog} JOIN pg_catalog.pg_index i ON i.indrelid = c.oid WHERE i.indexrelid = $1::pg_catalog.oid`,
        [rel.oid],
      );
      if (!row) unsupported();
      const table = (await relation(read, name(row.schema, row.name), "r"))!;
      locks.push(lock(table), must(same(table), "indexed table changed"));
    }
    const after = { schema: o.schema, name: next };
    if (await relation(read, after)) unsupported();
    return {
      statements: [
        ...(kind === "i" ? locks : [lock(after)]),
        must(same(rel, after) + ` AND NOT ${byName(o)}`, "renamed object changed or its old name is occupied"),
        `ALTER ${kind === "r" ? "TABLE" : kind === "v" ? "VIEW" : "INDEX"} ${fq(after)} RENAME TO ${ident(o.name)};`,
      ],
    };
  }
  if (
    body.renameType !== "OBJECT_TABCONSTRAINT" &&
    (body.renameType !== "OBJECT_COLUMN" || body.relationType !== "OBJECT_TABLE")
  ) unsupported();
  const rel = (await relation(read, o, "r"))!;
  const old = identifier(body.subname);
  const statements = [lock(o), must(same(rel), "original table changed")];
  if (body.renameType === "OBJECT_TABCONSTRAINT") {
    const [key] = await read(
      `SELECT k.oid::text AS oid FROM pg_catalog.pg_constraint k
      WHERE k.conrelid = $1::pg_catalog.oid AND k.conname = $2 AND k.conislocal AND k.coninhcount = 0 AND k.conparentid = 0`,
      [rel.oid, old],
    );
    if (!key) unsupported();
    await predicate(read, `NOT ${constraintExists(rel, next)}`);
    statements.push(
      must(
        `${constraintExists(rel, next, `k.oid = ${oid(key.oid)}`)} AND NOT ${constraintExists(rel, old)}`,
        "renamed constraint changed or its old name is occupied",
      ),
      `ALTER TABLE ONLY ${fq(o)} RENAME CONSTRAINT ${ident(next)} TO ${ident(old)};`,
    );
  } else {
    const attrs = await columns(read, rel);
    const col = attrs.find((a) => a.name === old);
    if (!col || attrs.some((a) => a.name === next)) unsupported();
    statements.push(
      must(
        `${columnExists(rel.oid, next, `a.attnum = ${col.num}`)} AND NOT ${columnExists(rel.oid, old)}`,
        "renamed column changed or its old name is occupied",
      ),
      `ALTER TABLE ONLY ${fq(o)} RENAME COLUMN ${ident(next)} TO ${ident(old)};`,
    );
  }
  return { statements };
}

async function truncate(read: Read, body: Node, names: Name[]): Promise<Inverse> {
  if (
    body.behavior !== "DROP_RESTRICT" || body.restart_seqs || names.length === 0 || names.length > 16 ||
    new Set(names.map(fq)).size !== names.length
  ) unsupported();
  for (const o of names) {
    const rel = (await relation(read, o, "r"))!;
    await predicate(
      read,
      `NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k
      WHERE k.contype = 'f' AND k.confrelid = ${rel.oid} AND k.conrelid <> ${rel.oid})
      AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger tr WHERE tr.tgrelid = ${rel.oid} AND (tr.tgtype & 32) <> 0)`,
    );
  }
  return {
    statements: [],
    loss: `TRUNCATE: no inverse SQL exists without row backups. Restore rows from a backup for: ${
      names.map(fq).join(", ")
    }.`,
  };
}

const comment = (value: string) => value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");
const encoder = new TextEncoder();

/** PostgreSQL, preflight only. Its caller must dispatch by the source dialect and open the
 * standard repeatable-read/read-only Guard session (with search_path = public). */
export async function captureStructuralRollback(
  session: Session,
  analysis: Structural,
  originalSql: string,
  context: Context,
): Promise<RollbackArtifact> {
  const read = session.rollbackRead;
  if (!read) unsupported("Structural rollback is only available for PostgreSQL.");
  try {
    const ast = await parsePg(originalSql);
    if (ast.length !== 1) unsupported();
    const [tag] = Object.keys(ast[0]);
    const body = object(ast[0][tag]);
    const op = analysis.operation;
    let names: Name[];
    let build: () => Promise<Inverse>;
    if (op === "create" && (tag === "CreateStmt" || tag === "IndexStmt" || tag === "ViewStmt")) {
      const o = tag === "IndexStmt"
        ? { ...range(body.relation), name: identifier(body.idxname) }
        : range(tag === "ViewStmt" ? body.view : body.relation);
      names = [o];
      build = () => create(read, tag, body, o);
    } else if (
      op === "drop" && tag === "DropStmt" && body.behavior === "DROP_RESTRICT" && !body.concurrent && !body.missing_ok
    ) {
      const kind = body.removeType === "OBJECT_TABLE"
        ? "r"
        : body.removeType === "OBJECT_VIEW"
        ? "v"
        : body.removeType === "OBJECT_INDEX"
        ? "i"
        : null;
      if (!kind || list(body.objects).length !== 1) unsupported();
      const o = dropName(list(body.objects)[0]);
      names = [o];
      build = () => drop(read, o, kind);
    } else if (op === "alter" && (tag === "AlterTableStmt" || tag === "RenameStmt")) {
      names = [range(body.relation)];
      build = () => tag === "RenameStmt" ? rename(read, body) : alter(read, body);
    } else if (op === "truncate" && tag === "TruncateStmt") {
      names = list(body.relations).map((r) => range(object(r).RangeVar ?? r));
      build = () => truncate(read, body, names);
    } else return unsupported();

    await predicate(
      read,
      `pg_catalog.current_schemas(false) = ARRAY['public']::pg_catalog.name[] AND ${noEventTriggers}`,
    );
    const [db] = await read(
      `SELECT oid::text AS oid, datname::text AS name FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()`,
      [],
    );
    if (!db) unsupported();
    const guards = [must(
      `EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE oid = ${
        oid(db.oid)
      } AND datname = pg_catalog.current_database()
        AND datname = ${literal(identifier(db.name))}) AND ${noEventTriggers}`,
      "database changed or event triggers are enabled",
    )];
    for (const schema of new Set(names.map((o) => o.schema))) {
      const [ns] = await read(`SELECT oid::text AS oid FROM pg_catalog.pg_namespace WHERE nspname = $1`, [schema]);
      if (!ns) unsupported();
      guards.push(
        must(
          `EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE oid = ${oid(ns.oid)} AND nspname = ${literal(schema)})`,
          "target schema changed",
        ),
      );
    }
    const inverse = await build();
    const scope = inverse.loss ? "schema_lossy" : "schema";
    const header = [
      "-- CLAIX STRUCTURAL ROLLBACK SCRIPT",
      `-- Decision ID: ${comment(context.decisionId)}`,
      `-- Captured At: ${comment(context.capturedAt)}`,
      "-- Dialect: postgres",
      `-- Scope: ${scope}; 0 rows captured`,
      `-- Original SQL: ${comment(originalSql.slice(0, 200))}`,
      "-- Review carefully. Run only after verifying the original statement committed against this exact database and objects.",
      "-- A preflight snapshot cannot prove which statement created or modified a matching object.",
      ...(inverse.loss ? [`-- LOSSY: ${comment(inverse.loss)}`] : []),
    ].join("\n");
    const block = `BEGIN\n${[...guards, ...inverse.statements].join("\n")}\nEND;\n`;
    let tagSql = "$claix_ddl$";
    while (block.includes(tagSql)) tagSql = tagSql.replace(/\$$/u, "_$");
    const sql = inverse.statements.length === 0 ? `${header}\n` : [
      header,
      "BEGIN ISOLATION LEVEL READ COMMITTED;",
      "SET LOCAL search_path = pg_catalog, public, pg_temp;",
      "SET LOCAL standard_conforming_strings = on;",
      "SET LOCAL row_security = off;",
      "SET LOCAL default_tablespace = '';",
      "SET LOCAL default_table_access_method = heap;",
      "SET LOCAL lock_timeout = '5s';",
      `DO LANGUAGE plpgsql ${tagSql}\n${block}${tagSql};`,
      "COMMIT;\n",
    ].join("\n");
    if (encoder.encode(sql).length > MAX_SQL_BYTES) {
      failRollback("rollback_capture_failed", "The rollback script exceeds 4 MiB.");
    }
    return { sql, scope, rowCount: 0 };
  } catch (error) {
    if (error instanceof Denied && error.code.startsWith("rollback_")) throw error;
    if (error instanceof Denied && error.code === "parse_error") return unsupported();
    failRollback("rollback_capture_failed", "Could not read or verify the schema for rollback.");
  }
}
