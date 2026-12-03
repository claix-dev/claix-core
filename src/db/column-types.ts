// Engine type -> Claix column type. Introspection writes these into the schema
// snapshot and Guard reads the live catalog with the same mapping, so a rule is
// always checked against the types it was written for.

export type ClaixPgType = "string" | "int" | "boolean" | "timestamp" | "array" | "numeric" | "json";

export function mapPgType(typname: string, isArray: boolean): ClaixPgType {
  if (isArray || typname.startsWith("_")) return "array";
  switch (typname) {
    case "bool":
    case "boolean":
      return "boolean";
    case "int2":
    case "int4":
    case "int8":
    case "smallint":
    case "integer":
    case "bigint":
    case "serial":
    case "bigserial":
    case "smallserial":
      return "int";
    case "float4":
    case "float8":
    case "numeric":
    case "decimal":
    case "money":
    case "real":
    case "double precision":
      return "numeric";
    case "timestamp":
    case "timestamptz":
    case "date":
    case "time":
    case "timetz":
      return "timestamp";
    case "json":
    case "jsonb":
      return "json";
    default:
      return "string";
  }
}

export function mapMysqlType(dataType: string, columnType: string): ClaixPgType {
  const data = dataType.toLowerCase();
  const full = columnType.toLowerCase();
  if (data === "tinyint" && /^tinyint\(1\)/.test(full)) return "boolean";
  if (data === "bit" && /^bit\(1\)/.test(full)) return "boolean";
  switch (data) {
    case "bool":
    case "boolean":
      return "boolean";
    case "tinyint":
    case "smallint":
    case "mediumint":
    case "int":
    case "integer":
    case "bigint":
    case "year":
      return "int";
    case "decimal":
    case "numeric":
    case "float":
    case "double":
    case "real":
      return "numeric";
    case "date":
    case "datetime":
    case "timestamp":
    case "time":
      return "timestamp";
    case "json":
      return "json";
    case "set":
      return "array";
    default:
      return "string";
  }
}
