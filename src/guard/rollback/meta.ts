import { ROWS_ONLY_NOTE, type RollbackArtifact, type RollbackScope } from "./types.ts";

const comment = (value: string) => value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ");

export type RollbackStamp = {
  statementHash?: string | null;
  expectedRowCount?: number | null;
  pksHash?: string | null;
  tenant?: string | null;
  actor?: string | null;
  scope?: RollbackScope;
};

export function stampRollbackSql(sql: string, stamp: RollbackStamp): string {
  const lines = [
    stamp.statementHash ? `-- Statement Hash: ${comment(stamp.statementHash)}` : null,
    stamp.expectedRowCount !== undefined && stamp.expectedRowCount !== null
      ? `-- Expected Row Count: ${stamp.expectedRowCount}`
      : null,
    stamp.pksHash ? `-- PKs Hash: ${comment(stamp.pksHash)}` : null,
    stamp.tenant ? `-- Tenant: ${comment(stamp.tenant)}` : null,
    stamp.actor ? `-- Actor: ${comment(stamp.actor)}` : null,
    stamp.scope === "rows_only" ? `-- ${ROWS_ONLY_NOTE}` : null,
  ].filter((line): line is string => line !== null);
  if (lines.length === 0) return sql;
  const marker = "\nBEGIN";
  const at = sql.indexOf(marker);
  if (at < 0) return `${sql.trimEnd()}\n${lines.join("\n")}\n`;
  return `${sql.slice(0, at)}\n${lines.join("\n")}${sql.slice(at)}`;
}

export function stampArtifact(artifact: RollbackArtifact, stamp: RollbackStamp): RollbackArtifact {
  const scope = stamp.scope ?? artifact.scope;
  return {
    ...artifact,
    scope,
    sql: stampRollbackSql(artifact.sql, { ...stamp, scope }),
  };
}
