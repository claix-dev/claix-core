// Small helpers shared by the catalog readers. No Node imports.
export const text = (value: unknown) => (value === null || value === undefined ? "" : String(value));
export const truthy = (value: unknown) => value === true || value === "t" || value === "true" || value === "YES" || value === "yes" || Number(value) === 1;
export const lit = (value: string) => `'${value.replace(/'/g, "''")}'`;
export const nlit = (value: string) => `N'${value.replace(/'/g, "''")}'`;
export const ident = (value: string) => `"${value.replace(/"/g, '""')}"`;

export function wantedTable(schema: string, name: string, tables: string[] | undefined): boolean {
  if (!tables?.length) return true;
  const qualified = `${schema}.${name}`.toLowerCase();
  return tables.some((item) => {
    const key = item.toLowerCase();
    return key === name.toLowerCase() || key === qualified;
  });
}

export function wantedSchema(schema: string, schemas: string[] | undefined, fallback: string[]): boolean {
  const allowed = schemas?.length ? schemas : fallback;
  return allowed.some((item) => item.toLowerCase() === schema.toLowerCase());
}
