// Optional claix/tenant.yaml: Guard tenant template for x-claix-tenant-vars.
import { compileScopeDocument } from "../retrieve/scope-rewrite.ts";
import { scopeLooksLikeTemplate } from "../retrieve/tenant-bind.ts";
import { type ConfigIssue, isRecord, readRootDocument } from "./files.ts";

export function loadTenantTemplate(dir: string, issues: ConfigIssue[]): unknown | null {
  const doc = readRootDocument(dir, "tenant", issues);
  if (!doc) return null;
  if (!isRecord(doc.data)) {
    issues.push({ file: doc.file, message: "tenant.yaml must be an object with a scope document." });
    return null;
  }
  const scope = "scope" in doc.data ? doc.data.scope : doc.data;
  if (scopeLooksLikeTemplate(scope)) return scope;
  const compiled = compileScopeDocument(scope);
  if (compiled === "invalid" || compiled === null) {
    issues.push({ file: doc.file, message: "tenant.yaml scope is not a valid tenant document." });
    return null;
  }
  return scope;
}
