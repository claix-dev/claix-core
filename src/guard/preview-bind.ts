// Short-lived preview bindings. dry_run / claix_preview_write store the witness
// so a later execute can send preview_id or expected_witness.
import { randomUUID } from "node:crypto";
import type { StateWitness } from "./witness.ts";

const TTL_MS = 5 * 60_000;

type PreviewRecord = {
  id: string;
  statementHash: string;
  witness: StateWitness;
  createdAt: number;
};

const store = new Map<string, PreviewRecord>();

function prune() {
  const cutoff = Date.now() - TTL_MS;
  for (const [id, record] of store) {
    if (record.createdAt < cutoff) store.delete(id);
  }
}

export function rememberPreview(statementHash: string, witness: StateWitness): string {
  prune();
  const id = randomUUID();
  store.set(id, { id, statementHash, witness, createdAt: Date.now() });
  return id;
}

export function lookupPreview(id: string): PreviewRecord | null {
  prune();
  const record = store.get(id);
  if (!record || record.createdAt < Date.now() - TTL_MS) {
    store.delete(id);
    return null;
  }
  return record;
}
