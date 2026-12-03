// Writes generated YAML into the config folder. Written to a temp file and renamed, so a
// reader never sees half a file. A read-only mount is reported, not thrown: the caller
// still returns the YAML so nothing generated is lost.
import { mkdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

export type WriteResult = { saved: true; file: string } | { saved: false; file: string; reason: string };

export function writeConfigFile(dir: string, relative: string, content: string): WriteResult {
  const file = path.join(dir, relative);
  const temp = `${file}.${process.pid}.tmp`;
  try {
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(temp, content, { encoding: "utf8", mode: 0o644 });
    renameSync(temp, file);
    return { saved: true, file: relative };
  } catch (error) {
    rmSync(temp, { force: true });
    const code = (error as { code?: string }).code ?? "";
    const reason = code === "EROFS" || code === "EACCES" || code === "EPERM"
      ? `${dir} is read-only for Claix. Mount it writable (drop :ro) to save, or copy the YAML from this response.`
      : `Could not write ${relative}: ${error instanceof Error ? error.message.slice(0, 200) : "unknown error"}.`;
    return { saved: false, file: relative, reason };
  }
}
