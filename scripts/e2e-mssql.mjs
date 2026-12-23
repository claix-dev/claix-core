// Start the optional SQL Server profile, wait until healthy, seed shop, print env hints.
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const password = process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!";
const container = "claix-e2e-mssql";

function run(cmd, args, opts = {}) {
  execFileSync(cmd, args, { cwd: root, stdio: "inherit", ...opts });
}

function healthy() {
  try {
    const status = execFileSync("docker", ["inspect", "-f", "{{.State.Health.Status}}", container], { encoding: "utf8" }).trim();
    return status === "healthy";
  } catch {
    return false;
  }
}

run("docker", ["compose", "--profile", "mssql", "up", "-d", "sqlserver"]);

const deadline = Date.now() + 180_000;
while (!healthy()) {
  if (Date.now() > deadline) {
    console.error("sqlserver did not become healthy");
    process.exit(1);
  }
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000);
}

const seed = readFileSync(path.join(root, "examples/quickstart/seed/sqlserver.sql"));
const sqlcmd = ["/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", password, "-b", "-I"];
let seeded = spawnSync("docker", ["exec", "-i", container, ...sqlcmd], { input: seed, encoding: "utf8" });
if (seeded.status !== 0) {
  process.stderr.write(seeded.stdout ?? "");
  process.stderr.write(seeded.stderr ?? "");
  const fallback = spawnSync("docker", ["exec", "-i", container, "/opt/mssql-tools/bin/sqlcmd", "-S", "localhost", "-U", "sa", "-P", password, "-b", "-I"], { input: seed, encoding: "utf8" });
  if (fallback.status !== 0) {
    process.stderr.write(fallback.stdout ?? "");
    process.stderr.write(fallback.stderr ?? "");
    process.exit(fallback.status ?? seeded.status ?? 1);
  }
}

console.log("SQL Server E2E is ready on 127.0.0.1:1433 (database shop, user claix_agent).");
