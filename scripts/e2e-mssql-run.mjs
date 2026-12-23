// Run the live SQL Server E2E matrix. Expects `npm run e2e:mssql:up` first.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const password = process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!";

const env = {
  ...process.env,
  CLAIX_E2E: "1",
  CLAIX_DB_ENGINE: "sqlserver",
  CLAIX_DB_HOST: "127.0.0.1",
  CLAIX_DB_PORT: "1433",
  CLAIX_DB_NAME: "shop",
  CLAIX_DB_USER: "claix_agent",
  CLAIX_DB_PASSWORD: "claix_agent_dev",
  // Local Docker SQL Server presents a self-signed certificate.
  CLAIX_DB_SSL: "require",
  CLAIX_DB_SCHEMA: "dbo",
  MSSQL_SA_PASSWORD: password,
};

function run(args, extra = {}) {
  const result = spawnSync(process.execPath, args, { cwd: root, stdio: "inherit", env: { ...env, ...extra } });
  if (result.status !== 0) process.exit(result.status ?? 1);
}

function grantWrites() {
  const sql = `
USE shop;
GRANT INSERT, UPDATE, DELETE ON dbo.orders TO claix_agent;
GRANT UPDATE (amount, status) ON dbo.orders TO claix_agent;
`;
  const attempt = (bin, extra) => spawnSync("docker", ["exec", "-i", "claix-e2e-mssql", bin, ...extra, "-S", "localhost", "-U", "sa", "-P", password, "-d", "shop", "-b", "-I"], { input: sql, encoding: "utf8" });
  let result = attempt("/opt/mssql-tools18/bin/sqlcmd", ["-C"]);
  if (result.status !== 0) result = attempt("/opt/mssql-tools/bin/sqlcmd", []);
  if (result.status !== 0) {
    process.stderr.write(result.stdout ?? "");
    process.stderr.write(result.stderr ?? "");
    process.exit(result.status ?? 1);
  }
}

run(["--import", "tsx", "--test", "test/e2e-sqlserver-driver.test.ts", "test/e2e.test.ts"]);
run(["--import", "tsx", "--test", "test/e2e-execute.test.ts"]);
grantWrites();
run(["--import", "tsx", "--test", "test/e2e-execute.test.ts"], { CLAIX_E2E_WRITE: "1" });
run(["--import", "tsx", "--test", "test/doctor.e2e.test.ts", "test/introspect.e2e.test.ts", "test/policy-test.e2e.test.ts"]);
