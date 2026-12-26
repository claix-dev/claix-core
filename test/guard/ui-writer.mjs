// Second App/UI connection for T4. Runs off the test event loop so a sync
// SQLite wait cannot stall Claix while it holds the write transaction.
import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { parentPort, workerData } from "node:worker_threads";

const stopFlag = new Int32Array(workerData.stopFlag);
let maxUi = 0;

function tickSqlite() {
  const start = Date.now();
  const conn = new DatabaseSync(workerData.file, { timeout: 1500 });
  try {
    conn.exec("pragma busy_timeout = 1500");
    conn.exec(workerData.sql);
  } finally {
    conn.close();
  }
  maxUi = Math.max(maxUi, Date.now() - start);
}

function tickLive() {
  const start = Date.now();
  const engine = workerData.engine;
  const sql = workerData.sql;
  if (engine === "postgres") {
    execFileSync("docker", ["exec", "-e", "PGPASSWORD=shop_owner_dev", "claix-e2e-pg", "psql", "-U", "shop_owner", "-d", "shop", "-v", "ON_ERROR_STOP=1", "-q", "-c", sql], { stdio: ["ignore", "pipe", "pipe"] });
  } else if (engine === "sqlserver") {
    const password = process.env.MSSQL_SA_PASSWORD ?? "ClaixLocal_Mssql1!";
    execFileSync("docker", ["exec", "claix-e2e-mssql", "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", password, "-d", "shop", "-Q", sql], { stdio: ["ignore", "pipe", "pipe"] });
  } else {
    const password = process.env.CLAIX_E2E_MYSQL_ADMIN_PASSWORD ?? "root_dev";
    const container = engine === "mariadb" ? "claix-e2e-maria" : "claix-e2e-mysql";
    execFileSync("docker", ["exec", container, engine === "mariadb" ? "mariadb" : "mysql", "-uroot", `-p${password}`, "shop", "-e", sql], { stdio: ["ignore", "pipe", "pipe"] });
  }
  maxUi = Math.max(maxUi, Date.now() - start);
}

while (Atomics.load(stopFlag, 0) === 0) {
  const start = Date.now();
  try {
    if (workerData.engine === "sqlite") tickSqlite();
    else tickLive();
  } catch {
    maxUi = Math.max(maxUi, Date.now() - start);
  }
  Atomics.wait(stopFlag, 0, 0, 8);
}
parentPort.postMessage({ maxUi });
