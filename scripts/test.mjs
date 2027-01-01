/* npm test: every suite runs on PostgreSQL, each in a fresh database that is dropped afterwards.
   DATABASE_URL set  -> per-suite databases are created on that server (the user needs CREATEDB); the database in the URL itself is never used.
   otherwise         -> a throwaway postgres:16-alpine container is started on a random local port and removed at the end.
   neither possible  -> fails with one message; nothing is skipped. */
import { spawnSync } from "node:child_process";
import pg from "pg";

const SUITES = [
  /* the API image copies every file the server imports (Dockerfile sync stage) */
  "scripts/check-image.mjs",
  "scripts/selftest.mjs",
  "tests/audit-regression.mjs",
  "server/check.mjs",
  "tests/verify-intel-pipeline.mjs",
  "tests/test-7-sources.mjs",
  "tests/test-all-scenarios-e2e.mjs",
  "tests/test-deep-suite.mjs",
  "tests/test-module1-ingestion.mjs",
  "tests/test-module2-triage.mjs",
  "tests/test-redaction-leak.mjs",
  "tests/test-import-fold.mjs",
  "tests/test-module3-workflows.mjs",
  "tests/test-provider-quota.mjs",
  "tests/test-server-screens.mjs",
  "tests/test-server-fold.mjs",
  "tests/test-nessus.mjs",
];
const NEED =
  "npm test needs PostgreSQL: set DATABASE_URL=postgres://user:password@host:5432/postgres (a user allowed to CREATE DATABASE; " +
  "each suite gets its own database, dropped afterwards), or install and start Docker so a throwaway postgres:16-alpine container can be used.";

let base = process.env.DATABASE_URL || "";
let container = null;
const docker = (args) => spawnSync("docker", args, { encoding: "utf8" });

function cleanup() {
  if (container) docker(["rm", "-f", container]);
  container = null;
}
process.on("SIGINT", () => (cleanup(), process.exit(130)));
process.on("SIGTERM", () => (cleanup(), process.exit(143)));

if (base) {
  if (!/^postgres(ql)?:\/\//.test(base)) {
    console.error("DATABASE_URL isn't a postgres:// URL. " + NEED);
    process.exit(1);
  }
  /* never the app's own compose database */
  if (/@postgres(:\d+)?\/|\/vaptlens(\?|$)/.test(base)) {
    console.error("DATABASE_URL points at the VAPTLens app database; tests need a throwaway server. " + NEED);
    process.exit(1);
  }
} else {
  if (docker(["info", "--format", "{{.ServerVersion}}"]).status !== 0) {
    console.error(NEED);
    process.exit(1);
  }
  container = "vl-npmtest-" + process.pid;
  const r = docker(["run", "-d", "--rm", "--name", container, "-e", "POSTGRES_PASSWORD=test", "-p", "127.0.0.1::5432", "postgres:16-alpine"]);
  if (r.status !== 0) {
    container = null;
    console.error("Couldn't start a Postgres container: " + (r.stderr || "").trim() + "\n" + NEED);
    process.exit(1);
  }
  const port = (docker(["port", container, "5432/tcp"]).stdout || "").trim().split("\n")[0].split(":").pop();
  base = "postgres://postgres:test@127.0.0.1:" + port + "/postgres";
}

const admin = async (sql) => {
  const c = new pg.Client({ connectionString: base, connectionTimeoutMillis: 3000 });
  await c.connect();
  try {
    await c.query(sql);
  } finally {
    await c.end();
  }
};
/* the image's init server listens only on its socket, so a TCP answer means the real server is up */
for (let i = 0; ; i++) {
  try {
    await admin("SELECT 1");
    break;
  } catch (e) {
    if (i >= 60) {
      cleanup();
      console.error("Postgres didn't answer at " + base.replace(/:[^:@/]*@/, ":***@") + " (" + e.message + "). " + NEED);
      process.exit(1);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

let failed = null;
for (let i = 0; i < SUITES.length && !failed; i++) {
  const db = "vl_test_" + process.pid + "_" + i;
  const url = new URL(base);
  url.pathname = "/" + db;
  await admin("CREATE DATABASE " + db);
  const r = spawnSync(process.execPath, [SUITES[i]], {
    stdio: "inherit",
    env: Object.assign({}, process.env, { DATABASE_URL: url.toString() }),
  });
  await admin("DROP DATABASE IF EXISTS " + db + " WITH (FORCE)").catch(() => {});
  if (r.status !== 0) failed = SUITES[i] + " (exit " + (r.status === null ? r.signal : r.status) + ")";
}
cleanup();
if (failed) {
  console.error("\nnpm test failed in " + failed);
  process.exit(1);
}
console.log("\nAll " + SUITES.length + " suites passed on PostgreSQL.");
