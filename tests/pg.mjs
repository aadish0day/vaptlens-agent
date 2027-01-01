/* Test helpers: every suite runs on PostgreSQL (npm test creates a fresh database per suite and sets DATABASE_URL). */
import pg from "pg";

export function requirePg(suite) {
  if (!/^postgres(ql)?:\/\//.test(process.env.DATABASE_URL || "")) {
    console.error(suite + " needs DATABASE_URL pointing at an empty PostgreSQL database. Run it through `npm test`, which creates one.");
    process.exit(1);
  }
  delete process.env.POSTGRES_URL;
  delete process.env.POSTGRES_HOST;
}

/* q/tx on their own schema in the suite's database, apart from the server's vl_* tables in public */
export async function pgSchema(schema) {
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, options: "-c search_path=" + schema, max: 2 });
  await pool.query("CREATE SCHEMA IF NOT EXISTS " + schema);
  const run = async (c, sql, params = []) => {
    const r = await c.query(sql, params);
    return r.command === "SELECT" || r.fields.length ? r.rows : [{ changes: r.rowCount, n: r.rowCount }];
  };
  const q = (sql, params) => run(pool, sql, params);
  const tx = async (fn) => {
    const c = await pool.connect();
    try {
      await c.query("BEGIN");
      const out = await fn((sql, params) => run(c, sql, params));
      await c.query("COMMIT");
      return out;
    } catch (e) {
      await c.query("ROLLBACK").catch(() => {});
      throw e;
    } finally {
      c.release();
    }
  };
  return { q, tx, close: () => pool.end() };
}
