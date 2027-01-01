/* Scale design stage 2: one workspace's findings worked out by the app's own engine (env.summary: each finding's
   current row, history and open periods, no row per scan), written to vl_findings / vl_derived. Runs in a worker thread
   with its own database connection, so the API's main thread never parses or copies scan data. The main thread
   answers one question: the threat intel for the workspace's CVEs (it holds the live EPSS/KEV caches). */
/* runs as a child process of the API (derive.mjs forks it): its memory goes back to the system when the build ends */
import pg from "pg";
import { isSplitScans, unpackRows, DERIVE_VERSION } from "./scans.mjs";
import * as E from "./engine.bundle.mjs";
import { addFacts } from "./facts.mjs";
import { cleanStore } from "./shapes.mjs";

const { ws, pgConfig, keys } = await new Promise((ok) => process.once("message", ok));
const send = (m) => new Promise((ok) => process.send(m, ok));
const client = new pg.Client(Object.assign({}, pgConfig, { statement_timeout: 300000 }));
/* a broken connection (the server restarted, the workspace's build was stopped) fails the query in flight; without a
   listener the same error would also be thrown as an unhandled event */
client.on("error", () => {});
const qq = async (sql, params = []) => (await client.query(sql, params)).rows;
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
/* the long fields: kept once per finding (vl_findings.text), not in the rows lists read */
export const HEAVY = new Set(["refs", "desc", "evidence", "sol"]);
/* scanner text can hold NUL characters: JSON writes them as \u0000, which Postgres refuses to read as jsonb (the
   server-mode Report failed on the 36 labs: "unsupported Unicode escape sequence"); stored JSON drops them, as the
   browser's CSV cells do */
const noNul = (k, v) => (typeof v === "string" && v.indexOf("\u0000") >= 0 ? v.replace(/\u0000/g, "") : v);
const J = (o) => JSON.stringify(o, noNul);
const lightJson = (o) => {
  const c = {};
  for (const k in o) if (!HEAVY.has(k)) c[k] = o[k];
  return J(c);
};
const heavy = (o) => {
  const c = {};
  let any = false;
  for (const k of HEAVY) if (o[k] !== undefined) (c[k] = o[k]), (any = true);
  return any ? J(c) : null;
};
/* the columns the server-mode screens count on (App's ctx.g for team/raci/assigned; isManFixed only for a latest-scan
   row), from the enriched row */
const EXTRA = ["eol", "zeroday", "ransomware", "exploitable", "at_risk", "days_left", "sla_days", "kev_due", "team", "raci", "assigned", "man_fixed", "runs", "ssvc", "owasp", "port", "gov_fixed", "reopen_count", "ever_fixed", "sol", "status"];
const num = (v) => (typeof v === "number" && isFinite(v) ? v : null);
const extraOf = (f, gov, fi, latest, batches, runs) => {
  const g0 = (gov && gov[f.key]) || {};
  return [
    f.eol ? 1 : 0, f.zeroday ? 1 : 0, f.ransomware ? 1 : 0, f.exploitable ? 1 : 0, f.atRisk ? 1 : 0, num(f.daysLeft), num(f.slaDays), f.kevDue || null,
    g0.team || f.team || null, g0.raci || "R", (g0.assigned != null ? !!g0.assigned : f.lifecycle === "Open") ? 1 : 0,
    g0.fixed && f.batch === latest && !E.isRegressionOf(g0, fi, batches) ? 1 : 0, J(runs || []),
    (f.ssvc && f.ssvc.decision) || null, f.owasp || null, f.port == null || f.port === "" ? null : String(f.port),
    /* the Report's program metrics (engine metricsOf): marked remediated and not back since, reopened, ever fixed */
    g0.fixed && !E.isRegressionOf(g0, fi, batches) ? 1 : 0, f.reopenCount || 0, fi && (fi.cycles || []).length ? 1 : 0,
    /* the fix as the Report groups it (Appendix B) */
    String(f.sol || "").replace(/\u0000/g, "").trim() || null,
    /* the Remediation Board's column (App's ctx.g: a status someone saved, else To Do) */
    g0.status || "To Do",
  ];
};
/* the API went away (stopped, or a test ended) mid-build: nothing to report to, so stop without a crash; the build's
   writes are one transaction and roll back */
process.on("disconnect", () => process.exit(0));
const ask = (msg) =>
  new Promise((ok) => {
    if (!process.connected) process.exit(0);
    process.once("message", ok);
    process.send(msg, (e) => e && process.exit(0));
  });
/* history as runs of one lifecycle over consecutive scans, [scan, lifecycle, how many]: a finding not re-scanned in 40
   later scans is one entry, not 40 */
function runsOf(hist) {
  const out = [];
  for (const [b, lc] of hist) {
    const last = out[out.length - 1];
    if (last && last[1] === lc) last[2]++;
    else out.push([b, lc, 1]);
  }
  return out;
}
/* the stored rows, one scan part at a time, in stored order (a head saved whole is one part); fn(rows) per run */
async function eachRun(head, fn) {
  if (!isSplitScans(head)) {
    const d = head && typeof head === "object" && Array.isArray(head.data) ? head : null;
    if (d) fn(Array.isArray(d.links) ? unpackRows(d) : d.data);
    return;
  }
  /* runs in order; a part is read once per pass and dropped after its last run */
  const left = new Map();
  for (const [k, n] of head.runs) left.set(k, (left.get(k) || 0) + n);
  let cur = new Map();
  for (const [k, n] of head.runs) {
    let p = cur.get(k);
    if (!p) {
      const r = (await qq("SELECT value FROM vl_scan_parts WHERE workspace = $1 AND part = $2", [ws, k]))[0];
      p = { rows: r ? unpackRows(JSON.parse(r.value)) : [], at: 0 };
      cur.set(k, p);
    }
    fn(p.rows.slice(p.at, p.at + n));
    p.at += n;
    left.set(k, left.get(k) - n);
    if (!left.get(k)) cur.delete(k);
  }
}
const hashOf = (s) => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
};
async function main() {
  const t0 = Date.now();
  await client.connect();
  /* every read and the write from one snapshot: a save during the build can't mix an old run list with new parts */
  await qq("BEGIN ISOLATION LEVEL REPEATABLE READ");
  const versions = {};
  for (const r of await qq("SELECT name, value, version FROM vl_stores WHERE workspace = $1 AND name IN ('scans','remediation','policy','assets')", [ws]))
    versions[r.name] = { version: +r.version, row: r };
  const parse = (n, d) => (versions[n] ? cleanStore(n, JSON.parse(versions[n].row.value)) || d : d);
  const head = parse("scans", null);
  const gov = parse("remediation", {}), assets = parse("assets", {}), policy = parse("policy", {});
  const batches = head && Array.isArray(head.batches) ? head.batches : [];
  /* pass 1, light (key, scan, host, port, tool, CVEs per row): cross-scanner aliases and each scan's scope over every row,
     exactly as runEngine works them out, so the engine can then run on one shard of findings at a time */
  const tl = Date.now();
  const light = [],
    cves = new Set();
  let rawRows = 0,
    bytes = 0;
  await eachRun(head, (rows) => {
    for (const r of rows) {
      if (!r || typeof r !== "object") continue;
      rawRows++;
      light.push({ key: r.key || E.fingerprint(r), batch: r.batch, host: r.host, port: r.port, tool: r.tool, cves: r.cves });
      for (const c of r.cves || []) cves.add(String(c).toUpperCase());
    }
  });
  if (head && head.runs) for (const r of await qq("SELECT sum(length(value))::bigint n FROM vl_scan_parts WHERE workspace = $1", [ws])) bytes = +r.n || 0;
  const order = batches.slice().sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : a.id - b.id));
  const bPos = {};
  order.forEach((b, i) => (bPos[b.id] = i));
  /* a finding with its own record (governance or evidence) is never folded into another scanner's copy (ownRecord) */
  const evKeys = {};
  for (const r of await qq("SELECT key FROM vl_evidence WHERE workspace = $1 AND value <> '[]'", [ws])) evKeys[r.key] = 1;
  const keyAlias = E.crossSourceAliases(
    light.filter((x) => x.batch in bPos).sort((a, b) => bPos[a.batch] - bPos[b.batch]),
    E.engineEnvOf(gov, { evKeys }).ownRecord,
  );
  const byBatch = {};
  for (const x of light) {
    if (!(x.batch in bPos)) continue;
    const k = keyAlias[x.key] || x.key,
      bb = (byBatch[x.batch] = byBatch[x.batch] || {});
    const ex = bb[k];
    const tl = E.canonTool(x.tool);
    if (!ex) bb[k] = { host: x.host ? String(x.host).toLowerCase() : x.host, port: x.port, tools: [tl] };
    else if (ex.tools.indexOf(tl) < 0) ex.tools.push(tl);
  }
  const scopes = E.scopesOf(order, byBatch);
  light.length = 0;
  const tLight = Date.now() - tl,
    ti = Date.now();
  const { intel } = await ask({ type: "intel", cves: [...cves] });
  const tIntel = Date.now() - ti;
  let tRead = 0,
    tEnrich = 0;
  /* the same inputs App gives the engine: today, SLA windows (policy, else defaults), tiers, assets, governance */
  const today = E.localDay();
  E.setAS_OF(today);
  const sla = Object.assign({}, E.SLA_DEFAULTS, policy.sla || {});
  for (const k in sla) E.SLA_DAYS[k] = sla[k];
  const slaTier = policy.slaTier || { 1: { critical: 7, high: 15 } };
  const slaFor = (sev, tier) => (slaTier[tier] || {})[sev] || sla[sev];
  const env = Object.assign(E.engineEnvOf(gov, { intel, assets, sla, slaFor }), { summary: true, unenriched: true, keyAlias, scopes });
  /* shards of about 96 MB of stored rows each; every finding's rows land in one shard (by its key after aliases) */
  const shards = Math.max(1, Math.ceil(bytes / ((+process.env.VL_DERIVE_SHARD_MB || 96) * 1048576)));
  let peak = process.memoryUsage().heapUsed;
  let tEngine = 0,
    findings = 0,
    latest = order.length ? order[order.length - 1].id : 0;
  /* the lock the foreign keys need, taken first: a workspace delete then waits for this build instead of deadlocking */
  if (!(await qq("SELECT 1 FROM vl_workspaces WHERE name = $1 FOR KEY SHARE", [ws])).length) throw new Error("workspace is gone");
  await qq("DELETE FROM vl_findings WHERE workspace = $1", [ws]);
  await qq("DELETE FROM vl_finding_facts WHERE workspace = $1", [ws]);
  const cols = { key: [], batch: [], lifecycle: [], unverified: [], sev: [], sev_rank: [], risk: [], host: [], name: [], tool: [], first_seen: [], last_seen: [], sla_start: [], breached: [], kev: [], epss: [], gov_state: [], in_latest: [], active: [], parked: [], search: [], row: [], base: [], text: [], meta: [] };
  for (const n of EXTRA) cols[n] = [];
  /* plain text parameters in a multi-row VALUES: nothing to escape (an array literal or one JSON parameter made every
     long JSON string be escaped and parsed again, most of the build's time) */
  let tWrite = 0;
  const NAMES = ["key", "batch", "lifecycle", "unverified", "sev", "sev_rank", "risk", "host", "name", "tool", "first_seen", "last_seen", "sla_start", "breached", "kev", "epss", "gov_state", "in_latest", "active", "parked", "search", "row", "base", "text", "meta", ...EXTRA];
  const flush = async () => {
    if (!cols.key.length) return;
    const tw = Date.now();
    const params = [ws],
      tuples = [];
    for (let i = 0; i < cols.key.length; i++) {
      const ph = ["$1"];
      for (const n of NAMES) {
        params.push(cols[n][i]);
        ph.push("$" + params.length);
      }
      tuples.push("(" + ph.join(",") + ")");
    }
    await qq("INSERT INTO vl_findings (workspace, " + NAMES.join(", ") + ") VALUES " + tuples.join(","), params);
    for (const k in cols) cols[k] = [];
    tWrite += Date.now() - tw;
  };
  for (let sh = 0; sh < shards; sh++) {
  const raw = [],
    tr = Date.now();
  await eachRun(head, (rows) => {
    for (const r of rows) {
      if (!r || typeof r !== "object") continue;
      if (shards > 1) {
        const k = r.key || E.fingerprint(r);
        if (hashOf(keyAlias[k] || k) % shards !== sh) continue;
      }
      raw.push(r);
    }
  });
  tRead += Date.now() - tr;
  /* the governance facts per stored key, from the rows as stored (before the engine lowercases hosts) */
  const facts = new Map();
  for (const r of raw) addFacts(facts, r);
  const fk = [...facts.keys()];
  for (let i = 0; i < fk.length; i += 2000) {
    const params = [ws],
      tuples = [];
    for (const k of fk.slice(i, i + 2000)) {
      params.push(k, JSON.stringify(facts.get(k)));
      tuples.push("($1,$" + (params.length - 1) + ",$" + params.length + ")");
    }
    await qq("INSERT INTO vl_finding_facts (workspace, key, facts) VALUES " + tuples.join(","), params);
  }
  facts.clear();
  const te = Date.now();
  const eng = E.runEngine(raw, batches, env);
  peak = Math.max(peak, process.memoryUsage().heapUsed);
  raw.length = 0;
  tEngine += Date.now() - te;
  findings += eng.data.length;
  /* each row's copy before enrichment, then enriched as runEngine does */
  const tn = Date.now();
  for (const f of eng.data) f.atk = E.attackRuleOf(f);
  const bases = eng.data.map(lightJson);
  for (const f of eng.data) E.enrichRow(f, env, eng.findings);
  tEnrich += Date.now() - tn;
  const active = new Set(E.activeOf(eng.data, eng.latest, gov, eng.findings, batches).map((f) => f.key));
  /* App's parked: in the latest scan, not Fixed, marked false positive or accepted */
  const parkedOf = (f) => {
    const g = E.govState(gov, f.key);
    return f.batch === eng.latest && f.lifecycle !== "Fixed" && (g === "fp" || g === "accepted");
  };
  for (let i = 0; i < eng.data.length; i++) {
    const f = eng.data[i];
    const fi = eng.findings[f.key] || {};
    const meta = Object.assign({}, fi, { history: undefined, runs: runsOf(fi.history || []) });
    cols.key.push(f.key);
    cols.batch.push(String(f.batch));
    cols.lifecycle.push(f.lifecycle || null);
    cols.unverified.push(f.unverified ? 1 : 0);
    cols.sev.push(f.sev || null);
    cols.sev_rank.push(SEV_RANK[f.sev] != null ? SEV_RANK[f.sev] : 0);
    cols.risk.push(typeof f.risk === "number" ? f.risk : null);
    cols.host.push(f.host == null ? null : String(f.host));
    cols.name.push(f.name == null ? null : String(f.name));
    cols.tool.push(f.tool == null ? null : String(f.tool));
    cols.first_seen.push(f.firstSeen || null);
    cols.last_seen.push(f.lastSeen || null);
    cols.sla_start.push(f.slaStart || null);
    cols.breached.push(f.breached ? 1 : 0);
    cols.kev.push(f.kev ? 1 : 0);
    cols.epss.push(typeof f.epss === "number" ? f.epss : null);
    cols.gov_state.push(E.govState(gov, f.key) || null);
    cols.in_latest.push(f.batch === eng.latest ? 1 : 0);
    cols.active.push(active.has(f.key) ? 1 : 0);
    cols.parked.push(parkedOf(f) ? 1 : 0);
    /* what the findings search matches in normal mode (name, host:port, CVEs, CWEs, SSVC decision) and the key */
    cols.search.push([f.name, f.host + (f.port ? ":" + f.port : ""), f.key, ...(f.cves || []), ...(f.cwe || []), f.ssvc && f.ssvc.decision ? "ssvc:" + f.ssvc.decision : null].filter((x) => x != null).join(" ").toLowerCase());
    cols.row.push(lightJson(f));
    cols.base.push(bases[i]);
    cols.text.push(heavy(f));
    cols.meta.push(J(meta));
    extraOf(f, gov, fi, eng.latest, batches, meta.runs).forEach((v, j) => cols[EXTRA[j]].push(v));
    if (cols.key.length >= 1000) await flush();
  }
  await flush();
  }
  const built = {
    derive: DERIVE_VERSION,
    scans: versions.scans ? versions.scans.version : 0,
    remediation: versions.remediation ? versions.remediation.version : 0,
    policy: versions.policy ? versions.policy.version : 0,
    assets: versions.assets ? versions.assets.version : 0,
  };
  const scope = {};
  for (const b in scopes.scope) scope[b] = Object.keys(scopes.scope[b]);
  const fscope = {};
  for (const b in scopes.fscope) fscope[b] = Object.keys(scopes.fscope[b]);
  await qq(
    `INSERT INTO vl_derived (workspace, built_from, built_at, as_of, latest, scan_order, scope, findings, raw_rows, ms, fscope, error)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULL)
     ON CONFLICT (workspace) DO UPDATE SET built_from = $2, built_at = $3, as_of = $4, latest = $5, scan_order = $6, scope = $7, findings = $8, raw_rows = $9, ms = $10, fscope = $11, error = NULL`,
    [ws, JSON.stringify(built), new Date().toISOString(), today, String(latest), JSON.stringify(order.map((b) => b.id)), JSON.stringify(scope), findings, rawRows, Date.now() - t0, JSON.stringify(fscope)],
  );
  await qq("COMMIT");
  /* every build replaces the workspace's rows: let the space of the old ones be reused now, not when autovacuum gets
     to it (a big workspace left ~1 GB of dead rows per build) */
  const tv = Date.now();
  await qq("VACUUM (ANALYZE) vl_findings").catch(() => {});
  return { findings, raw: rawRows, shards, vacuumMs: Date.now() - tv, lightMs: tLight, intelMs: tIntel, readMs: tRead, enrichMs: tEnrich, writeMs: tWrite, ms: Date.now() - t0, engineMs: tEngine, heapMB: Math.round(peak / 1048576) };
}
/* decisions changed on some findings: enrichment redone from each one's stored copy before enrichment (the engine's own
   last step, so the same as a full build), and whether it is open; nothing else moves */
async function updateKeys() {
  const t0 = Date.now();
  await client.connect();
  /* every read and the write from one snapshot: a save during the build can't mix an old run list with new parts */
  await qq("BEGIN ISOLATION LEVEL REPEATABLE READ");
  const st = {};
  for (const r of await qq("SELECT name, value, version FROM vl_stores WHERE workspace = $1 AND name IN ('scans','remediation','policy','assets')", [ws]))
    st[r.name] = r;
  const P = (n, d) => (st[n] ? cleanStore(n, JSON.parse(st[n].value)) || d : d);
  const d = (await qq("SELECT built_from, as_of FROM vl_derived WHERE workspace = $1", [ws]))[0];
  if (!d) return { keys: 0, skipped: "no build yet" };
  const from = JSON.parse(d.built_from);
  /* only on top of a build of the same scans, policy and assets made today; anything else needs the full build */
  if (from.derive !== DERIVE_VERSION || (from.scans || 0) !== (st.scans ? +st.scans.version : 0) || (from.policy || 0) !== (st.policy ? +st.policy.version : 0) || (from.assets || 0) !== (st.assets ? +st.assets.version : 0) || d.as_of !== E.localDay())
    return { keys: 0, skipped: "full build needed" };
  const head = P("scans", null),
    gov = P("remediation", {}),
    assets = P("assets", {}),
    policy = P("policy", {});
  const batches = head && Array.isArray(head.batches) ? head.batches : [];
  const order = batches.slice().sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : a.id - b.id));
  const latest = order.length ? order[order.length - 1].id : 0;
  const rows = await qq("SELECT key, base, text, meta FROM vl_findings WHERE workspace = $1 AND kh = ANY(ARRAY(SELECT md5(x) FROM unnest($2::text[]) x))", [ws, keys]);
  const fs = [],
    findings = {};
  const cves = new Set();
  for (const r of rows) {
    const f = Object.assign(JSON.parse(r.base), r.text ? JSON.parse(r.text) : {});
    findings[r.key] = JSON.parse(r.meta);
    for (const c of f.cves || []) cves.add(String(c).toUpperCase());
    fs.push(f);
  }
  const { intel } = await ask({ type: "intel", cves: [...cves] });
  E.setAS_OF(E.localDay());
  const sla = Object.assign({}, E.SLA_DEFAULTS, policy.sla || {});
  for (const k in sla) E.SLA_DAYS[k] = sla[k];
  const slaTier = policy.slaTier || { 1: { critical: 7, high: 15 } };
  const env = E.engineEnvOf(gov, { intel, assets, sla, slaFor: (sv, t) => (slaTier[t] || {})[sv] || sla[sv] });
  for (const f of fs) E.enrichRow(f, env, findings);
  const active = new Set(E.activeOf(fs, latest, gov, findings, batches).map((f) => f.key));
  if (!(await qq("SELECT 1 FROM vl_workspaces WHERE name = $1 FOR KEY SHARE", [ws])).length) throw new Error("workspace is gone");
  for (let i = 0; i < fs.length; i += 500) {
    const part = fs.slice(i, i + 500),
      params = [ws],
      tuples = [];
    for (const f of part) {
      const meta = findings[f.key];
      const g = E.govState(gov, f.key) || null;
      const parked = f.batch === latest && f.lifecycle !== "Fixed" && (g === "fp" || g === "accepted");
      const vals = [f.key, f.sev || null, SEV_RANK[f.sev] != null ? SEV_RANK[f.sev] : 0, typeof f.risk === "number" ? f.risk : null, f.breached ? 1 : 0, f.kev ? 1 : 0, typeof f.epss === "number" ? f.epss : null, g, active.has(f.key) ? 1 : 0, parked ? 1 : 0, lightJson(f), J(meta), ...extraOf(f, gov, meta, latest, batches, meta.runs)];
      tuples.push("(" + vals.map((v) => (params.push(v), "$" + params.length)).join(",") + ")");
    }
    await qq(
      `UPDATE vl_findings AS t SET sev = v.sev, sev_rank = v.sev_rank::int, risk = v.risk::real, breached = v.breached::int, kev = v.kev::int,
         epss = v.epss::real, gov_state = v.gov_state, active = v.active::int, parked = v.parked::int, row = v.row, meta = v.meta,
         eol = v.eol::int, zeroday = v.zeroday::int, ransomware = v.ransomware::int, exploitable = v.exploitable::int, at_risk = v.at_risk::int,
         days_left = v.days_left::real, sla_days = v.sla_days::real, kev_due = v.kev_due, team = v.team, raci = v.raci,
         assigned = v.assigned::int, man_fixed = v.man_fixed::int, runs = v.runs, ssvc = v.ssvc, owasp = v.owasp, port = v.port,
         gov_fixed = v.gov_fixed::int, reopen_count = v.reopen_count::int, ever_fixed = v.ever_fixed::int, status = v.status
       FROM (VALUES ${tuples.join(",")}) AS v(key, sev, sev_rank, risk, breached, kev, epss, gov_state, active, parked, row, meta, ${EXTRA.join(", ")})
       WHERE t.workspace = $1 AND t.kh = md5(v.key)`,
      params,
    );
  }
  from.remediation = st.remediation ? +st.remediation.version : 0;
  await qq("UPDATE vl_derived SET built_from = $2 WHERE workspace = $1", [ws, JSON.stringify(from)]);
  await qq("COMMIT");
  return { keys: fs.length, ms: Date.now() - t0 };
}
(keys ? updateKeys() : main()).then(
  async (r) => {
    await client.end();
    await send({ type: "done", result: r });
    process.exit(0);
  },
  async (e) => {
    await client.query("ROLLBACK").catch(() => {});
    await client.end().catch(() => {});
    await send({ type: "error", error: String((e && e.stack) || e).slice(0, 2000) });
    process.exit(1);
  },
);
