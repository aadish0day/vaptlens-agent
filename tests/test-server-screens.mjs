/* Server mode screens (scale design): Assets and SLA & RACI count on the server (server/screens.mjs) what the browser
   counts from every finding in normal mode. On one small fixture of our own (three scans, five hosts, a fixed and
   reopened finding, a false positive, an accepted risk, a finding marked remediated, a team and an unassigned critical,
   end-of-life and zero-day names), the browser's own functions (hostProfilesRaw, registersOf, slaNumbers, assetsCsv over
   runEngine + activeOf, as App runs them) and the server's numbers fed through the server-mode functions
   (hostProfilesBig, slaNumbersBig) must give the same screens. */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { build } from "esbuild";
import { requirePg } from "./pg.mjs";

requirePg("test-server-screens");
process.env.VL_OFFLINE = "1";
process.env.VL_QUIET = "1";
const dir = mkdtempSync(join(tmpdir(), "vl-screens-"));
const out = join(dir, "screens.cjs");
await build({
  stdin: {
    contents: `
      export { runEngine, setAS_OF, localDay } from "./src/lib/engine";
      export { activeOf, govState, isRegressionOf, engineEnvOf } from "./src/app/appUtils";
      export { hostProfilesRaw, hostProfilesBig, registersOf } from "./src/app/views/assets/utils";
      export { slaNumbers, slaNumbersBig } from "./src/app/views/sla/utils";
      export { assetsCsv } from "./src/app/lib/integrations";
      export { SLA_DAYS } from "./src/lib/data";
      export { SLA_DEFAULTS, metricsOf, complianceOf } from "./src/lib/engine";
      export { reportNumbers, reportNumbersBig } from "./src/app/views/report/utils";
      export { toCsv } from "./src/app/lib/save";
      export { tagsOf, boardCol } from "./src/app/lib/common";
      export { historyRows } from "./src/app/views/dashboard/utils";
      export { applyFilters } from "./src/app/views/findings/utils";
      export { icsLeftOut } from "./src/app/views/sla/utils";
      export { engineFromRows } from "./src/app/views/big/allRows";
      export { buildAttackGraph } from "./src/lib/engine";
    `,
    resolveDir: process.cwd(),
    sourcefile: "screens-entry.ts",
    loader: "ts",
  },
  bundle: true,
  format: "cjs",
  platform: "node",
  outfile: out,
  logLevel: "error",
  tsconfig: "tsconfig.json",
});
const M = createRequire(import.meta.url)(out);
rmSync(dir, { recursive: true, force: true });

const { handler } = await import("../server/server.mjs");
const srv = createServer(handler);
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + srv.address().port;
let cookie = "";
async function api(path, o = {}) {
  const res = await fetch(base + path, { method: o.method || "GET", headers: Object.assign({ "Content-Type": "application/json" }, cookie ? { Cookie: cookie } : {}), body: o.body === undefined ? undefined : JSON.stringify(o.body) });
  const m = /vl_sid=([^;]*)/.exec(res.headers.get("set-cookie") || "");
  if (m) cookie = "vl_sid=" + m[1];
  return { status: res.status, data: await res.json().catch(() => null) };
}
let passed = 0;
const check = (name, fn) => {
  fn();
  passed++;
  console.log("  ✓ " + name);
};

/* ---------- the fixture ---------- */
const row = (id, batch, host, name, sev, extra = {}) =>
  Object.assign({ id: batch + ":" + id, batch, host, port: "443", key: host + "|443|n:" + id, pluginId: "nessus:" + id, name, sev, cvss: { critical: 9.8, high: 7.5, medium: 5, low: 3, info: 0 }[sev], cves: [], tool: "Nessus", desc: name }, extra);
/* scanner text with a NUL character (real reports have them): stored JSON must stay readable as jsonb */
const zd = { cves: ["CVE-2026-0001"], desc: "Zero-day RCE in Foo\u0000 (raw scanner text)" };
const s1 = [
  row("php", 1, "a", "PHP 7.4 detected", "high"),
  row("zd", 1, "a", "Zero-day RCE in Foo", "critical", zd),
  row("ciph", 1, "a", "Weak cipher", "medium"),
  row("ban", 1, "a", "Banner", "info"),
  row("old", 1, "b", "Old thing (EOL)", "low"),
  row("critb", 1, "b", "Crit B", "critical"),
];
const s2 = s1.filter((x) => !/ciph/.test(x.key)).map((x) => Object.assign({}, x, { batch: 2, id: "2:" + x.key })).concat([row("newh", 2, "b", "New high", "high")]);
const s3 = s2
  .filter((x) => !/critb/.test(x.key))
  .map((x) => Object.assign({}, x, { batch: 3, id: "3:" + x.key }))
  .concat([row("ciph", 3, "a", "Weak cipher", "medium"), row("zd", 3, "c", "Zero-day RCE in Foo", "critical", zd), row("php", 3, "c", "PHP 7.4 detected", "high"), row("d1", 3, "d.example.com", "SSL Medium Strength Cipher Suites", "medium")]);
const batches = [
  { id: 1, date: "2026-09-01", label: "Scan 1", tool: "Nessus", scope: ["a", "b"] },
  { id: 2, date: "2026-10-15", label: "Scan 2", tool: "Nessus", scope: ["a", "b"] },
  { id: 3, date: "2026-12-01", label: "Scan 3", tool: "Nessus", scope: ["a", "b", "c", "d.example.com", "e-idle"] },
];
const data = s1.concat(s2, s3);
const gov = {
  "b|443|n:newh": { state: "fp", approvedBy: "root", reason: "test" },
  "a|443|n:ban": { state: "accepted", until: "2027-06-01", approvedBy: "root", reason: "test" },
  "c|443|n:php": { fixed: true, fixedAt: "2026-12-20T00:00:00.000Z", status: "Remediated" },
  "a|443|n:zd": { team: "Web Team", assigned: true, raci: "A" },
};
const assets = { a: { tier: 1, bu: "Web" }, "f-cmdb": { bu: "Ops" } };

/* ---------- the browser, as App runs it ---------- */
M.setAS_OF(M.localDay());
const sla = Object.assign({}, M.SLA_DEFAULTS);
const slaTier = { 1: { critical: 7, high: 15 } };
const slaFor = (sv, t) => (slaTier[t] || {})[sv] || sla[sv];
const eng = M.runEngine(JSON.parse(JSON.stringify(data)), batches, M.engineEnvOf(gov, { intel: {}, assets, sla, slaFor }));
const latest = eng.latest;
const active = M.activeOf(eng.data, latest, gov, eng.findings, batches);
const stateOf = (k) => M.govState(gov, k);
const g = (f) => {
  const x = gov[f.key] || {};
  return { team: x.team || f.team, raci: x.raci || "R", assigned: x.assigned != null ? x.assigned : f.lifecycle === "Open" };
};
const ctx = {
  active, data: eng.data, batches, eng, assets, sla, gov, stateOf, g,
  isManFixed: (x) => { const g0 = gov[x.key]; return !!(g0 && g0.fixed && x.batch === latest && !M.isRegressionOf(g0, eng.findings[x.key], batches)); },
};
assert.ok(active.length >= 6, "the fixture has open findings: " + active.length);

/* ---------- the server ---------- */
assert.equal((await api("/api/auth/setup", { method: "POST", body: { username: "root", name: "Root", password: "Correct-Horse-9" } })).status, 200);
assert.equal((await api("/api/workspaces", { method: "POST", body: { name: "Screens" } })).status, 201);
const put = async (name, value) => {
  const cur = (await api("/api/stores/Screens/" + name)).data;
  const r = await api("/api/stores/Screens/" + name, { method: "PUT", body: { data: value, version: cur ? cur.version || 0 : 0 } });
  assert.equal(r.status, 200, name + ": " + JSON.stringify(r.data).slice(0, 300));
};
await put("policy", { sod: false, slaTier });
await put("assets", assets);
await put("scans", { v: 2, keyV: 2, seq: 3, batches, data });
await put("remediation", gov);
const st = (await api("/api/ws/Screens/derived?wait=1")).data;
assert.ok(st.current, JSON.stringify(st));
const A = (await api("/api/ws/Screens/screen/assets")).data;
const S = (await api("/api/ws/Screens/screen/sla")).data;
const big = Object.assign({}, ctx, { big: { rows: data.length } });

check("Assets: every host's counts, asset risk and end-of-life flag", () => {
  const pick = (h) => ({ host: h.host, counts: h.counts, score: h.score, eol: h.eol, tier: h.tier, bu: h.bu });
  const want = M.hostProfilesRaw(ctx).map(pick);
  const got = M.hostProfilesBig(big, A).map(pick);
  assert.deepEqual(got, want);
  assert.ok(want.some((h) => h.host === "e-idle" && h.score === 0), "a host scans covered without findings is listed");
  assert.ok(want.some((h) => h.host === "f-cmdb"), "a host only in the CMDB is listed");
});
check("Assets: zero-day and end-of-life registers", () => {
  assert.deepEqual(A.zeroday.concat(A.eol), M.registersOf(active));
  assert.ok(A.zeroday.length && A.eol.length, "the fixture has both");
});
check("Assets: the CMDB export", () => {
  assert.equal(M.assetsCsv(big, A), M.assetsCsv(ctx));
});
check("SLA & RACI: breaches, projection, RACI, unassigned criticals, trend, aging and threat trajectories", () => {
  const want = M.slaNumbers(ctx),
    got = M.slaNumbersBig(big, S, { rows: want.breachedList.slice(0, 50) });
  for (const k of ["bd", "proj", "months", "raci", "aging", "traj"]) assert.deepEqual(got[k], want[k], k);
  assert.equal(got.breachedN, want.breachedN);
  assert.equal(got.unassignedN, want.unassignedN);
  assert.ok(want.unassignedN >= 1 && want.months.length === 3, "the fixture has an unassigned critical and three scans");
  assert.ok(want.aging.some((a) => a.values.some((v) => v > 0)));
});
check("SLA calendar: what falls due each week", () => {
  const due = (x) => x.daysLeft;
  const weeks = new Array(8).fill(0);
  let overdue = 0;
  for (const x of active.filter((x) => x.sev !== "info")) due(x) < 0 ? overdue++ : due(x) < 56 && weeks[Math.floor(due(x) / 7)]++;
  assert.deepEqual(S.calendar, { overdue, weeks });
});
{
  const br = (await api("/api/ws/Screens/findings?breached=1&sort=sla&limit=50")).data;
  const un = (await api("/api/ws/Screens/findings?sev=critical&unassigned=1&light=1")).data;
  const host = (await api("/api/ws/Screens/findings?host=a&sort=risk&limit=200")).data;
  const nope = (await api("/api/ws/Screens/screen/nope")).status;
  check("lists: breached in SLA order, unassigned criticals (light rows), a host's findings", () => {
    assert.deepEqual(br.rows.map((x) => x.key), M.slaNumbers(ctx).breachedList.map((x) => x.key));
    assert.deepEqual(un.rows.map((x) => x.key).sort(), M.slaNumbers(ctx).unassignedCrit.map((x) => x.key).sort());
    assert.equal(host.total, active.filter((x) => x.host === "a").length);
    assert.equal(nope, 404);
  });
}
{
  /* run-4 gap: a search for host:port (as the HOST cell shows it) or a port found nothing, in both modes */
  const f0 = { q: "", sev: [], tools: [], hosts: [], ports: [], bus: [], cross: {} };
  const local = (q) => M.applyFilters(active, Object.assign({}, f0, { q }), {}).map((x) => x.key).sort();
  for (const q of ["a:443", "443", "B:443"]) {
    const srv = (await api("/api/ws/Screens/findings?limit=200&q=" + encodeURIComponent(q))).data;
    check("search " + q + ": host:port and port, server as the browser", () => {
      assert.ok(local(q).length > 0, "normal mode finds it");
      assert.deepEqual(srv.rows.map((x) => x.key).sort(), local(q));
    });
  }
}
{
  /* run-4 gap: the .ics export names what falls due after 90 days; server mode counts it with dl_min, light rows carry the port */
  const later = (await api("/api/ws/Screens/findings?dl_min=90.001&limit=1")).data;
  const within = (await api("/api/ws/Screens/findings?dl_max=90&sort=due&light=1")).data;
  /* the fixture has none past 90 days; the cut follows its latest due date, which moves with today */
  const cut = Math.max(...active.map((x) => x.daysLeft)) - 0.5;
  const later60 = (await api("/api/ws/Screens/findings?dl_min=" + cut + "&limit=1")).data;
  check(".ics: what falls due after 90 days is counted, light rows have the port", () => {
    assert.equal(later.total, active.filter((x) => x.daysLeft > 90.001).length);
    assert.equal(within.rows.length + later.total, active.length);
    assert.ok(later60.total > 0 && later60.total === active.filter((x) => x.daysLeft >= cut).length);
    assert.ok(within.rows.every((x) => x.port === "443"));
    assert.match(M.icsLeftOut(3, false), /^3 findings due more than 90 days ahead are left out/);
    assert.equal(M.icsLeftOut(0, false), "");
    assert.match(M.icsLeftOut(0, true), /first 50,000/);
  });
}
{
  /* run-4 gap C-PPRI-08: a bad manager email and the same person as second approver are refused by the server, with the
     reason the page shows (approvers.mjs is shared) */
  const { approverWhy } = await import("../server/approvers.mjs");
  const req = (approverEmail, secondaryApproverEmail) =>
    api("/api/approvals/request", { method: "POST", body: { workspace: "Screens", title: "Weak TLS", assetRef: "HOST-1A2B", approverEmail, secondaryApproverEmail } });
  const bad = await req("not-an-email", "not-an-email");
  const same = await req("lead@example.com", "Lead@Example.com");
  const badSec = await req("lead@example.com", "not-an-email");
  check("approval request: bad manager email, bad or same second approver refused with the page's reason", () => {
    assert.equal(bad.status, 400);
    assert.equal(bad.data.error, approverWhy("not-an-email", "").msg);
    assert.equal(same.status, 400);
    assert.equal(same.data.error, "The secondary approver has to be a different person.");
    assert.equal(badSec.status, 400);
    assert.equal(badSec.data.error, "The secondary approver's email isn't valid.");
    assert.deepEqual(approverWhy("lead@example.com", "sec@example.com"), { msg: "", manager: false, second: false });
    assert.equal(approverWhy("a@b.co\r\nBcc: x@y.z", "").manager, true, "no header tricks");
  });
}
/* the screens that load every row (engineFromRows) must see what the engine sees */
{
  const page = (await api("/api/ws/Screens/screen/rows")).data;
  /* the app's scan list is in upload order: handed over backwards, the latest scan must still be the latest */
  const got = M.engineFromRows([page], batches.slice().reverse());
  const openKeys = (e) => M.activeOf(e.data, e.latest, gov, e.findings, batches).map((f) => f.key + " " + f.sev + " " + f.lifecycle).sort();
  const perScan = (e) => e.data.map((f) => [f.batch, f.key, f.lifecycle, !!f.unverified, f.reopenCount || 0].join(" ")).sort();
  check("All rows: open findings, every scan's lifecycle, metrics, coverage", () => {
    assert.equal(page.next, null);
    assert.deepEqual(openKeys(got), openKeys(eng));
    assert.deepEqual(perScan(got), perScan(eng));
    const m = (e) => M.metricsOf(e, gov, sla, { slaFor, assets, isRegression: (g0, fi) => M.isRegressionOf(g0, fi, batches) });
    assert.deepEqual(m(got), m(eng));
    for (const b of batches) for (const f of eng.data) assert.equal(got.covers(b.id, f), eng.covers(b.id, f), b.id + " " + f.key);
    assert.deepEqual(got.scope, eng.scope);
    /* attack paths classify from the description, which these rows don't carry: the server's stored class must match */
    const paths = (e) => {
      const g = M.buildAttackGraph(M.activeOf(e.data, e.latest, gov, e.findings, batches).map((f) => Object.assign({}, f)), assets);
      return Object.fromEntries(Object.entries(g.hosts).map(([h, n]) => [h, [n.initial.map((f) => f.key + " " + f.attack.id).sort(), n.lateral.map((f) => f.key + " " + f.attack.id).sort()]]));
    };
    assert.deepEqual(paths(got), paths(eng));
    assert.deepEqual(got.order.map((b) => b.id), eng.order.map((b) => b.id));
  });
}
/* Executive Report */
{
  const R = (await api("/api/ws/Screens/screen/report")).data;
  const ledger = await (await fetch(base + "/api/ws/Screens/export/ledger", { headers: { Cookie: cookie } })).text();
  const { LEDGER_HEAD, ledgerRow } = await import("../server/csv.mjs");
  const top = active.slice().sort((x, y) => y.risk - x.risk);
  check("Report: per-severity counts, RACI (page and Word), threat trends per scan", () => {
    const want = M.reportNumbers(ctx, active),
      got = M.reportNumbersBig(big, R, S);
    assert.deepEqual(got.sev, want.sev);
    assert.deepEqual(got.raci, want.raci);
    assert.deepEqual(got.rc, want.rc);
    for (const b of batches) for (const k of ["kev", "zeroday", "ransomware", "exploitable"]) assert.equal(got.trajOf(b, k), want.trajOf(b, k), k + " " + b.id);
  });
  check("Report: program metrics", () => {
    const m = M.metricsOf(eng, gov, sla, { slaFor, assets, isRegression: (g0, fi) => M.isRegressionOf(g0, fi, batches) });
    const want = {};
    for (const k of Object.keys(R.metrics)) want[k] = m[k];
    assert.deepEqual(R.metrics, want);
    assert.ok(m.closed + m.manualPending > 0 && m.mttrAll != null, "the fixture has closed cycles and a finding marked remediated");
  });
  check("Report: riskiest findings, fixes, compliance, exceptions, tools", () => {
    assert.deepEqual(R.top.map((x) => x.risk), top.slice(0, 500).map((x) => x.risk));
    assert.deepEqual(R.top.map((x) => x.key).sort(), top.slice(0, 500).map((x) => x.key).sort());
    assert.ok("desc" in R.top[0], "the long fields come with them (Appendix A)");
    const fx = {};
    for (const x of active) {
      const k = String(x.sol || "").trim() || "No fix in the scan";
      const e = (fx[k] = fx[k] || { n: 0, hosts: new Set(), risk: 0 });
      e.n++;
      e.hosts.add(x.host + (x.port ? ":" + x.port : ""));
      e.risk += x.risk || 0;
    }
    assert.deepEqual(Object.fromEntries(R.fixes.map((f) => [f.sol, [f.n, f.hostsN, Math.round(f.risk * 1000)]])), Object.fromEntries(Object.entries(fx).map(([k, e]) => [k, [e.n, e.hosts.size, Math.round(e.risk * 1000)]])));
    const cp = {};
    for (const x of active) cp[x.owasp || "Unmapped"] = (cp[x.owasp || "Unmapped"] || 0) + 1;
    assert.deepEqual(Object.fromEntries(R.comp.map((c) => [c.cat, c.n])), cp);
    const exc = eng.data.filter((x) => x.batch === latest && x.lifecycle !== "Fixed" && ["fp", "accepted", "requested"].includes((gov[x.key] || {}).state));
    assert.deepEqual(R.exc.map((x) => x.key).sort(), exc.map((x) => x.key).sort());
    assert.ok(R.exc.length >= 1);
  });
  check("Report: the streamed Findings ledger has the browser's rows and cells", () => {
    const want = M.toCsv([LEDGER_HEAD].concat(top.map((x, i) => ledgerRow(x, i, g(x).team, x.compliance || M.complianceOf(x)))));
    const norm = (t) => t.split("\r\n").map((l) => l.replace(/^\d+,/, "")).sort();
    assert.deepEqual(norm(ledger), norm(want));
  });
}
/* history charts (dashboard "Trend over time", "Findings per scan batch") count per scan what is open by today's
   decisions: the last point equals the active list, per severity, and a false positive or accepted risk is in no scan */
check("history charts: the last scan's point is the active list; false positives and accepted risks are in no scan", () => {
  const h = M.historyRows(ctx);
  const onLatest = h.filter((x) => x.batch === latest);
  assert.equal(onLatest.length, active.length);
  for (const sv of ["critical", "high", "medium", "low", "info"])
    assert.equal(onLatest.filter((x) => x.sev === sv).length, active.filter((x) => x.sev === sv).length, sv);
  assert.ok(Object.keys(gov).some((k) => ["fp", "accepted"].includes(stateOf(k))), "the fixture has both");
  assert.ok(!h.some((x) => ["fp", "accepted"].includes(stateOf(x.key))));
  assert.ok(eng.data.some((x) => x.lifecycle !== "Fixed" && ["fp", "accepted"].includes(stateOf(x.key))), "the rows the old filter counted");
});
/* the evidence pack for auditors, written by the server as it streams */
{
  const C = await import("../server/csv.mjs");
  const JSZip = (await import("jszip")).default;
  const id = (await api("/api/ws/Screens/export/evidence", { method: "POST", body: { digest: "# digest" } })).data.id;
  const res = await fetch(base + "/api/ws/Screens/export/evidence/" + id, { headers: { Cookie: cookie } });
  const zipBuf = Buffer.from(await res.arrayBuffer());
  const again = (await fetch(base + "/api/ws/Screens/export/evidence/" + id, { headers: { Cookie: cookie } })).status;
  const Z = await JSZip.loadAsync(zipBuf, { checkCRC32: true });
  const f = async (n) => Z.file(n).async("string");
  const files = Object.keys(Z.files).sort();
  const sorted = (t) => t.split("\r\n").sort();
  const top = active.slice().sort((x, y) => y.risk - x.risk);
  const wantActive = M.toCsv([C.PACK_ACTIVE_HEAD].concat(top.map((x) => { const g0 = gov[x.key] || {}; return C.packActiveRow(x, { team: g(x).team, ticket: g0.ticket || null, status: g0.status || "To Do" }, x.compliance || M.complianceOf(x), C.openLife(x)); })));
  const wantHist = M.toCsv([C.PACK_HISTORY_HEAD].concat(Object.keys(eng.findings).map((k) => C.packHistoryRow(k, eng.findings[k]))));
  const wantExc = M.toCsv([C.PACK_EXC_HEAD].concat(Object.keys(gov).filter((k) => C.isException(gov[k])).map((k) => { const fi = eng.findings[k] || {}; return C.packExcRow(k, gov[k], fi, stateOf(k), fi.lastBatch === latest); })));
  const wantScans = M.toCsv([C.PACK_SCANS_HEAD].concat(batches.map((b) => C.packScanRow(b, Object.keys(eng.scope[b.id] || {}).length))));
  const m = M.metricsOf(eng, gov, sla, { slaFor, assets, isRegression: (g0, fi) => M.isRegressionOf(g0, fi, batches) });
  const thr = (() => { const r = active.map((x) => x.risk || 0).sort((a, b) => b - a).slice(0, 10); return Math.round(100 * (1 - r.reduce((p, v) => p * (1 - (0.35 * v) / 100), 1))); })();
  const actual = { active: await f("findings-active.csv"), hist: await f("findings-history.csv"), exc: await f("exceptions.csv"), scans: await f("scans.csv"), kpis: await f("kpis.csv"), digest: await f("digest.md"), audit: await f("audit-log.csv"), readme: await f("README.txt") };
  check("evidence pack: a valid ZIP (CRC checked) with every file; the link works once", () => {
    assert.deepEqual(files, ["README.txt", "audit-log.csv", "digest.md", "exceptions.csv", "findings-active.csv", "findings-history.csv", "kpis.csv", "scans.csv"]);
    assert.equal(again, 404);
    assert.equal(actual.digest, "# digest");
    assert.match(actual.readme, /Audit chain: intact/);
    assert.ok(actual.audit.split("\r\n").length > 3, "the audit trail is in it");
  });
  check("evidence pack: open findings, histories, exceptions, scans and KPIs as the browser's pack writes them", () => {
    assert.deepEqual(sorted(actual.active), sorted(wantActive));
    assert.deepEqual(sorted(actual.hist), sorted(wantHist));
    assert.deepEqual(sorted(actual.exc), sorted(wantExc));
    assert.deepEqual(sorted(actual.scans), sorted(wantScans));
    assert.equal(actual.kpis, M.toCsv(C.packKpis(m, thr)));
  });
}
/* a decision moves the numbers at once (no rebuild): the server's screen follows the decision update */
{
  gov["c|443|n:zd"] = { team: "Ops", assigned: true };
  await put("remediation", gov);
  await api("/api/ws/Screens/derived?wait=1");
  const S2 = (await api("/api/ws/Screens/screen/sla")).data;
  const eng2 = M.runEngine(JSON.parse(JSON.stringify(data)), batches, M.engineEnvOf(gov, { intel: {}, assets, sla, slaFor }));
  const ctx2 = Object.assign({}, ctx, { eng: eng2, data: eng2.data, active: M.activeOf(eng2.data, eng2.latest, gov, eng2.findings, batches) });
  check("a decision (team, assignment) is in the server's numbers right away", () => {
    const want = M.slaNumbers(ctx2),
      got = M.slaNumbersBig(Object.assign({}, ctx2, { big: {} }), S2, null);
    assert.deepEqual(got.raci, want.raci);
    assert.equal(got.unassignedN, want.unassignedN);
  });
}
/* Remediation Board in server mode (screen/board): the browser's board (Remediation.tsx) worked out here from the same
   rows: columns by saved status, by priority; Remediated = marked remediated, waiting for a re-scan; stage counts;
   the search box (ticket, team, host:port, a tag) and the team filter */
{
  gov["a|443|n:php"] = { status: "In Progress", team: "Web Team", ticket: "JIRA-7", assigned: true };
  gov["b|443|n:old"] = { status: "In Review" };
  /* BRD1: saved as Remediated, then a later scan found it again (fixed before scan 3) / saved Remediated without the fix
     mark: both open, so both in To Do; what was saved is left exactly as it is */
  gov["a|443|n:ciph"] = { status: "Remediated", fixed: true, fixedAt: "2026-11-01T00:00:00.000Z", assigned: true, ticket: "JIRA-8" };
  gov["c|443|n:zd"] = { status: "Remediated", ticket: "JIRA-9", team: "Ops", assigned: true, notes: [{ text: "patched on the host", by: "root", at: "2026-11-02T00:00:00.000Z" }] };
  const savedBrd = JSON.parse(JSON.stringify({ a: gov["a|443|n:ciph"], c: gov["c|443|n:zd"] }));
  await put("remediation", gov);
  await api("/api/ws/Screens/derived?wait=1");
  const eng3 = M.runEngine(JSON.parse(JSON.stringify(data)), batches, M.engineEnvOf(gov, { intel: {}, assets, sla, slaFor }));
  const act3 = M.activeOf(eng3.data, eng3.latest, gov, eng3.findings, batches);
  const SO = ["critical", "high", "medium", "low", "info"];
  const byP = (x, y) => SO.indexOf(x.sev) - SO.indexOf(y.sev) || y.risk - x.risk;
  const gg = (f) => { const x = gov[f.key] || {}; return { team: x.team || f.team, ticket: x.ticket || "", assigned: x.assigned != null ? x.assigned : f.lifecycle === "Open", status: x.status || "To Do" }; };
  const want = (text, team) => {
    const ak = new Set(act3.map((x) => x.key));
    const st3 = (k) => M.govState(gov, k);
    const match = (x) => (!team || gg(x).team === team) && (!text || [x.name, x.host + (x.port ? ":" + x.port : ""), x.sev, gg(x).ticket, gg(x).team || "", M.tagsOf(x).join(" "), (x.cves || []).join(" ")].join(" ").toLowerCase().includes(text));
    const a = act3.filter(match).sort(byP);
    const pend = eng3.data.filter((x) => x.batch === eng3.latest && x.lifecycle !== "Fixed" && gov[x.key] && gov[x.key].fixed && !ak.has(x.key) && st3(x.key) !== "fp" && st3(x.key) !== "accepted").filter(match).sort(byP);
    const cols = {};
    for (const c of ["To Do", "In Progress", "In Review"]) cols[c] = a.filter((x) => M.boardCol(gg(x).status) === c).map((x) => x.key);
    cols.Remediated = pend.map((x) => x.key);
    const stage = [0, 0, 0, 0, pend.length];
    a.forEach((x) => { const s = gg(x).status; if (s === "In Review") stage[3]++; else if (s === "In Progress") stage[2]++; else if (gg(x).assigned) stage[1]++; else stage[0]++; });
    return { cols, stage };
  };
  const got = async (qs) => {
    const B = (await api("/api/ws/Screens/screen/board" + qs)).data;
    const cols = {};
    for (const c in B.cols) { cols[c] = B.cols[c].rows.map((x) => x.key); if (!/lim=/.test(qs)) assert.equal(B.cols[c].n, cols[c].length, c + " count"); }
    return { cols, stage: B.stage, B };
  };
  const all = await got("");
  check("Remediation Board (server mode): columns, priority order, Remediated awaiting re-scan, stage counts", () => {
    const w = want("", "");
    assert.deepEqual(all.cols, w.cols);
    assert.deepEqual(all.stage, w.stage);
    assert.ok(w.cols["In Progress"].length && w.cols["In Review"].length && w.cols.Remediated.length, "the fixture fills every column");
    /* the "N more fixed: V verified by a re-scan" line (App's fixedKeys) */
    const seen = new Set(act3.map((x) => x.key));
    eng3.data.forEach((f) => { const s = M.govState(gov, f.key); if (f.batch === eng3.latest && f.lifecycle !== "Fixed" && (s === "fp" || s === "accepted")) seen.add(f.key); });
    const fk = [...new Set(eng3.data.filter((f) => (f.lifecycle === "Fixed" || (gov[f.key] && gov[f.key].fixed)) && !seen.has(f.key)).map((f) => f.key))];
    assert.ok(fk.length > 0, "the fixture has fixed findings");
    assert.deepEqual(all.B.fixed, { n: fk.length, verified: fk.filter((k) => (eng3.findings[k] || {}).state === "fixed").length });
  });
  for (const [label, text, team] of [["a ticket", "jira-7", ""], ["host:port", "b:443", ""], ["a tag", "zeroday", ""], ["a team", "", "Web Team"]]) {
    const r = await got("?q=" + encodeURIComponent(text) + "&team=" + encodeURIComponent(team));
    check("Remediation Board (server mode): filtered by " + label + " as the browser filters", () => {
      const w = want(text, team);
      assert.deepEqual(r.cols, w.cols);
      assert.deepEqual(r.stage, w.stage);
    });
  }
  check("BRD1: a card saved as Remediated that a scan found again is in To Do, marked regressed, its saved values untouched", () => {
    for (const k of ["a|443|n:ciph", "c|443|n:zd"]) {
      assert.ok(all.cols["To Do"].includes(k), k + " in To Do");
      assert.ok(!all.cols.Remediated.includes(k) && !all.cols["In Progress"].includes(k), k + " in no other column");
    }
    assert.equal(all.B.cols["To Do"].rows.find((x) => x.key === "a|443|n:ciph").regressed, true, "the page marks it reopened from this");
  });
  {
    const st = (await api("/api/stores/Screens/remediation")).data;
    check("BRD1: showing the board rewrote nothing", () => {
      assert.deepEqual(st.data["a|443|n:ciph"], savedBrd.a);
      assert.deepEqual(st.data["c|443|n:zd"], savedBrd.c);
    });
    /* moved from To Do to In Progress as the board's moveTo writes it (merged into what is saved) */
    const next = Object.assign({}, st.data, { "a|443|n:ciph": Object.assign({}, st.data["a|443|n:ciph"], { status: "In Progress", fixed: false, fixedAt: null, assigned: true }) });
    const saved = await api("/api/stores/Screens/remediation", { method: "PUT", body: { data: next, version: st.version } });
    await api("/api/ws/Screens/derived?wait=1");
    const after = await got("");
    const back = (await api("/api/stores/Screens/remediation")).data.data["a|443|n:ciph"];
    check("BRD1: moving it from To Do saves: In Progress after the save, ticket kept", () => {
      assert.equal(saved.status, 200, JSON.stringify(saved.data));
      assert.ok(after.cols["In Progress"].includes("a|443|n:ciph") && !after.cols["To Do"].includes("a|443|n:ciph"));
      assert.equal(back.status, "In Progress");
      assert.equal(back.ticket, "JIRA-8");
    });
    Object.assign(gov, next);
  }
  const one = await got("?lim=1,1,1,1"),
    allNow = await got("");
  check("Remediation Board (server mode): a column sends its first cards and its full count", () => {
    assert.equal(one.B.cols["To Do"].rows.length, 1);
    assert.equal(one.B.cols["To Do"].rows[0].key, allNow.cols["To Do"][0]);
    assert.equal(one.B.cols["To Do"].n, allNow.cols["To Do"].length);
  });
}
srv.close();
console.log("server screens: " + passed + " passed");
process.exit(0);
