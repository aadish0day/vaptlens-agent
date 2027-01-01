/* Server mode imports change stored findings the way normal mode does (server/fold.mjs vs src/app/importFold.ts). On one
   small fixture of our own, one upload (a scanner's host alias, a Windows folder written with \ and /, a project renamed
   in the dialog, a VEX statement, a second file merged into the latest scan) then a host alias set by hand, committed
   through the server-mode routes, must leave the same stored rows (host, key, scan), decisions, campaigns, asset
   records, aliases and VEX list as the browser's foldImport / addAliasesTo on the same state. Also: evidence follows the
   moved finding, a safety copy is taken before anything moves, a file dated differently from the latest scan is not
   merged, and no row is lost. */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { build } from "esbuild";
import { requirePg } from "./pg.mjs";

requirePg("test-server-fold");
process.env.VL_OFFLINE = "1";
process.env.VL_QUIET = "1";
const dir = mkdtempSync(join(tmpdir(), "vl-sfold-"));
const out = join(dir, "fold.cjs");
await build({
  stdin: {
    contents: `
      export { foldImport, addAliasesTo } from "./src/app/importFold";
      export { fingerprint, setAS_OF, runEngine } from "./src/lib/engine";
      export { engineEnvOf } from "./src/app/appUtils";
    `,
    resolveDir: process.cwd(),
    sourcefile: "sfold-entry.ts",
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
const nessus = (host, port, id, name, sev) => ({ host, port, pluginId: "nessus:" + id, name, sev, cvss: { critical: 9.8, high: 7.5, medium: 5, low: 3 }[sev], cves: [], tool: "Nessus", desc: name });
const W = nessus("web01.corp", "443", 2001, "Web critical", "critical");
const W2 = nessus("10.0.0.1", "443", 2001, "Web critical", "critical"); /* the same finding already on the canonical host */
const P1 = { host: "c:\\app\\proj", port: "", pluginId: "osv:GHSA-35jh-r3h4-6jhm", name: "lodash 4.17.20 · Prototype pollution", sev: "high", cvss: 7.2, cves: ["CVE-2021-23337"], tool: "OSV-Scanner", desc: "lodash 4.17.20" };
const S1 = { host: "stand-in", port: "", pluginId: "semgrep:sqli", name: "SQL injection", sev: "high", cvss: 7.5, cves: [], tool: "Semgrep", desc: "src/db.js:10" };
const O = nessus("10.0.0.9", "443", 900, "Old medium", "medium");
const keyed = (x, batch, i) => Object.assign({}, x, { id: "u0-" + i, key: M.fingerprint(x), batch });
const raw0 = [keyed(W, 1, 0), keyed(W2, 1, 1), keyed(P1, 1, 2), keyed(S1, 1, 3), keyed(O, 1, 4)];
const batch1 = { id: 1, label: "Scan 2026-01-01", date: "2026-01-01", tools: "Nessus + OSV-Scanner + Semgrep", file: "old.zip", files: ["old.zip"], scope: ["web01.corp", "10.0.0.1", "c:\\app\\proj", "stand-in", "10.0.0.9"], importedAt: "2026-01-01T10:00:00.000Z", importedBy: "root" };
const gov0 = {
  [M.fingerprint(W)]: { status: "In Progress", team: "Web", notes: [{ at: "2026-01-02", by: "root", text: "on it" }] },
  [M.fingerprint(W2)]: { status: "To Do", team: "Infra" },
  [M.fingerprint(S1)]: { status: "To Do", ticket: "VL-7" },
};
const campaigns0 = [{ id: "c1", name: "Web", keys: [M.fingerprint(W)] }];
const assets0 = { "web01.corp": { owner: "web team" } };
const batchOf = (date, tools, rows, file) => ({ label: "Scan " + date, date, tool: tools, file, files: [file], scope: [...new Set(rows.map((r) => r.host))], full: false });
const rA = [Object.assign({}, W), Object.assign({}, P1, { host: "c:/app/proj" }), Object.assign({}, S1, { host: "realproj", prevHost: "stand-in" })];
const rB = [nessus("10.0.0.9", "8080", 901, "Same-day extra", "medium")];
const vexA = [{ cve: "CVE-2021-23337", product: "", status: "not_affected", justification: "vulnerable_code_not_in_execute_path" }];
const steps = [
  { batch: batchOf("2026-02-01", "Nessus + OSV-Scanner + Semgrep", rA, "a.zip"), rows: rA, mode: "new", vex: vexA, aliases: [["web01.corp", "10.0.0.1"]] },
  { batch: batchOf("2026-02-01", "Nessus", rB, "b.nessus"), rows: rB, mode: "merge", vex: [], aliases: [] },
];

/* ---------- normal mode: the browser's fold ---------- */
M.setAS_OF("2026-02-02");
const library0 = [{ id: "L1", match: "same-day extra", sev: "high", sol: "Close port 8080." }];
const engagement0 = { status: "Approved", approvedBy: "boss", approvedAt: "2026-01-20" };
const st0 = { raw: raw0, batches: [batch1], seq: 1, aliases: {}, vexList: [], gov: gov0, campaigns: campaigns0, assets: assets0, engagement: engagement0, ticketSeq: 10 };
const ref = M.foldImport(st0, steps, { isAdmin: true, username: "root", library: library0, rules: [], engine: { intel: {} }, now: () => "2026-02-02T09:00:00.000Z" }).st;

/* ---------- server mode ---------- */
assert.equal((await api("/api/auth/setup", { method: "POST", body: { username: "root", name: "Root", password: "Correct-Horse-9" } })).status, 200);
assert.equal((await api("/api/workspaces", { method: "POST", body: { name: "Fold" } })).status, 201);
const put = async (name, value) => {
  const cur = (await api("/api/stores/Fold/" + name)).data;
  const r = await api("/api/stores/Fold/" + name, { method: "PUT", body: { data: value, version: cur ? cur.version || 0 : 0 } });
  assert.equal(r.status, 200, name + ": " + JSON.stringify(r.data));
  return r.data.version;
};
let scansV = await put("scans", { v: 2, keyV: 2, seq: 1, batches: [batch1], data: raw0 });
for (const [n, v] of [["remediation", gov0], ["campaigns", campaigns0], ["assets", assets0], ["library", library0]]) await put(n, v);
/* an approved report (stored directly: approving goes through its own checks, not what this test is about) */
{
  const { q } = await import("../server/server.mjs");
  await q("INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ('Fold', 'engagement', $1, 1, '2026-01-20T00:00:00.000Z', 'boss')", [JSON.stringify(engagement0)]);
}
const evKey = M.fingerprint(W);
assert.equal((await api("/api/evidence/Fold/" + encodeURIComponent(evKey), { method: "PUT", body: { data: [{ name: "shot", url: "data:image/jpeg;base64,AAAA" }], version: 0 } })).status, 200);
async function commit(st) {
  const id = (await api("/api/ws/Fold/uploads", { method: "POST", body: {} })).data.id;
  for (const [i, s] of st.entries()) assert.equal((await api("/api/ws/Fold/uploads/" + id + "/rows", { method: "POST", body: { step: i, seq: 0, rows: s.rows } })).status, 200);
  const r = await api("/api/ws/Fold/uploads/" + id + "/commit", { method: "POST", body: { version: scansV, audit: [], steps: st.map((s) => ({ batch: s.batch, mode: s.mode, vex: s.vex, aliases: s.aliases })) } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  scansV = r.data.versions.scans;
  return r.data;
}
const res = await commit(steps);
const stores = async () => {
  const s = (await api("/api/stores/Fold")).data;
  return Object.fromEntries(Object.entries(s).map(([k, v]) => [k, v && v.data]));
};
const strip = (o) => JSON.parse(JSON.stringify(o || {}, (k, v) => (k === "at" || k === "source" || k === "importedAt" ? undefined : v)));
const rowsOf = (list) => list.map((x) => [x.host, x.key, x.batch].join(" | ")).sort();
const compare = (got, want, what) => {
  assert.deepEqual(rowsOf(got.scans.data), rowsOf(want.raw), what + ": stored rows (host, key, scan)");
  assert.deepEqual(strip(got.remediation), strip(want.gov), what + ": decisions");
  assert.deepEqual(strip(got.campaigns), strip(want.campaigns), what + ": campaigns");
  assert.deepEqual(strip(got.assets), strip(want.assets), what + ": asset records");
  assert.deepEqual(got.aliases || {}, want.aliases, what + ": aliases");
};
let S = await stores();
check("import: rows, decisions, campaigns, assets and aliases as the browser's fold leaves them", () => {
  compare(S, ref, "import");
  assert.ok(!S.scans.data.some((x) => x.host === "web01.corp" || x.host === "stand-in" || x.host.includes("\\")), "nothing left on the old names");
  assert.equal(S.scans.data.length, raw0.length + rA.length + rB.length, "no row lost");
});
check("import: the library's text and severity on matching rows, an approved report back to review, one audit entry per decision", () => {
  const sd = S.scans.data.find((x) => x.name === "Same-day extra"),
    rd = ref.raw.find((x) => x.name === "Same-day extra");
  assert.deepEqual([sd.sev, sd.sol, sd.lib], [rd.sev, rd.sol, rd.lib]);
  assert.equal(sd.lib, "L1");
  assert.equal(S.engagement.status, ref.engagement.status);
  assert.equal(S.engagement.status, "In review");
  assert.ok(res.entries.some((e) => e.action === "REPORT"));
  const p1 = M.fingerprint(Object.assign({}, P1, { host: "c:/app/proj" }));
  assert.ok(res.entries.some((e) => !["IMPORT", "VEX", "ALIAS", "STORE_UPDATE", "REPORT"].includes(e.action) && JSON.stringify(e.ref || "").includes(p1)), "the VEX decision has its own entry");
});
check("import: VEX applied to the decision, the scanner's alias learned, the merge kept in one scan", () => {
  assert.deepEqual(strip(S.vex), strip(ref.vexList));
  assert.equal(S.remediation[M.fingerprint(Object.assign({}, P1, { host: "c:/app/proj" }))].state, "fp");
  assert.deepEqual(S.scans.batches.map((b) => [b.id, b.date, !!b.merged]), ref.batches.map((b) => [b.id, b.date, !!b.merged]));
  assert.deepEqual(S.scans.batches.map((b) => (b.scope || []).slice().sort()), ref.batches.map((b) => (b.scope || []).slice().sort()), "scopes on canonical names");
  assert.equal(res.vex.set, 1);
});
{
  const newW = M.fingerprint(W2);
  const ev = (await api("/api/evidence/Fold/" + encodeURIComponent(newW))).data.data;
  const old = (await api("/api/evidence/Fold/" + encodeURIComponent(evKey))).data.data;
  const safety = (await api("/api/workspaces/Fold/safety")).data;
  check("import: a decision already on the new name kept, evidence followed, a safety copy of the 5 rows before", () => {
    assert.equal(res.moved.met, 1);
    assert.equal(S.remediation[newW].team, "Infra", "the canonical host's own decision wins");
    assert.equal(S.remediation[newW].notes.length, 1, "the moved notes are joined");
    assert.equal(ev.length, 1);
    assert.equal(old.length, 0);
    assert.equal(safety.length, 1);
    assert.equal(safety[0].counts.findings, raw0.length);
    assert.equal(safety[0].reason, "before moving findings to new host names");
  });
}
/* a file dated differently from the latest scan isn't merged */
{
  const rC = [nessus("10.0.0.9", "22", 902, "Next day", "low")];
  const r = await commit([{ batch: batchOf("2026-02-05", "Nessus", rC, "c.nessus"), rows: rC, mode: "merge", vex: [], aliases: [] }]);
  const ref2 = M.foldImport(ref, [{ batch: batchOf("2026-02-05", "Nessus", rC, "c.nessus"), rows: rC, mode: "merge", vex: [], aliases: [] }], { isAdmin: true, username: "root", library: [], rules: [], engine: { intel: {} }, now: () => "2026-02-06T09:00:00.000Z" }).st;
  S = await stores();
  check("merge with another date: imported as a new scan, named in the answer", () => {
    assert.deepEqual(r.notMerged, ["c.nessus"]);
    assert.equal(S.scans.batches.length, 3);
    compare(S, ref2, "not merged");
  });
  /* a host alias set by hand (Assets) */
  const a = await api("/api/ws/Fold/aliases", { method: "POST", body: { pairs: [["10.0.0.9", "db.corp"]] } });
  const S2 = Object.assign({}, ref2, { raw: ref2.raw.slice() });
  M.addAliasesTo(S2, [["10.0.0.9", "db.corp"]], "manual", { logs: [], moves: [] });
  S = await stores();
  check("alias set by hand: stored rows, decisions and scopes move as addAliasesTo moves them", () => {
    assert.equal(a.status, 200, JSON.stringify(a.data));
    assert.equal(a.data.added, 1);
    compare(S, S2, "alias by hand");
    assert.deepEqual(S.scans.batches.map((b) => (b.scope || []).slice().sort()), S2.batches.map((b) => (b.scope || []).slice().sort()));
  });
  const again = await api("/api/ws/Fold/aliases", { method: "POST", body: { pairs: [["10.0.0.9", "db.corp"]] } });
  check("the same alias again changes nothing", () => assert.equal(again.data.added, 0));
}
/* a scanner's alias for a host no stored finding uses: applied to the new rows, nothing moved, no copy of the workspace */
{
  const before = (await api("/api/workspaces/Fold/safety")).data.length;
  scansV = (await api("/api/stores/Fold/scans")).data.version; /* the alias set by hand saved the scans head */
  await put("assets", Object.assign({}, (await stores()).assets, { "new.lan": { owner: "net team" } }));
  const rN = [nessus("new.lan", "443", 903, "New host", "low")];
  const r = await commit([{ batch: batchOf("2026-02-06", "Nessus", rN, "n.nessus"), rows: rN, mode: "new", vex: [], aliases: [["new.lan", "10.0.0.50"]] }]);
  S = await stores();
  check("an alias for a host never stored: the new rows filed under it, nothing moved, no safety copy", () => {
    assert.equal(r.moved, null);
    assert.equal((S.aliases || {})["new.lan"], "10.0.0.50");
    assert.ok(S.scans.data.some((x) => x.host === "10.0.0.50") && !S.scans.data.some((x) => x.host === "new.lan"));
    assert.deepEqual(S.assets["10.0.0.50"], { owner: "net team" }, "the asset record follows the alias");
    assert.ok(!S.assets["new.lan"]);
    assert.ok(!S.scans.batches.some((b) => (b.scope || []).includes("new.lan")), "no scope names the old host");
  });
  assert.equal((await api("/api/workspaces/Fold/safety")).data.length, before);
}
/* UX1 join: a CycloneDX copy moved onto Trivy's image name is joined to Trivy's finding of the same CVE, unless it has
   a record of its own (a decision, evidence): then it stays its own finding, so nothing saved on it is hidden */
{
  assert.equal((await api("/api/workspaces", { method: "POST", body: { name: "Join" } })).status, 201);
  const putJ = async (name, value) => {
    const cur = (await api("/api/stores/Join/" + name)).data;
    const r = await api("/api/stores/Join/" + name, { method: "PUT", body: { data: value, version: cur ? cur.version || 0 : 0 } });
    assert.equal(r.status, 200, name + ": " + JSON.stringify(r.data));
    return r.data.version;
  };
  const pkg = (tool, host, cve) => ({ host, port: "", pluginId: tool.toLowerCase() + ":" + cve, name: "openssl " + cve, sev: "high", cvss: 7.5, cves: [cve], tool, desc: "openssl 1.1.1" });
  const C = ["CVE-2023-0001", "CVE-2023-0002", "CVE-2023-0003"];
  const raw = [...C.map((c) => pkg("Trivy", "img/app", c)), ...C.map((c) => pkg("CycloneDX", "img/app:latest", c))].map((x, i) => keyed(x, 1, i));
  const b1 = { id: 1, label: "Scan 2026-01-01", date: "2026-01-01", tools: "Trivy + CycloneDX", file: "img.zip", files: ["img.zip"], scope: ["img/app", "img/app:latest"], importedAt: "2026-01-01T10:00:00.000Z", importedBy: "root" };
  const decided = M.fingerprint(raw[3]), shot = M.fingerprint(raw[4]);
  const govJ = { [decided]: { state: "fp", reason: "openssl not in the image's path", by: "root", approvedBy: "root", approvedAt: "2026-01-02", ticket: "VL-9" } };
  await putJ("policy", { sod: false });
  const v = await putJ("scans", { v: 2, keyV: 2, seq: 1, batches: [b1], data: raw });
  await putJ("remediation", govJ);
  assert.equal((await api("/api/evidence/Join/" + encodeURIComponent(shot), { method: "PUT", body: { data: [{ name: "shot", url: "data:image/jpeg;base64,AAAA" }], version: 0 } })).status, 200);
  const rows = C.map((c) => Object.assign(pkg("CycloneDX", "img/app", c), { prevHost: "img/app:latest" }));
  const step = { batch: batchOf("2026-02-01", "CycloneDX", rows, "sbom.json"), rows, mode: "new", vex: [], aliases: [] };
  const id = (await api("/api/ws/Join/uploads", { method: "POST", body: {} })).data.id;
  assert.equal((await api("/api/ws/Join/uploads/" + id + "/rows", { method: "POST", body: { step: 0, seq: 0, rows } })).status, 200);
  const r = await api("/api/ws/Join/uploads/" + id + "/commit", { method: "POST", body: { version: v, audit: [], steps: [{ batch: step.batch, mode: "new", vex: [], aliases: [] }] } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.ok((await api("/api/ws/Join/derived?wait=1")).data.current);
  const { q } = await import("../server/server.mjs");
  const built = (await q("SELECT key, gov_state FROM vl_findings WHERE workspace = 'Join'")).reduce((o, x) => ((o[x.key] = x.gov_state), o), {});
  const SJ = Object.fromEntries(Object.entries((await api("/api/stores/Join")).data).map(([k, x]) => [k, x && x.data]));
  const evKeys = Object.fromEntries((await api("/api/evidence/Join")).data.map((k) => [k, 1]));
  const moved = (x) => M.fingerprint(Object.assign({}, x, { host: "img/app" }));
  /* the browser, on the same stored state */
  const eng = M.runEngine(JSON.parse(JSON.stringify(SJ.scans.data)), SJ.scans.batches, M.engineEnvOf(SJ.remediation, { intel: {}, evKeys }));
  check("UX1 join: a moved CycloneDX copy with a decision or evidence stays its own finding; one without is joined", () => {
    assert.equal(SJ.remediation[moved(raw[3])].state, "fp", "the decision moved with the finding");
    assert.equal(SJ.remediation[moved(raw[3])].ticket, "VL-9");
    assert.ok(evKeys[moved(raw[4])], "the evidence moved with the finding");
    const want = [M.fingerprint(raw[0]), M.fingerprint(raw[1]), M.fingerprint(raw[2]), moved(raw[3]), moved(raw[4])].sort();
    assert.deepEqual(Object.keys(built).sort(), want, "server build: Trivy's three findings and the two CycloneDX copies with records");
    assert.equal(built[moved(raw[3])], "fp", "the decision shows on its finding");
    assert.deepEqual(Object.keys(eng.findings).sort(), want, "the browser's engine agrees");
  });
  /* the same CVE from two scanners in one upload, with a VEX statement: VEX writes the same decision on both copies'
     keys, which hides nothing, so they still join (one finding), in the browser's fold and on the server */
  const two = [pkg("Trivy", "img/two", "CVE-2023-0009"), pkg("Grype", "img/two", "CVE-2023-0009")];
  const vex2 = [{ cve: "CVE-2023-0009", product: "", status: "not_affected", justification: "vulnerable_code_not_present" }];
  const step2 = { batch: batchOf("2026-02-02", "Trivy + Grype", two, "two.zip"), rows: two, mode: "new", vex: vex2, aliases: [] };
  const st1 = { raw: SJ.scans.data, batches: SJ.scans.batches, seq: SJ.scans.seq || 2, aliases: SJ.aliases || {}, vexList: SJ.vex || [], gov: SJ.remediation, campaigns: [], assets: {}, engagement: null, ticketSeq: 10 };
  const ref2 = M.foldImport(st1, [step2], { isAdmin: true, username: "root", library: [], rules: [], engine: { intel: {}, evKeys }, now: () => "2026-02-03T09:00:00.000Z" }).st;
  const id2 = (await api("/api/ws/Join/uploads", { method: "POST", body: {} })).data.id;
  assert.equal((await api("/api/ws/Join/uploads/" + id2 + "/rows", { method: "POST", body: { step: 0, seq: 0, rows: two } })).status, 200);
  const r2 = await api("/api/ws/Join/uploads/" + id2 + "/commit", { method: "POST", body: { version: (await api("/api/stores/Join/scans")).data.version, audit: [], steps: [{ batch: step2.batch, mode: "new", vex: vex2, aliases: [] }] } });
  assert.equal(r2.status, 200, JSON.stringify(r2.data));
  assert.ok((await api("/api/ws/Join/derived?wait=1")).data.current);
  const onTwo = (await q("SELECT key, gov_state FROM vl_findings WHERE workspace = 'Join' AND host = 'img/two'"));
  const gov2 = (await api("/api/stores/Join/remediation")).data.data;
  const eng2 = M.runEngine(JSON.parse(JSON.stringify(ref2.raw)), ref2.batches, M.engineEnvOf(ref2.gov, { intel: {}, evKeys }));
  check("two scanners, one CVE, one VEX statement in one upload: still one finding (browser and server)", () => {
    assert.equal(gov2[M.fingerprint(two[1])].state, "fp", "VEX wrote the decision on the second copy's key too");
    assert.equal(onTwo.length, 1, JSON.stringify(onTwo));
    assert.equal(onTwo[0].gov_state, "fp");
    assert.equal(Object.keys(eng2.findings).filter((k) => k.startsWith("img/two|")).length, 1);
  });
}
/* CLS1 in server mode: a row stored by an older import with a category taken from its whole description (scan facts
   included) is classified again by the build from its own text; its decision stays */
{
  assert.equal((await api("/api/workspaces", { method: "POST", body: { name: "Cls" } })).status, 201);
  const facts = " Service: www (tcp/80). Plugin family: Web Servers. Host OS: Linux Kernel 4.15 on Ubuntu 18.04 (bionic). Credentialed scan: no.";
  const old = keyed({ host: "10.0.0.5", port: "80", pluginId: "nessus:10107", name: "HTTP Server Type and Version", sev: "low", cvss: 2, cves: [], tool: "Tenable Nessus", desc: "A web server is running on the remote host." + facts, owasp: "A07 Auth Failures" }, 1, 0);
  const b = { id: 1, label: "Scan 2026-01-01", date: "2026-01-01", tools: "Tenable Nessus", file: "a.nessus", files: ["a.nessus"], scope: ["10.0.0.5"] };
  const putC = async (name, value) => {
    const cur = (await api("/api/stores/Cls/" + name)).data;
    assert.equal((await api("/api/stores/Cls/" + name, { method: "PUT", body: { data: value, version: cur ? cur.version || 0 : 0 } })).status, 200);
  };
  await putC("scans", { v: 2, keyV: 2, seq: 1, batches: [b], data: [old] });
  await putC("remediation", { [old.key]: { status: "In Progress", team: "Web", notes: [{ at: "2026-01-02", by: "root", text: "checking" }] } });
  assert.ok((await api("/api/ws/Cls/derived?wait=1")).data.current);
  const { q } = await import("../server/server.mjs");
  const f = (await q("SELECT owasp, text FROM vl_findings WHERE workspace = 'Cls'"))[0];
  const g = (await api("/api/stores/Cls/remediation")).data.data[old.key];
  check("CLS1 server mode: an older import's category is worked out again from the finding's own text, the decision stays", () => {
    assert.notEqual(f.owasp, "A07 Auth Failures");
    assert.ok(JSON.parse(f.text).desc.includes("Credentialed scan: no."), "the facts stay in the description");
    assert.equal(g.status, "In Progress");
    assert.equal(g.notes.length, 1);
  });
}
/* MSF1 in server mode: a Nessus CSV of a scan already imported from its .nessus (a second upload, same date) */
{
  assert.equal((await api("/api/workspaces", { method: "POST", body: { name: "Msf" } })).status, 201);
  const base = { host: "192.168.29.13", port: "5432", pluginId: "nessus:78479", tool: "Tenable Nessus", name: "SSLv3 Padding Oracle (POODLE)", cves: ["CVE-2014-3566"], sol: "Disable SSLv3." };
  const nes = keyed(Object.assign({}, base, { sev: "low", cvss: 3.4, vector: "CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N", cwe: ["CWE-310"], scanExploit: true, desc: "Re-rated in Nessus: the plugin rates it Medium." }), 1, 0);
  const csv = keyed(Object.assign({}, base, { sev: "medium", cvss: 3.4, cwe: [], desc: "The remote host is affected by a man-in-the-middle vulnerability." }), 2, 0);
  const batches = [1, 2].map((id) => ({ id, label: "Scan 2026-10-15", date: "2026-10-15", tools: "Tenable Nessus", file: id === 1 ? "m.nessus" : "m.csv", files: [id === 1 ? "m.nessus" : "m.csv"], scope: ["192.168.29.13"] }));
  const cur = (await api("/api/stores/Msf/scans")).data;
  assert.equal((await api("/api/stores/Msf/scans", { method: "PUT", body: { data: { v: 2, keyV: 2, seq: 2, batches, data: [nes, csv] }, version: cur ? cur.version || 0 : 0 } })).status, 200);
  assert.ok((await api("/api/ws/Msf/derived?wait=1")).data.current);
  const { q } = await import("../server/server.mjs");
  const f = (await q("SELECT sev, row FROM vl_findings WHERE workspace = 'Msf'"));
  check("MSF1 server mode: a weaker export of the same scan keeps the .nessus rating, vector, CWE and exploit flag", () => {
    assert.equal(f.length, 1);
    const r = JSON.parse(f[0].row);
    assert.equal(f[0].sev, "low");
    assert.equal(r.vector, nes.vector);
    assert.deepEqual(r.cwe, ["CWE-310"]);
    assert.equal(r.scanExploit, true);
  });
}
srv.close();
console.log("server fold: " + passed + " passed");
process.exit(0);
