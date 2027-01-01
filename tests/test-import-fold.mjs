/* PERF1: an upload of several scan dates is one fold over the workspace state (src/app/importFold.ts). Checks, on small
   fixtures of our own: folding the dates in one go gives exactly what importing them one upload at a time gives (scans,
   findings, first-seen/SLA/lifecycle, aliases, moved keys, VEX on the last date, scanner false positives, rules,
   tickets, campaigns, audit entries), as an administrator and as a lead, in "new scan" and "merge" mode; the input
   state is never changed; the async fold equals the sync one; the engine's lite mode equals the full engine's
   latest-scan rows; the one-request payload and its 64 MB refusal; PERF4: the engine in slices (runEngineAsync) and the
   payload in two tasks (importPayloadAsync) give exactly what the one-go versions give, and an import that skips the
   engine after its last date saves its hosts as the engine leaves them. No database. */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { build } from "esbuild";

const dir = mkdtempSync(join(tmpdir(), "vl-fold-"));
const out = join(dir, "fold.cjs");
await build({
  stdin: {
    contents: `
      export { foldImport, foldImportAsync, importPayload, importPayloadAsync, duplicateOf } from "./src/app/importFold";
      export { runEngine, runEngineAsync, fingerprint, setAS_OF } from "./src/lib/engine";
      export { textKey, scansWire } from "./src/lib/store";
    `,
    resolveDir: process.cwd(),
    sourcefile: "fold-entry.ts",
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
M.setAS_OF("2026-03-20");

const nessus = (host, port, id, name, sev, extra = {}) => Object.assign({ host, port, pluginId: "nessus:" + id, name, sev, cvss: { critical: 9.8, high: 7.5, medium: 5, low: 3 }[sev], cves: [], tool: "Nessus", desc: name }, extra);
const A = nessus("10.0.0.1", "443", 1001, "Critical remote code execution", "critical", { cves: ["CVE-2021-0001"] });
const B = nessus("app.lan", "80", 1002, "Medium header issue", "medium");
const C = nessus("10.0.0.1", "22", 1003, "Weak SSH cipher", "high");
const D = nessus("10.0.0.1", "25", 1004, "Low SMTP banner", "low");
const G = { host: "acme/app", name: "golang.org/x/crypto GO-2026-0001", sev: "high", cvss: 7.5, cves: [], pluginId: "grype:GO-2026-0001:golang.org/x/crypto", tool: "Grype", desc: "golang.org/x/crypto 0.1.0" };
const batchOf = (date, tools, rows, files) => {
  const scopeBy = {};
  rows.forEach((r) => {
    const src = r.tool === "Grype" ? "grype" : "nessus";
    scopeBy[src] = [...new Set((scopeBy[src] || []).concat(r.host))];
  });
  return { label: "Scan " + date, date, tool: tools, file: files.length === 1 ? files[0] : files.length + " files", files, scope: [...new Set(rows.map((r) => r.host))], scopeBy, full: false };
};
function stepsFor(mode) {
  const r1 = [A, B, Object.assign({}, C, { scanFp: "Marked false positive in the scanner" })],
    r2 = [B, C, D],
    r3 = [A, G];
  const steps = [
    { batch: batchOf("2026-01-10", "Nessus", r1, ["a.nessus"]), rows: r1, mode, vex: [], aliases: [["app.lan", "10.0.0.1"]] },
    { batch: batchOf("2026-02-10", "Nessus", r2, ["b.nessus"]), rows: r2, mode, vex: [], aliases: [] },
    {
      batch: batchOf("2026-03-10", "Nessus + Grype", r3, ["c.nessus", "sbom.json"]),
      rows: r3,
      mode,
      vex: [{ cve: "GO-2026-0001", product: "pkg:golang/golang.org/x/crypto", status: "not_affected", justification: "vulnerable_code_not_in_execute_path" }],
      aliases: [],
    },
  ];
  /* merge mode: a first file of the latest scan's own day merges into it */
  if (mode === "merge") {
    const r0 = [nessus("10.0.0.9", "8080", 1009, "Same-day extra", "medium")];
    steps.unshift({ batch: batchOf("2026-01-01", "Nessus", r0, ["same-day.nessus"]), rows: r0, mode, vex: [], aliases: [] });
  }
  return steps;
}
const old = nessus("10.0.0.9", "443", 900, "Old medium finding", "medium");
const st0 = () => ({
  raw: [Object.assign({}, old, { id: "u0-0", key: M.fingerprint(old), batch: 1 })],
  batches: [{ id: 1, label: "Scan 2026-01-01", date: "2026-01-01", tools: "Nessus", file: "old.nessus", files: ["old.nessus"], scope: ["10.0.0.9"], scopeBy: { nessus: ["10.0.0.9"] }, importedAt: "2026-01-01T10:00:00.000Z", importedBy: "admin" }],
  seq: 1,
  aliases: {},
  vexList: [],
  gov: {},
  campaigns: [{ id: "c1", name: "Network", keys: [] }],
  assets: { "app.lan": { owner: "web team" } },
  engagement: { status: "Approved", approvedBy: "boss", approvedAt: "2026-01-02" },
  ticketSeq: 140,
});
const rules = [
  { id: "r1", name: "Critical → SecOps + ticket", enabled: true, when: { sev: ["critical"] }, then: { team: "SecOps", ticket: true } },
  { id: "r2", name: "Nessus → tag + campaign", enabled: true, when: { tool: "nessus" }, then: { tag: "net", campaign: "c1" } },
];
const envFor = (isAdmin) => {
  let n = 0;
  return { isAdmin, username: isAdmin ? "admin" : "lead", library: [], rules, engine: { intel: {} }, now: () => "2026-03-15T09:00:00.000Z", stamp: () => "s" + n++ };
};
/* row ids and the stamp differ between one go and one upload at a time by design (unique per import) */
const norm = (r) => JSON.parse(JSON.stringify(Object.assign({}, r.st, { raw: r.st.raw.map((x) => Object.assign({}, x, { id: undefined })) })));

let checks = 0;
for (const isAdmin of [true, false])
  for (const mode of ["new", "merge"]) {
    const who = (isAdmin ? "admin" : "lead") + "/" + mode;
    const s0 = st0(),
      before = JSON.stringify(s0),
      steps = stepsFor(mode);
    const all = M.foldImport(s0, steps, envFor(isAdmin));
    assert.equal(JSON.stringify(s0), before, who + ": the state the import started from is not changed");
    /* the reference: one upload per date, each starting from the state the last one left */
    let st = st0(),
      logs = [],
      moves = [];
    const E1 = envFor(isAdmin);
    for (const s of steps) {
      const r = M.foldImport(st, [s], E1);
      st = r.st;
      logs = logs.concat(r.logs);
      moves = moves.concat(r.moves);
    }
    assert.deepEqual(norm(all), norm({ st }), who + ": one go = one upload per date (state)");
    assert.deepEqual(all.logs, logs, who + ": one go = one upload per date (audit entries, in order)");
    assert.deepEqual(all.moves, moves, who + ": one go = one upload per date (moved finding keys)");
    const asyncR = await M.foldImportAsync(st0(), steps, envFor(isAdmin));
    assert.deepEqual(norm(asyncR), norm(M.foldImport(st0(), steps, envFor(isAdmin))), who + ": async fold = sync fold");
    assert.deepEqual(asyncR.logs, all.logs, who + ": async fold logs = sync");
    checks += 6;

    /* what the result means */
    const S = all.st,
      eng = M.runEngine(S.raw, S.batches, {});
    const k = (row) => M.fingerprint(Object.assign({}, row, { host: row.host === "app.lan" ? "10.0.0.1" : row.host }));
    assert.equal(S.batches.length, 4, who + ": one scan per date (merge mode: the same-day file merged into the old scan)");
    assert.equal(S.batches.filter((b) => b.merged).length, mode === "merge" ? 1 : 0, who + ": merged scans");
    assert.ok(S.batches.slice(1).every((b) => !b.full), who + ": a split upload never claims full scope");
    assert.ok(!S.raw.some((x) => x.host === "app.lan"), who + ": the scanner's alias folds the host");
    assert.equal(S.aliases["app.lan"], "10.0.0.1", who + ": alias learned on the first date");
    assert.deepEqual(S.assets["10.0.0.1"], { owner: "web team" }, who + ": the asset follows the alias");
    const fa = eng.findings[k(A)];
    assert.equal(fa.firstSeen, "2026-01-10", who + ": first seen on the oldest date");
    assert.equal(fa.reopenCount, 1, who + ": fixed on 02-10, back on 03-10");
    const latestA = eng.data.find((x) => x.key === k(A) && x.batch === eng.latest);
    assert.equal(latestA.lifecycle, "Reopened", who + ": lifecycle on the latest scan");
    assert.equal(latestA.slaStart, "2026-03-10", who + ": the SLA restarts when it reopens");
    assert.equal(eng.findings[k(B)].firstSeen, "2026-01-10", who + ": B first seen on the oldest date");
    /* scanner false positive on 01-10, reported again unmarked on 02-10: dismissed, then lifted */
    const gc = S.gov[k(C)] || {};
    assert.ok(!gc.state && gc.vexLiftedAt, who + ": the scanner's false positive is lifted when the scanner reports it again unmarked");
    assert.deepEqual(
      S.vexList.filter((v) => v.key === k(C)).map((v) => v.status),
      ["not_affected", "affected"],
      who + ": the scanner's own statements are stored",
    );
    /* VEX with the last date: the Grype finding is not affected (an admin decides, a lead asks) */
    const gg = S.gov[M.fingerprint(G)] || {};
    if (isAdmin) assert.equal(gg.state, "fp", who + ": VEX on the last date dismisses the finding");
    else assert.deepEqual([gg.state, gg.requestedState, gg.requestedBy], ["requested", "fp", "lead"], who + ": a lead's VEX is a request");
    assert.equal(gg.by, "VEX", who + ": dismissed by VEX");
    assert.ok(all.logs.some((l) => l.action === "VEX" && /1 statements stored/.test(l.detail)), who + ": VEX logged");
    /* rules after every date: the critical got its team and one ticket, kept when it reopened */
    assert.equal(S.gov[k(A)].team, "SecOps", who + ": rule set the team");
    assert.equal(S.gov[k(A)].ticket, "SEC-0141", who + ": one ticket, numbered after the last one");
    assert.equal(Object.values(S.gov).filter((g) => g.ticket).length, 1, who + ": no second ticket");
    assert.ok((S.gov[k(D)].tags || []).includes("net"), who + ": a later date's finding is tagged");
    assert.ok(S.campaigns[0].keys.includes(k(A)) && S.campaigns[0].keys.includes(k(D)), who + ": campaign membership from the rule");
    /* a run that changes nothing writes no entry (as runRules): the last date only reopens what is already handled */
    assert.ok(all.logs.filter((l) => l.action === "RULES").length >= 2, who + ": rules ran after more than one date");
    assert.equal(all.logs.filter((l) => l.action === "ALIAS").length, 1, who + ": alias logged once");
    assert.equal(all.logs.filter((l) => l.action === "REPORT").length, 1, who + ": the approved report goes back to review once");
    assert.equal(S.engagement.status, "In review", who + ": engagement status");
    assert.equal(all.logs.filter((l) => l.action === "IMPORT" && / findings from /.test(l.detail)).length, steps.length, who + ": one IMPORT entry per date");
    assert.equal(all.imported, steps.reduce((n, s) => n + s.rows.length, 0), who + ": findings counted");
    /* the payload: only what changed, and the refusal when one request would be too big */
    const pl = M.importPayload(s0, all);
    assert.deepEqual(Object.keys(pl.values).sort(), ["aliases", "assets", "campaigns", "engagement", "remediation", "scans", "vex"], who + ": stores the import changed");
    assert.equal(pl.values.scans.seq, S.seq, who + ": scans payload");
    assert.equal(pl.values.engagement.status, "In review", who + ": the report back to review is saved with the import");
    assert.equal(pl.over, 0, who + ": fits in one request");
    assert.ok(M.importPayload(s0, all, 70000).over > 0, who + ": over a small limit it is refused whole");
    assert.ok(pl.audit.every((a) => a.detail.length <= 4000 && (!Array.isArray(a.ref) || a.ref.length <= 50)), who + ": audit entries fit the server's limits");
    checks += 30;
  }

/* lite mode: the latest scan's rows are exactly the full engine's; first rows are each finding's first occurrence */
{
  const all = M.foldImport(st0(), stepsFor("new"), envFor(true)).st;
  const full = M.runEngine(all.raw, all.batches, {}),
    lite = M.runEngine(all.raw, all.batches, { lite: true });
  assert.deepEqual(
    JSON.parse(JSON.stringify(lite.data)),
    JSON.parse(JSON.stringify(full.data.filter((x) => x.batch === full.latest))),
    "lite rows = the full engine's latest-scan rows",
  );
  const firstFull = {};
  full.data.forEach((x) => (firstFull[x.key] = firstFull[x.key] || x));
  assert.deepEqual(lite.firsts.map((x) => [x.key, x.batch, x.lifecycle]), Object.values(firstFull).map((x) => [x.key, x.batch, x.lifecycle]), "lite first rows = first row per finding");
  assert.deepEqual(JSON.parse(JSON.stringify(lite.findings)), JSON.parse(JSON.stringify(full.findings)), "lite findings = full findings");
  checks += 3;
}

/* a VEX-only upload changes no scans */
{
  const s0 = M.foldImport(st0(), stepsFor("new"), envFor(true)).st;
  const r = M.foldImport(s0, [{ batch: { label: "x", date: "2026-03-12", tool: "OpenVEX", file: "vex.json", files: ["vex.json"], scope: [] }, rows: [], mode: "new", vex: [{ cve: "CVE-2021-0001", product: "", status: "affected" }], aliases: [] }], envFor(true));
  assert.ok(r.vexOnly && r.st.raw === s0.raw && r.st.batches === s0.batches, "VEX alone adds no scan");
  assert.deepEqual(Object.keys(M.importPayload(s0, r).values), ["vex"], "VEX alone saves the statements only");
  checks += 2;
}

/* L3: one Windows folder written with "\\" and with "/" is one host; saved status, notes and history follow */
{
  const sg = (host) => ({ host, name: "Hardcoded secret", sev: "high", cvss: 7.5, cves: [], pluginId: "semgrep:secrets.hardcoded", tool: "Semgrep", desc: "secret in code" });
  const back = "c:\\users\\dev\\desktop\\software",
    fwd = "c:/users/dev/desktop/software";
  /* as earlier versions stored it: the backslash spelling, with a decision and a note on it */
  const k1 = M.fingerprint(sg(back));
  const s1 = Object.assign(st0(), {
    raw: [Object.assign(sg(back), { id: "w0", key: k1, batch: 1 })],
    batches: [Object.assign(batchOf("2026-04-01", "Semgrep", [sg(back)], ["a.json"]), { id: 1, tools: "Semgrep" })],
    seq: 1,
    gov: { [k1]: { status: "In Progress", notes: [{ t: "fix in sprint 3", by: "lead", at: "2026-04-02" }] } },
  });
  const r2 = [sg(fwd)];
  const res = M.foldImport(s1, [{ batch: batchOf("2026-04-08", "Semgrep", r2, ["b.json"]), rows: r2, mode: "new", vex: [], aliases: [] }], envFor(true));
  const hosts = [...new Set(res.st.raw.map((x) => x.host))];
  assert.deepEqual(hosts, [fwd], "one host, the '/' spelling");
  const keys = [...new Set(res.st.raw.map((x) => x.key))];
  assert.equal(keys.length, 1, "one finding, seen in both scans");
  assert.equal(res.st.gov[keys[0]].status, "In Progress", "status moved");
  assert.equal(res.st.gov[keys[0]].notes[0].t, "fix in sprint 3", "note moved");
  assert.ok(!res.st.gov[k1] || k1 === keys[0], "nothing left under the old key");
  assert.ok(res.logs.some((l) => l.action === "ALIAS" && /Windows folder/.test(l.detail)), "the merge is in the audit log");
  checks += 6;
}

/* R1: a second upload of the same file is known; a real same-day re-scan is not taken for a copy */
{
  const x1 = nessus("10.0.0.5", "443", 2001, "Weak TLS", "medium"), x2 = nessus("10.0.0.5", "80", 2002, "Old Apache", "high");
  const st = Object.assign(st0(), { raw: [], batches: [], seq: 0 });
  const b1 = Object.assign(batchOf("2026-05-01", "Nessus", [x1, x2], ["scan.nessus"]), { full: true, digests: ["d-morning"] });
  let r = M.foldImport(st, [{ batch: b1, rows: [x1, x2], mode: "new", vex: [], aliases: [] }], envFor(true));
  assert.deepEqual(r.st.batches[0].digests, ["d-morning"], "a new scan keeps its files' digests");
  /* the same file again: known by content */
  assert.equal(M.duplicateOf({ name: "scan.nessus", digest: "d-morning", scanDate: "2026-05-01", rows: [x1, x2] }, r.st.batches, r.st.raw).id, r.st.batches[0].id);
  /* the same name and day, but found less (x2 fixed): a scan with digests is matched by content only, so it imports */
  const again = { name: "scan.nessus", digest: "d-evening", scanDate: "2026-05-01", rows: [x1] };
  assert.equal(M.duplicateOf(again, r.st.batches, r.st.raw), null, "a same-day re-scan that found less is not a copy");
  const b2 = Object.assign(batchOf("2026-05-01", "Nessus", [x1], ["scan.nessus"]), { full: true, digests: ["d-evening"] });
  r = M.foldImport(r.st, [{ batch: b2, rows: [x1], mode: "new", vex: [], aliases: [] }], envFor(true));
  const eng = M.runEngine(JSON.parse(JSON.stringify(r.st.raw)), r.st.batches, {});
  assert.equal(eng.findings[M.fingerprint(x2)].state, "fixed", "and it proves the missing finding fixed (D7)");
  /* merging a file into the latest scan keeps both digests */
  const b3 = Object.assign(batchOf("2026-05-01", "Nessus", [x1], ["extra.nessus"]), { digests: ["d-extra"] });
  r = M.foldImport(r.st, [{ batch: b3, rows: [x1], mode: "merge", vex: [], aliases: [] }], envFor(true));
  assert.deepEqual(r.st.batches[r.st.batches.length - 1].digests, ["d-evening", "d-extra"], "merge keeps every file's digest");
  /* a scan imported before digests: the same name, day and findings is known (fallback); a different day is not */
  const old = Object.assign({}, r.st.batches[0], { id: 99, digests: undefined, files: ["legacy.nessus"], date: "2026-04-01" });
  const oldRaw = [Object.assign({}, x1, { key: M.fingerprint(x1), batch: 99 })];
  assert.equal(M.duplicateOf({ name: "legacy.nessus", digest: "zz", scanDate: "2026-04-01", rows: [x1] }, [old], oldRaw).id, 99);
  assert.equal(M.duplicateOf({ name: "legacy.nessus", digest: "zz", scanDate: "2026-04-02", rows: [x1] }, [old], oldRaw), null);
  assert.equal(M.duplicateOf({ name: "legacy.nessus", digest: "zz", scanDate: "2026-04-01", rows: [x1] }, [old], null), null, "no rows in the page: digests only");
  checks += 8;
}

/* LAG2: the store's cache keeps big texts as keys (length + 64-bit hash); a save still sends exactly the scans that changed */
{
  const big = "x".repeat(70000);
  assert.equal(M.textKey("small"), "small", "a small text is kept as it is");
  assert.notEqual(M.textKey(big), big);
  assert.ok(M.textKey(big).length < 64, "a big text is kept as a short key");
  assert.equal(M.textKey(big), M.textKey("x".repeat(70000)), "the same text, the same key");
  assert.notEqual(M.textKey(big), M.textKey("x".repeat(69999) + "y"), "one character changed, another key");
  assert.equal(M.textKey(M.textKey(big)), M.textKey(big), "a key keyed again is itself");
  const rows = (b, n, d) => Array.from({ length: n }, (_, i) => ({ id: b + "-" + i, batch: b, host: "h", name: "n" + i, desc: d.repeat(400) }));
  const doc = { v: 2, keyV: 2, seq: 2, batches: [{ id: 1 }, { id: 2 }], data: rows(1, 300, "a").concat(rows(2, 300, "b")) };
  const base = M.scansWire(doc, false).parts;
  assert.ok(Object.values(base).every((k) => k.length < 64), "the cache's parts are keys");
  assert.deepEqual(Object.keys(M.scansWire(doc, base).wire.parts), [], "nothing changed: nothing sent");
  const doc2 = Object.assign({}, doc, { data: doc.data.map((x, i) => (i === 450 ? Object.assign({}, x, { name: "changed" }) : x)) });
  assert.deepEqual(Object.keys(M.scansWire(doc2, base).wire.parts), ["2"], "one row changed: only its scan is sent");
  checks += 9;
}

/* PERF4: the same results from the sliced engine and the two-task payload; hosts as the engine leaves them */
{
  const s0 = st0(),
    all = M.foldImport(s0, stepsFor("new"), envFor(true)),
    S = all.st;
  const sig = (e) => JSON.stringify([e.data, e.findings, Object.keys(e.rowsByBatch), e.order, e.latest, e.scope, e.fscope, e.firsts]);
  for (const env of [{}, { lite: true }]) {
    const a = M.runEngine(S.raw, S.batches, Object.assign({}, env)),
      b = await M.runEngineAsync(S.raw, S.batches, Object.assign({}, env), 0);
    assert.equal(sig(b), sig(a), "sliced engine = engine" + (env.lite ? " (lite)" : ""));
    assert.deepEqual(Object.keys(b.rowsByBatch).map((k) => b.rowsByBatch[k].length), Object.keys(a.rowsByBatch).map((k) => a.rowsByBatch[k].length), "rows per scan");
  }
  const pa = M.importPayload(s0, all),
    pb = await M.importPayloadAsync(s0, all);
  assert.deepEqual([pb.values, pb.audit, pb.over], [pa.values, pa.audit, pa.over], "two-task payload = payload");
  assert.ok(pb.prep && pb.prep.scans.value === pb.values.scans && pb.prep.scans.sw.wire, "the scans wire is handed to the save");
  /* one date, no rules: the engine doesn't run after it, yet a host the scanner wrote in capitals is saved in lower
     case as before (the engine lowercased it; engineHosts does now), the same as with a rule that makes it run */
  const up = Object.assign({}, G, { host: "Acme/App" }),
    step = { batch: batchOf("2026-03-12", "Grype", [up], ["sbom.json"]), rows: [up], mode: "new", vex: [], aliases: [] };
  const noRules = M.foldImport(st0(), [step], Object.assign(envFor(true), { rules: [] })),
    withRule = M.foldImport(st0(), [step], envFor(true));
  const hostsOf = (r) => M.importPayload(st0(), r).values.scans.data.map((x) => x.host);
  assert.ok(hostsOf(noRules).includes("acme/app") && !hostsOf(noRules).includes("Acme/App"), "saved in lower case");
  assert.deepEqual(hostsOf(noRules), hostsOf(withRule), "hosts as when the engine ran after the last date");
  checks += 8;
}

console.log("import fold: " + checks + " checks passed");
