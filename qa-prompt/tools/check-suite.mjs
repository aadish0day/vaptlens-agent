#!/usr/bin/env node
// Lints the qa-prompt suite against the repo, so stale facts and cross-file drift show up before a run.
// Checks: row IDs that are referenced but never defined; repo paths that don't exist; hand-written
// `file:line` refs (not ref/controls, which extract-controls.mjs regenerates) that point past the end of
// the file or no longer sit next to the symbol named before them; and "uncommitted" notes to recheck.
// Usage: node qa-prompt/tools/check-suite.mjs [--fix|--selftest]   --fix rewrites a moved ref's line number
// when its symbol has exactly one definition in the file; --selftest plants a broken row and checks each
// check catches it. Exit 1 when anything but the notes needs fixing.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const QA = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const ROOT = path.resolve(QA, "..");
const FIX = process.argv.includes("--fix");
const SELF = path.join(QA, ".selftest.md");
if (process.argv.includes("--selftest")) {
  fs.writeFileSync(SELF, "| C-ZZ-01 | `ssvcOf` at `server/agents/riskcore.mjs:10` · `riskcore.mjs:99999` · `cases/nope.md` · C-ZZ-99 |\n| C-ZZ-01 | twice |\n");
  process.on("exit", () => fs.rmSync(SELF, { force: true }));
}
const mdFiles = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? mdFiles(path.join(dir, e.name)) : e.name.endsWith(".md") ? [path.join(dir, e.name)] : []);
const files = mdFiles(QA);
const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
const rel = (f) => path.relative(ROOT, f);
const problems = [], notes = [];
const cache = new Map();
const lines = (f) => cache.get(f) || (cache.set(f, fs.readFileSync(f, "utf8").split("\n")), cache.get(f));

// 1. IDs referenced but never defined (a definition is a table row whose first cell is the ID)
const ID = /\b(C-[A-Z]+-\d+[a-z]?|N-\d+|B-\d+|S-\d{3})\b/g;
const defined = new Map(), used = [];
for (const f of files) lines(f).forEach((l, i) => {
  const d = l.match(/^\|\s*(C-[A-Z]+-\d+[a-z]?|N-\d+|B-\d+|S-\d{3})\s*\|/);
  if (d) {
    const inPhase = (at) => at.includes(`phases${path.sep}`); // phase tables re-list rows defined in cases/
    if (defined.has(d[1]) && !inPhase(defined.get(d[1])) && !inPhase(rel(f))) problems.push(`ID ${d[1]} defined twice: ${defined.get(d[1])} and ${rel(f)}:${i + 1}`);
    else if (!defined.has(d[1])) defined.set(d[1], `${rel(f)}:${i + 1}`);
  }
  for (const m of l.matchAll(ID)) used.push([m[1], f, i + 1]);
});
const undef = new Map();
const RETIRED = new Set(["N-12", "N-20"]); // resolved or overturned in run-2, so no row on purpose (ref/regression.md)
for (const [id, f, n] of used) if (!defined.has(id) && !RETIRED.has(id) && !undef.has(id)) undef.set(id, `${rel(f)}:${n}`);
for (const [id, at] of undef) problems.push(`undefined ID ${id} (first used at ${at})`);

// 2. backticked repo paths that don't exist
const PATH = /`((?:src|server|docker|dbconsole|tests|scripts|docs|design|test-data|cases|ref|phases|tools)\/[\w./-]+?)`/g;
for (const f of files) lines(f).forEach((l, i) => {
  for (const m of l.matchAll(PATH)) {
    if (l[m.index + m[0].length] === "…") continue; // a range like `phases/P00`…`P16`
    const p = m[1].replace(/:\d+(-\d+)?$/, "");
    const hits = [path.join(ROOT, p), path.join(QA, p)];
    if (!hits.some((h) => fs.existsSync(h))) problems.push(`missing path ${p} (${rel(f)}:${i + 1})`);
  }
});

// 3. hand-written file:line refs
const REF = /([\w./-]+\.(?:mjs|ts|tsx|js)):(\d+)/g;
const resolve = (name) => {
  if (name.includes("/")) { const p = path.join(ROOT, name); return fs.existsSync(p) ? p : null; }
  const m = tracked.filter((t) => path.basename(t) === name);
  return m.length === 1 ? path.join(ROOT, m[0]) : null;
};
const defLine = (src, sym) => {
  const re = new RegExp(`(function\\*?\\s+${sym}\\b|(const|let|var)\\s+${sym}\\b|^\\s*(async\\s+)?${sym}\\s*\\([^)]*\\)\\s*\\{|\\b${sym}\\s*=(?!=)|\\b${sym}\\s*:\\s*(async\\s+)?(function|\\())`);
  const hits = src.map((l, i) => (re.test(l) ? i + 1 : 0)).filter(Boolean);
  return hits.length === 1 ? hits[0] : null;
};
for (const f of files.filter((f) => !f.includes(`${path.sep}controls${path.sep}`))) {
  const src = lines(f); let changed = false;
  src.forEach((l, i) => {
    src[i] = l.replace(REF, (whole, name, num, off) => {
      const target = resolve(name);
      if (!target) return whole; // ambiguous basename or not a repo file: leave it
      const code = lines(target), n = +num, at = `${rel(f)}:${i + 1}`;
      if (n > code.length) { problems.push(`${whole} is past the end of ${rel(target)} (${code.length} lines) at ${at}`); return whole; }
      // only a symbol written right before the ref: `sym` (`file:N`), `sym`, `file:N`, `sym` at/→ `file:N`
      const sym = (l.slice(Math.max(0, off - 60), off).replace(/`$/, "").match(/`([A-Za-z_$][\w$]*)(?:\(\))?`\s*(?:\(|,|at|→)?\s*$/) || [])[1];
      if (!sym || path.basename(target).startsWith(sym + ".") || code.slice(Math.max(0, n - 3), n + 2).some((c) => c.includes(sym))) return whole;
      const now = defLine(code, sym);
      if (now && FIX) { changed = true; notes.push(`fixed ${whole} → :${now} (\`${sym}\`) at ${at}`); return `${name}:${now}`; }
      problems.push(`${whole}: \`${sym}\` isn't there any more${now ? `, it's defined at :${now}` : ""} (${at})`);
      return whole;
    });
  });
  if (changed) fs.writeFileSync(f, src.join("\n"));
}

// 4. commit-state notes go stale on every commit: list them to recheck with git status
for (const f of files) lines(f).forEach((l, i) => {
  if (/not committed|uncommitted|in the working tree/i.test(l)) notes.push(`recheck commit state: ${rel(f)}:${i + 1}`);
});

if (fs.existsSync(SELF)) {
  const want = ["`ssvcOf` isn't there any more", "past the end", "missing path cases/nope.md", "undefined ID C-ZZ-99", "ID C-ZZ-01 defined twice"];
  const miss = want.filter((w) => !problems.some((p) => p.includes(w)));
  console.log(miss.length ? `selftest FAILED, not caught: ${miss.join("; ")}` : "selftest ok: all 5 checks caught their planted error");
  process.exit(miss.length ? 1 : 0);
}
for (const n of notes) console.log("note  ", n);
for (const p of problems) console.log("FIX   ", p);
console.log(`${problems.length} to fix, ${notes.length} notes, ${files.length} files, ${defined.size} IDs defined`);
process.exit(problems.length ? 1 : 0);
