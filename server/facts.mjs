/* What the governance checks need to know about each finding (worst severity, KEV, CVEs, newest scan, the scanner's
   false-positive mark, rule and title, a label), per stored key. Shared by the API (server.mjs) and the derive worker,
   which keeps them in vl_finding_facts so a decision save doesn't assemble the whole workspace. KEV status is worked
   out when asked (kevListed: the live CISA feed), so facts kept from an older build still see today's KEV list. */
import { readFileSync } from "node:fs";
import { aboutText } from "./agents/riskcore.mjs";
const KEV = JSON.parse(readFileSync(new URL("./kev-bundled.json", import.meta.url), "utf8"));
export const KEV_IDS = new Set(KEV.ids);
export const KEV_NAMES = new RegExp(KEV.namesPattern, "i");
export const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
/* one stored row into the facts of its key (rows in stored order) */
export function addFacts(out, r) {
  if (!r || !r.key) return;
  const cves = (r.cves || []).map((c) => String(c).toUpperCase());
  /* same rule as isKev in src/lib/data.ts: a row without CVEs counts by its name */
  const nameKev =
    !cves.length &&
    KEV_NAMES.test(aboutText(r)) &&
    !/end[- ]of[- ]life|unsupported version|\beol\b|detection|version info|installed/i.test(r.name || "");
  const cur = out.get(r.key);
  const sev = String(r.sev || "info").toLowerCase();
  /* the scanner marked it false positive in its newest scan (every row of that scan marked) */
  const b = +r.batch || 0,
    fp = !!r.scanFp,
    /* rule and title: a VEX statement for a GHSA/GO/RUSTSEC id the scanner keeps as its rule ID covers it (N17) */
    rt = (String(r.pluginId || "") + " " + String(r.name || "")).toUpperCase();
  if (!cur) out.set(r.key, { sev, nameKev, cves, batch: b, scanFp: fp, rt, label: String(r.name || r.key).slice(0, 120) + (r.host ? " on " + String(r.host).slice(0, 80) : "") });
  else
    out.set(r.key, {
      sev: (SEV_RANK[sev] || 0) > (SEV_RANK[cur.sev] || 0) ? sev : cur.sev,
      nameKev: cur.nameKev || nameKev,
      cves: Array.from(new Set(cur.cves.concat(cves))),
      batch: Math.max(b, cur.batch),
      scanFp: b > cur.batch ? fp : b < cur.batch ? cur.scanFp : cur.scanFp && fp,
      rt: cur.rt.indexOf(rt) >= 0 ? cur.rt : cur.rt + "\n" + rt,
      label: cur.label,
    });
}
/* the facts as the checks read them, KEV decided now */
export function withKev(f, kevListed) {
  return { sev: f.sev, kev: !!f.nameKev || f.cves.some((c) => KEV_IDS.has(c) || kevListed(c)), cves: f.cves, batch: f.batch, scanFp: f.scanFp, rt: f.rt, label: f.label };
}
export function findingFacts(scans, kevListed) {
  const acc = new Map();
  for (const r of (scans && scans.data) || []) addFacts(acc, r);
  const out = new Map();
  for (const [k, f] of acc) out.set(k, withKev(f, kevListed));
  return out;
}
