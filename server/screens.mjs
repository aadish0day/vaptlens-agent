/* Server mode (scale design stage 5): what Assets and SLA & RACI count, from vl_findings, so the browser holds no
   finding rows. Each function returns the same numbers the screen works out from App's open list (ctx.active) and
   rowsByBatch; server/check.mjs compares them with the browser's own functions on a fixture. */
const SEVS = ["critical", "high", "medium", "low", "info"];

/* Assets: one row per host with open findings (App's hostProfilesRaw), the hosts scans covered without open findings,
   and the zero-day and end-of-life registers. ls = Σ ln(1 − 0.9·riskᵢ/100·0.5^(i−1)) over the host's 20 worst open
   findings (i = 1 for the worst), so its asset risk is round(1000·(1 − e^ls)), the engine's assetRisk (UX3) */
const REG_SEND = 300;
export async function assetsData(q, ws) {
  const [hosts, zd, eol, d, all] = await Promise.all([
    q(
      `SELECT host, count(*)::int n, ${SEVS.map((s) => `count(*) FILTER (WHERE sev = '${s}')::int "${s}"`).join(", ")},
         coalesce(sum(ln(1 - 0.9 * r / 100.0 * power(0.5, i - 1))) FILTER (WHERE i <= 20), 0)::float8 ls, bool_or(eol = 1) eol, bool_or(zeroday = 1) zeroday
       FROM (SELECT host, sev, eol, zeroday, LEAST(GREATEST(coalesce(risk, 0), 0), 100)::float8 r,
               row_number() OVER (PARTITION BY host ORDER BY LEAST(GREATEST(coalesce(risk, 0), 0), 100) DESC) i
             FROM vl_findings WHERE workspace = $1 AND active = 1 AND host IS NOT NULL AND host <> '') f GROUP BY host`,
      [ws],
    ),
    /* finding JSON is parsed here, never cast to jsonb in SQL: rows stored before DERIVE_VERSION 4 can hold \u0000,
       which jsonb refuses (the screen failed until the rebuild finished) */
    q("SELECT name, host, sev, row FROM vl_findings WHERE workspace = $1 AND active = 1 AND zeroday = 1 ORDER BY kh LIMIT 50000", [ws]).then((rs) =>
      rs.map((r) => ({ name: r.name, host: r.host, sev: r.sev, cves: (JSON.parse(r.row) || {}).cves })),
    ),
    q("SELECT name, host, count(*) FILTER (WHERE sev = 'critical')::int crit FROM vl_findings WHERE workspace = $1 AND active = 1 AND eol = 1 GROUP BY name, host", [ws]),
    q("SELECT scope FROM vl_derived WHERE workspace = $1", [ws]),
    /* every host any finding names (the assets CSV lists them) */
    q("SELECT DISTINCT host FROM vl_findings WHERE workspace = $1", [ws]),
  ]);
  const seen = new Set(hosts.map((h) => h.host));
  const idle = new Set();
  const scope = d[0] && d[0].scope ? JSON.parse(d[0].scope) : {};
  for (const b in scope) for (const h of scope[b] || []) if (h && !seen.has(h)) idle.add(h);
  /* registers grouped as Assets.tsx groups them */
  const zdBy = new Map();
  for (const x of zd) {
    const disp = String(x.name || "").replace(/\s+/g, " ").trim(),
      k = disp.toLowerCase();
    if (!zdBy.has(k)) zdBy.set(k, { name: disp, hosts: new Set(), cves: new Set(), crit: 0 });
    const z = zdBy.get(k);
    z.hosts.add(x.host);
    for (const c of Array.isArray(x.cves) ? x.cves : []) if (c) z.cves.add(c);
    if (x.sev === "critical") z.crit++;
  }
  const eolBy = new Map();
  for (const x of eol) {
    const raw = String(x.name || "").trim();
    const n = raw.replace(/ \(EOL\)| End-of-Life|Outdated /gi, "").trim() || raw,
      k = n.toLowerCase();
    if (!eolBy.has(k)) eolBy.set(k, { name: n, hosts: new Set(), crit: 0 });
    const e = eolBy.get(k);
    e.hosts.add(x.host);
    e.crit += x.crit;
  }
  const byHosts = (a, b) => b.hosts - a.hosts || b.criticals - a.criticals || a.name.localeCompare(b.name);
  const zdAll = [...zdBy.values()].map((z) => ({ kind: "zeroday", name: z.name, detail: [...z.cves].join(", ") || "No CVE yet", hosts: z.hosts.size, criticals: z.crit })).sort(byHosts);
  const eolAll = [...eolBy.values()].map((e) => ({ kind: "eol", name: e.name, detail: "End of life", hosts: e.hosts.size, criticals: e.crit })).sort(byHosts);
  return {
    hosts,
    idle: [...idle],
    allHosts: all.map((r) => r.host),
    /* the registers by hosts reached, at most REG_SEND each (the screen shows 100; 36 labs had 3,743 end-of-life entries) */
    zeroday: zdAll.slice(0, REG_SEND),
    eol: eolAll.slice(0, REG_SEND),
    zerodayN: zdAll.length,
    eolN: eolAll.length,
    zerodayCut: zd.length === 50000,
  };
}

/* SLA & RACI. Today's numbers from the open list; the trend, aging and threat trajectory per scan from each finding's
   history (runs of [first scan, lifecycle, how many] over the scan order), with the rules Sla.tsx applies to
   rowsByBatch: not Fixed, not false positive / accepted, not marked remediated (that one only on the latest scan).
   ponytail: a finding counts in older scans with its current severity, SLA window and threat flags (summary mode keeps
   no row per scan); a finding whose severity changed between scans can move the older points of the trend */
export async function slaData(q, ws, days, slaDefault) {
  const [bySev, raci, cal, d] = await Promise.all([
    q(
      `SELECT sev, count(*)::int active, count(*) FILTER (WHERE breached = 1)::int breached, count(*) FILTER (WHERE at_risk = 1)::int at_risk,
         coalesce(sum(days_left), 0)::float8 days_left, min(sla_days)::float8 sla_min, max(sla_days)::float8 sla_max,
         count(*) FILTER (WHERE sev = 'critical' AND assigned = 0)::int unassigned
       FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY sev`,
      [ws],
    ),
    q("SELECT coalesce(team, '') team, raci, sev = 'critical' crit, count(*)::int n FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY 1, 2, 3", [ws]),
    /* SlaCalendar: due = today + days left (start + SLA + paused days, or the KEV due date when sooner) */
    q(
      `SELECT CASE WHEN days_left < 0 THEN -1 ELSE floor(days_left / 7)::int END wk, count(*)::int n
       FROM vl_findings WHERE workspace = $1 AND active = 1 AND sev <> 'info' AND (days_left < 0 OR days_left < 56) GROUP BY 1`,
      [ws],
    ),
    q("SELECT latest, scan_order FROM vl_derived WHERE workspace = $1", [ws]),
  ]);
  const sev = {};
  for (const r of bySev)
    sev[r.sev] = { active: r.active, breached: r.breached, atRisk: r.at_risk, avgDays: r.active ? Math.round(r.days_left / r.active) : 0, slaMin: r.sla_min, slaMax: r.sla_max, unassigned: r.unassigned };
  /* Sla.tsx: each finding counts for its team's R/A/C/I; SecOps is A for every critical elsewhere and I for the rest */
  const team = {};
  for (const r of raci) {
    const t = r.team || "undefined";
    team[t] = team[t] || {};
    team[t][r.raci] = (team[t][r.raci] || 0) + r.n;
    if (t !== "SecOps") {
      team.SecOps = team.SecOps || {};
      const role = r.crit ? "A" : "I";
      team.SecOps[role] = (team.SecOps[role] || 0) + r.n;
    }
  }
  const weeks = new Array(8).fill(0);
  let overdue = 0;
  for (const r of cal) r.wk < 0 ? (overdue += r.n) : r.wk < 8 && (weeks[r.wk] += r.n);
  /* per scan, one pass over the findings in pages of 5,000 (memory stays flat however many there are) */
  const order = d[0] && d[0].scan_order ? JSON.parse(d[0].scan_order).map(String) : [];
  const latest = d[0] ? String(d[0].latest) : "";
  const dates = (await q("SELECT value::jsonb -> 'batches' b FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]))[0];
  const dateOf = {};
  for (const b of (dates && Array.isArray(dates.b) ? dates.b : [])) dateOf[String(b.id)] = b.date;
  const per = {};
  for (const id of order) per[id] = { open: 0, breached: 0, aging: [0, 0, 0, 0], kev: 0, zeroday: 0, ransomware: 0, exploitable: 0 };
  const AGES = [[0, 30], [31, 90], [91, 180], [181, 99999]];
  /* the loop runs once per finding and scan it was open in, "not re-scanned" carry-overs included (~6.5M on 36 labs):
     scan positions by id, and each date as a day number once (days(E, b) − days(E, a) = days(a, b): both round whole
     days between local midnights) */
  const pos = new Map(order.map((id, i) => [id, i]));
  const dayMemo = new Map();
  const dayN = (x) => {
    let v = dayMemo.get(x);
    if (v === undefined) dayMemo.set(x, (v = days("2000-01-01", x)));
    return v;
  };
  const scanDay = order.map((id) => dayN(dateOf[id]));
  let after = "";
  for (;;) {
    const page = await q(
      `SELECT kh, sev, first_seen, sla_start, sla_days, kev_due, gov_state, man_fixed, kev, zeroday, ransomware, exploitable, runs
       FROM vl_findings WHERE workspace = $1 AND kh > $2 ORDER BY kh LIMIT 25000`,
      [ws, after],
    );
    if (!page.length) break;
    after = page[page.length - 1].kh;
    for (const f of page) {
      if (f.gov_state === "fp" || f.gov_state === "accepted") continue;
      const lim = f.sla_days != null ? f.sla_days : slaDefault[f.sev];
      /* each scan's row carries the start of its own open cycle (engine: first seen, or the scan it reopened in) */
      let start0 = f.first_seen,
        s0 = dayN(start0),
        prev = null;
      for (const [b0, lc, n] of JSON.parse(f.runs || "[]")) {
        const i0 = pos.has(String(b0)) ? pos.get(String(b0)) : -1;
        if (prev === "Fixed" && lc !== "Fixed" && i0 >= 0) (start0 = dateOf[order[i0]]), (s0 = scanDay[i0]);
        prev = lc;
        if (lc === "Fixed" || i0 < 0) continue;
        for (let i = i0; i < i0 + n && i < order.length; i++) {
          const id = order[i];
          if (f.man_fixed && id === latest) continue;
          const p = per[id],
            bd = dateOf[id];
          p.open++;
          const age = scanDay[i] - s0;
          if (age > lim || (f.kev_due && (!start0 || start0 <= f.kev_due) && f.kev_due < bd)) p.breached++;
          for (let j = 0; j < 4; j++) if (age >= AGES[j][0] && age <= AGES[j][1]) p.aging[j]++;
          if (f.kev) p.kev++;
          if (f.zeroday) p.zeroday++;
          if (f.ransomware) p.ransomware++;
          if (f.exploitable) p.exploitable++;
        }
      }
    }
  }
  return { sev, raci: team, calendar: { overdue, weeks }, perScan: per };
}

/* Executive Report: the counts every section shows, the 500 riskiest open findings with their long fields (top 20,
   ledger, Appendix A), the fixes and compliance tables, the exceptions register and the program metrics the report
   prints (engine metricsOf: MTTR, SLA compliance, recurrence, coverage, acceptance rate, open / closed / marked). */
export const REPORT_TOP = 500;
export async function reportData(q, ws, days, today, gov, assets) {
  const excKeys = Object.keys(gov || {}).filter((k) => gov[k] && ["fp", "accepted", "requested"].includes(gov[k].state));
  const [sev, top, fixes, comp, exc, tools, raci, d, mrow, cyc] = await Promise.all([
    q(
      `SELECT sev, count(*)::int n, count(*) FILTER (WHERE breached = 1)::int breached, count(*) FILTER (WHERE kev = 1)::int kev,
         count(*) FILTER (WHERE ssvc = 'Act')::int act, count(*) FILTER (WHERE at_risk = 1)::int at_risk, count(*) FILTER (WHERE zeroday = 1)::int zeroday,
         coalesce(sum(days_left), 0)::float8 days_left, min(sla_days)::float8 sla_min, max(sla_days)::float8 sla_max
       FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY sev`,
      [ws],
    ),
    q(`SELECT row, text FROM vl_findings WHERE workspace = $1 AND active = 1 ORDER BY risk DESC NULLS LAST, kh LIMIT ${REPORT_TOP}`, [ws]),
    /* Appendix B: one row per fix (the scan's solution text), most risk closed first */
    q(
      `SELECT coalesce(sol, 'No fix in the scan') sol, count(*)::int n,
         count(DISTINCT host || coalesce(':' || nullif(port, ''), ''))::int hosts, sum(coalesce(risk, 0))::float8 risk, max(sev_rank)::int sr,
         (array_agg(DISTINCT host || coalesce(':' || nullif(port, ''), '')))[1:50] labels
       FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY 1 ORDER BY risk DESC, sol LIMIT 1000`,
      [ws],
    ),
    q("SELECT coalesce(owasp, 'Unmapped') cat, count(*)::int n FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY 1 ORDER BY n DESC, cat", [ws]),
    excKeys.length
      ? q("SELECT row FROM vl_findings WHERE workspace = $1 AND in_latest = 1 AND lifecycle IS DISTINCT FROM 'Fixed' AND kh = ANY(ARRAY(SELECT md5(x) FROM unnest($2::text[]) x)) ORDER BY kh", [ws, excKeys])
      : [],
    q("SELECT DISTINCT tool FROM vl_findings WHERE workspace = $1 AND tool IS NOT NULL ORDER BY tool", [ws]),
    q(
      `SELECT team, raci, count(*)::int n, count(*) FILTER (WHERE sev = 'critical')::int crit, count(*) FILTER (WHERE breached = 1)::int br
       FROM vl_findings WHERE workspace = $1 AND active = 1 GROUP BY 1, 2`,
      [ws],
    ),
    q("SELECT latest, scan_order, scope FROM vl_derived WHERE workspace = $1", [ws]),
    q(
      `SELECT count(*) FILTER (WHERE gov_state = 'fp')::int fp, count(*) FILTER (WHERE gov_state = 'accepted')::int accepted,
         count(*) FILTER (WHERE ex AND lifecycle = 'Fixed')::int closed, count(*) FILTER (WHERE ex AND lifecycle IS DISTINCT FROM 'Fixed' AND gov_fixed = 1)::int manual,
         count(*) FILTER (WHERE ex AND lifecycle IS DISTINCT FROM 'Fixed' AND gov_fixed = 0)::int open,
         count(*) FILTER (WHERE ex AND lifecycle IS DISTINCT FROM 'Fixed' AND gov_fixed = 0 AND breached = 1)::int open_breached,
         count(*) FILTER (WHERE ever_fixed = 1)::int ever_fixed, count(*) FILTER (WHERE reopen_count > 0)::int reopened,
         count(*) FILTER (WHERE ex AND lifecycle IS DISTINCT FROM 'Fixed' AND gov_fixed = 0 AND kev_due IS NOT NULL AND kev_due < $2)::int kev_over,
         count(*) FILTER (WHERE active = 1 AND lifecycle = 'New')::int life_new, count(*) FILTER (WHERE active = 1 AND lifecycle = 'Reopened')::int life_reopened,
         count(*) FILTER (WHERE lifecycle = 'Fixed' AND in_latest = 1)::int fixed_latest
       FROM (SELECT *, gov_state IS DISTINCT FROM 'fp' AND gov_state IS DISTINCT FROM 'accepted' ex FROM vl_findings WHERE workspace = $1) f`,
      [ws, today],
    ),
    /* closed remediation cycles: only findings ever fixed carry any (their meta is read, nobody else's) */
    q(
      `SELECT sla_days, meta FROM vl_findings WHERE workspace = $1 AND ever_fixed = 1
         AND gov_state IS DISTINCT FROM 'fp' AND gov_state IS DISTINCT FROM 'accepted'`,
      [ws],
    ).then((rs) => rs.map((r) => ({ sla_days: r.sla_days, cycles: (JSON.parse(r.meta) || {}).cycles }))),
  ]);
  const bySev = {};
  for (const r of sev)
    bySev[r.sev] = { n: r.n, breached: r.breached, kev: r.kev, act: r.act, atRisk: r.at_risk, zeroday: r.zeroday, avgDays: r.n ? Math.round(r.days_left / r.n) : 0, slaMin: r.sla_min, slaMax: r.sla_max };
  /* raci: as the page's matrix counts (team as it is); rc: as the Word report's table (no team = Unassigned) */
  const raci2 = {},
    rc = {};
  for (const r of raci) {
    const t = r.team == null ? "undefined" : r.team;
    raci2[t] = raci2[t] || {};
    raci2[t][r.raci] = (raci2[t][r.raci] || 0) + r.n;
    const t2 = r.team || "Unassigned";
    const o = (rc[t2] = rc[t2] || { R: 0, A: 0, C: 0, I: 0, crit: 0, br: 0 });
    o[r.raci || "R"] = (o[r.raci || "R"] || 0) + r.n;
    o.crit += r.crit;
    o.br += r.br;
  }
  /* metricsOf */
  const m = mrow[0];
  let within = 0,
    total = 0,
    nCyc = 0;
  for (const r of cyc)
    for (const c of Array.isArray(r.cycles) ? r.cycles : []) {
      const dd = Math.max(0, days(c.start, c.end) - (c.pausedDays || 0));
      nCyc++;
      total += dd;
      if (dd <= r.sla_days) within++;
    }
  const scope = d[0] && d[0].scope ? JSON.parse(d[0].scope) : {};
  const order = d[0] && d[0].scan_order ? JSON.parse(d[0].scan_order).map(String) : [];
  const dates = (await q("SELECT value::jsonb -> 'batches' b FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]))[0];
  const dateOf = {};
  for (const b of dates && Array.isArray(dates.b) ? dates.b : []) dateOf[String(b.id)] = b.date;
  const seenOn = {};
  for (const id of order) for (const h of scope[id] || []) seenOn[h] = dateOf[id];
  const live = Object.keys(seenOn).filter((h) => !(assets && assets[h] && assets[h].retired) && days(seenOn[h], today) <= 180);
  const inLatest = new Set(order.length ? scope[order[order.length - 1]] || [] : []);
  const liveIn = live.filter((h) => inLatest.has(h)).length;
  const metrics = {
    mttrAll: nCyc ? Math.round(total / nCyc) : null,
    slaCompliance: nCyc + m.open_breached ? Math.round((100 * within) / (nCyc + m.open_breached)) : null,
    recurrence: m.ever_fixed ? Math.round((100 * m.reopened) / m.ever_fixed) : 0,
    coverage: live.length ? Math.round((100 * liveIn) / live.length) : 100,
    acceptanceRate: m.open + m.manual + m.accepted + m.closed ? Math.round((100 * m.accepted) / (m.open + m.manual + m.accepted + m.closed)) : 0,
    open: m.open,
    closed: m.closed,
    manualPending: m.manual,
    kevOverdue: m.kev_over,
  };
  const SEVN = ["info", "low", "medium", "high", "critical"];
  const rowOf = (r) => Object.assign(JSON.parse(r.row), r.text ? JSON.parse(r.text) : {});
  return {
    bySev,
    top: top.map(rowOf),
    fixes: fixes.map((f) => ({ sol: f.sol, n: f.n, hostsN: f.hosts, labels: f.labels || [], risk: f.risk, sev: SEVN[f.sr] || "info" })),
    fixesCut: fixes.length === 1000,
    comp,
    exc: exc.map((r) => JSON.parse(r.row)),
    tools: tools.map((r) => r.tool),
    scopeLatest: d[0] && d[0].latest ? (scope[String(d[0].latest)] || []).length : 0,
    raci: raci2,
    rc,
    metrics,
    /* the weekly digest's counts: open findings new / reopened in the latest scan, fixed by it */
    life: { new: m.life_new, reopened: m.life_reopened, fixedLatest: m.fixed_latest },
  };
}

/* Remediation Board (Remediation.tsx): the cards of each column, by priority (severity, then risk), the first lim of
   them with each column's count, the stage counts and the "more fixed" line, from vl_findings. Filters as the board's:
   team, and the search box (name, host, severity, ticket, team, tags, CVEs). Columns: an open finding's saved status
   (To Do / In Progress / In Review); Remediated = marked remediated in the latest scan, waiting for a re-scan. BRD1
   (owner): an open card saved as Remediated (a later scan found it again) is in To Do, its saved status untouched
   (boardCol in src/app/lib/common.ts) */
export const BOARD_COLS = ["To Do", "In Progress", "In Review", "Remediated"];
const BOARD_TAGS = [
  ["kev", "kev = 1"],
  ["zeroday", "zeroday = 1"],
  ["ransomware", "ransomware = 1"],
  ["exploitable", "(exploitable = 1 AND kev = 0 AND zeroday = 0)"],
  ["eol", "eol = 1"],
  ["breached", "breached = 1"],
];
export async function boardData(q, ws, { team = "", text = "", lim = [] } = {}, gov = {}) {
  const params = [ws],
    and = [];
  const p = (v) => (params.push(v), "$" + params.length);
  if (team) and.push("team = " + p(team));
  const t = String(text || "").trim().toLowerCase().slice(0, 200);
  if (t) {
    const like = p("%" + t.replace(/[\\%_]/g, (c) => "\\" + c) + "%");
    const ors = ["search LIKE " + like, "lower(host || coalesce(':' || port, '')) LIKE " + like, "sev LIKE " + like, "lower(coalesce(team, '')) LIKE " + like];
    for (const [tag, sql] of BOARD_TAGS) if (tag.indexOf(t) >= 0) ors.push(sql);
    const tk = Object.keys(gov).filter((k) => gov[k] && gov[k].ticket && String(gov[k].ticket).toLowerCase().indexOf(t) >= 0);
    if (tk.length) ors.push("kh = ANY(ARRAY(SELECT md5(x) FROM unnest(" + p(tk) + "::text[]) x))");
    and.push("(" + ors.join(" OR ") + ")");
  }
  const f = and.length ? " AND " + and.join(" AND ") : "";
  const PENDING = "man_fixed = 1 AND active = 0 AND coalesce(lifecycle, '') <> 'Fixed' AND coalesce(gov_state, '') NOT IN ('fp', 'accepted')";
  const TODO = "active = 1 AND coalesce(status, 'To Do') IN ('To Do', 'Remediated')";
  const where = (c) => (c === "Remediated" ? PENDING : c === "To Do" ? TODO : "active = 1 AND coalesce(status, 'To Do') = '" + c.replace(/'/g, "''") + "'");
  const [counts, fixed, ...pages] = await Promise.all([
    q(
      `SELECT count(*) FILTER (WHERE ${TODO})::int todo,
         count(*) FILTER (WHERE active = 1 AND coalesce(status, 'To Do') = 'In Progress')::int prog,
         count(*) FILTER (WHERE active = 1 AND coalesce(status, 'To Do') = 'In Review')::int rev,
         count(*) FILTER (WHERE active = 1 AND coalesce(status, 'To Do') NOT IN ('In Progress', 'In Review') AND assigned = 1)::int asg,
         count(*) FILTER (WHERE active = 1 AND coalesce(status, 'To Do') NOT IN ('In Progress', 'In Review') AND assigned = 0)::int unasg,
         count(*) FILTER (WHERE ${PENDING})::int pend
       FROM vl_findings WHERE workspace = $1${f}`,
      params,
    ),
    /* App's fixedKeys: fixed by a scan or marked remediated, and not open or parked in the latest scan (no filters) */
    q(
      `SELECT count(*)::int n, count(*) FILTER (WHERE lifecycle = 'Fixed')::int verified FROM vl_findings
       WHERE workspace = $1 AND active = 0 AND parked = 0 AND (lifecycle = 'Fixed' OR ever_fixed = 1 OR gov_fixed = 1 OR man_fixed = 1)`,
      [ws],
    ),
    ...BOARD_COLS.map((c, i) =>
      q(
        `SELECT row FROM vl_findings WHERE workspace = $1 AND ${where(c)}${f} ORDER BY sev_rank DESC, risk DESC NULLS LAST, kh LIMIT ${Math.min(1000, Math.max(1, +lim[i] || 60))}`,
        params,
      ),
    ),
  ]);
  const c0 = counts[0];
  const n = [c0.todo, c0.prog, c0.rev, c0.pend];
  const cols = {};
  BOARD_COLS.forEach((c, i) => (cols[c] = { n: n[i], rows: pages[i].map((r) => JSON.parse(r.row)) }));
  return { cols, stage: [c0.unasg, c0.asg, c0.prog, c0.rev, c0.pend], fixed: { n: fixed[0].n, verified: fixed[0].verified } };
}
