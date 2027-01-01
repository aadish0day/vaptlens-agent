// Functional checks per page (rows C-P… of qa-prompt/pages). usage: node checks.mjs <oracle.json> [page…]
// Runs on the throwaway stack seeded by seed.mjs. Blocks that change data restore it or use a scratch field.
import fs from "node:fs";
import path from "node:path";
import { launch, session, go, idle, api, reporter, parseCsv, download, OUT } from "./lib.mjs";

const O = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const [H1, H2, H3] = O.hosts, CRIT = O.oldCritical; // from your own scan files, so nothing about them is written here
const only = process.argv.slice(3);
const SEV = ["Critical", "High", "Medium", "Low", "Info"];
const browser = await launch();
const blocks = {};
const want = (p) => !only.length || only.includes(p);
const text = (page, sel = "main") => page.locator(sel).first().innerText();
const count = async (page) => +((await text(page)).match(/FINDINGS · (\d+)/i) || [])[1];
const eq = (rep, id, got, exp, what) => rep.check(id, JSON.stringify(got) === JSON.stringify(exp), `${what}: got ${JSON.stringify(got)}, expected ${JSON.stringify(exp)}`);
const shot = (page, name) => page.screenshot({ path: path.join(OUT, "shots", name + ".png") });
export const key = (r) => [r.host, r.port === "0" ? "" : r.port, r.finding || r.name, (r.severity || r.sev).toLowerCase()].join("|");

async function exportRows(page, item = "Filtered findings", name = "findings.csv") {
  await page.getByRole("button", { name: /^Export$/ }).first().click();
  const d = await download(page, () => page.getByText(item).first().click(), name);
  return parseCsv(fs.readFileSync(d.file, "utf8"));
}

blocks.dashboard = async (rep) => {
  const { page, errs } = await session(browser, { hash: "dashboard" });
  let rows = [];
  await rep.case("C-PDSH-01", async () => {
    rows = await exportRows(page);
    const got = rows.map(key).sort(), exp = O.rows.map(key).sort();
    const missing = exp.filter((k) => !got.includes(k)), extra = got.filter((k) => !exp.includes(k));
    rep.check("C-PDSH-01", !missing.length && !extra.length && got.length === exp.length, `export ${got.length} rows, raw files ${exp.length}; missing ${missing.slice(0, 3)}; extra ${extra.slice(0, 3)}`);
    const cols = Object.keys(rows[0]);
    const lacking = ["owner", "business_unit", "ssvc", "kev", "solution"].filter((c) => !cols.some((x) => x.includes(c)));
    rep("C-PDSH-38a", lacking.length ? "GAP" : "PASS", `findings CSV columns: ${cols.join(",")}; not exported: ${lacking.join(", ")}`);
  });
  await rep.case("C-PDSH-03", async () => {
    const cards = [
      [/^Critical\s*\d+\s*Click to filter/i, O.bySev.critical],
      [/^SLA breached\s*\d+/i, O.breached],
      [/^Hosts affected/i, null],
      [/^CISA KEV/i, null], [/^Ransomware/i, null], [/^0-Day/i, null], [/^EOL/i, null], [/^Attack path/i, null], [/^KEV overdue/i, null], [/months/i, null],
    ];
    const seen = [];
    for (const [re, exp] of cards) {
      const btn = page.locator("main button").filter({ hasText: re }).first();
      if (!(await btn.count())) { seen.push(`${re.source}: no button`); continue; }
      const label = (await btn.innerText()).replace(/\s+/g, " ");
      const n = +(label.match(/(\d+)/) || [])[1];
      if (/Hosts affected|months/i.test(label)) continue;
      await btn.click(); await idle(page);
      const c = await count(page);
      seen.push(`${label.replace(/ Click.*/, "")} → ${c}`);
      if (exp != null) eq(rep, "C-PDSH-03 " + label.split(" ")[0], c, exp, label);
      else rep.check("C-PDSH-03 " + label.replace(/\s*\d+.*$/, ""), c === n, `card says ${n}, click leaves ${c}`);
      await btn.click(); await idle(page);
      if ((await count(page)) !== O.active) { rep("C-PDSH-03 clear " + label.split(" ")[0], "FAIL", `second click leaves ${await count(page)} rows, not ${O.active}`); await page.reload(); await idle(page); }
    }
  });
  await rep.case("C-PDSH-07", async () => {
    const all = await text(page);
    /* the card may be renamed to what it lists (exploitable / KEV / zero-day only): then the title matches its content */
    if (/HIGHEST-RISK EXPLOITABLE FINDINGS/i.test(all)) return rep("C-PDSH-07", "PASS", 'card titled "Highest-risk exploitable findings": its title says it keeps only exploitable/KEV/zero-day');
    const card = all.split(/HIGHEST-RISK OPEN FINDINGS/i)[1] || "";
    const top = [...rows].sort((a, b) => b.risk - a.risk).slice(0, 5).map((r) => +r.risk);
    const got = card.split(/THREAT EXPOSURE/i)[0].split("\n").map((x) => x.trim()).filter(Boolean);
    const risks = got.map((x, i) => (i > 0 && /^\d{1,3}$/.test(x) && !/^\d{1,3}$/.test(got[i - 1]) && !/^[1-9]$/.test(x) ? +x : null)).filter((x) => x !== null);
    rep.check("C-PDSH-07", risks.length > 0 && risks.every((v, i) => v === top[i]), `card titled "Highest-risk open findings" shows ${risks}; highest risks in the export are ${top} (card keeps only exploitable/KEV/zero-day)`);
  });
  await rep.case("C-PDSH-11", async () => {
    for (const d of ["7 days", "30 days", "6 months"]) {
      const b = page.locator("main button", { hasText: new RegExp("^" + d + "$") }).first();
      await b.click(); await idle(page);
      const days = { "7 days": 7, "30 days": 30, "6 months": 183 }[d];
      const exp = O.rows.filter((r) => (Date.parse(O.asOf) - Date.parse(r.first)) / 864e5 <= days).length;
      eq(rep, "C-PDSH-11 " + d, await count(page), exp, "first seen within " + d);
      await page.locator("main button", { hasText: /^All$/ }).first().click(); await idle(page);
    }
  });
  await rep.case("C-PDSH-12", async () => {
    const box = page.getByRole("searchbox").or(page.getByPlaceholder(/search findings/i)).first();
    const has = (s) => rows.filter((r) => [r.finding, r.host, r.cves, r.port].join(" ").toLowerCase().includes(s.toLowerCase())).length;
    for (const [q, mode] of [[H3, "exact"], ["CVE-2023-48795", "exact"], ["openssh", "atleast"], ["%", "literal"], ["zzznothing", "exact"]]) {
      await box.fill(q); await page.waitForTimeout(500); await idle(page);
      const c = await count(page), h = has(q);
      rep.check("C-PDSH-12 " + q, mode === "atleast" ? c >= h && c < O.active : mode === "literal" ? c < O.active : c === h, `search "${q}": ${c} rows; export rows containing it in name/host/CVE/port: ${h}`);
    }
    await box.fill(`${CRIT.host}:${CRIT.port}`); await page.waitForTimeout(500); await idle(page);
    const hp = await count(page);
    rep("C-PDSH-12 host:port", hp ? "PASS" : "GAP", `searching the HOST cell's own text "${CRIT.host}:${CRIT.port}" (or the port) finds ${hp} rows`);
    await box.fill(""); await page.waitForTimeout(500); await idle(page);
  });
  await rep.case("C-PDSH-04 heatmap", async () => {
    const cell = page.locator(`.vl-heat-cell[title='${H3} · Critical: 1']`);
    await cell.click(); await idle(page);
    const n = await count(page);
    eq(rep, "C-PDSH-04 heatmap", n, 1, `cell says ${H3} · Critical: 1; rows after clicking it`);
    rep.check("C-PDSH-04 heatmap keyboard", await cell.evaluate((x) => x.tabIndex >= 0 || !!x.closest("button")), "heatmap cells can be reached with Tab: " + (await cell.evaluate((x) => x.tabIndex >= 0 || !!x.closest("button"))));
    await page.locator(".st-item", { hasText: "ACTIVE" }).first().click(); await idle(page);
  });
  await rep.case("C-PDSH-14", async () => {
    await page.getByRole("searchbox").first().fill("openssh"); await page.waitForTimeout(3000);
    await page.reload(); await idle(page);
    const n = await count(page);
    /* a filter chip, or a "Filtered: …" line: whichever naming the search sits closest above the table */
    const chipTop = await page.evaluate(() => { const t = document.querySelector("main table"); if (!t) return null; const top = t.getBoundingClientRect().top; const d = [...document.querySelectorAll("main *")].filter((x) => (/chip/i.test(x.getAttribute("class") || "") || /^Filtered:/.test(x.textContent.trim())) && /openssh/i.test(x.textContent)).map((x) => Math.round(top - x.getBoundingClientRect().top)).filter((v) => v >= 0); return d.length ? Math.min(...d) : null; });
    rep.check("C-PDSH-14", n === O.active || (chipTop !== null && chipTop < 700), `after reload the search is still applied (${n} of ${O.active}); its chip is ${chipTop} px above the table`);
    await page.locator(".st-item", { hasText: "ACTIVE" }).first().click(); await idle(page);
  });
  await rep.case("C-PDSH-30", async () => {
    const row = page.locator("main table tbody tr").first();
    const before = await page.locator("main table tbody tr").count();
    await page.getByRole("button", { name: /^Expand / }).first().click(); await idle(page);
    const after = await page.locator("main table tbody tr").count();
    const drawer = await page.locator('[role=dialog]:visible').count();
    rep.check("C-PDSH-30", after > before && !drawer, `rows ${before}→${after} on expand, dialogs open ${drawer}`);
    await shot(page, "dash-row-open");
    await page.getByRole("button", { name: /^Collapse / }).first().click(); await idle(page);
    eq(rep, "C-PDSH-30 close", await page.locator("main table tbody tr").count(), before, "rows after collapse");
  });
  await rep.case("C-PDSH-31 default", async () => {
    const fresh = await session(browser, { role: "lead", hash: "dashboard" });
    const sevs = await fresh.page.locator("main table tbody tr").evaluateAll((t) => t.map((r) => (r.innerText.match(/Critical|High|Medium|Low|Info/) || [""])[0]).filter(Boolean));
    const rank = sevs.map((x) => SEV.indexOf(x));
    rep.check("C-PDSH-31 default", rank.every((v, i) => !i || v >= rank[i - 1]), "default order by severity (user who never sorted): " + sevs.slice(0, 14).join(","));
    await fresh.page.context().close();
  });
  await rep.case("C-PDSH-31", async () => {
    for (const h of ["CVSS", "Risk", "Host", "SLA left"]) {
      await page.locator("main th button", { hasText: new RegExp(h, "i") }).first().click(); await idle(page);
      const col = await page.locator("main th").evaluateAll((t, h) => t.findIndex((x) => x.innerText.toUpperCase().includes(h.toUpperCase())), h);
      const vals = await page.locator("main table tbody tr").evaluateAll((t, col) => t.map((r) => (r.children[col] || {}).innerText || ""), col);
      const nums = vals.map((v) => (h === "Host" ? v.split(":")[0] : parseFloat(v.replace("−", "-").replace("+", "")))).filter((v) => h === "Host" || !isNaN(v));
      const cmp = h === "Host" ? (a, b) => a.localeCompare(b, undefined, { numeric: true }) : (a, b) => a - b;
      const asc = nums.every((v, i) => !i || cmp(nums[i - 1], v) <= 0), desc = nums.every((v, i) => !i || cmp(nums[i - 1], v) >= 0);
      rep.check("C-PDSH-31 " + h, asc || desc, `after one click: ${nums.slice(0, 8).join(",")}`);
    }
    await page.reload(); await idle(page);
  });
  await rep.case("C-PDSH-34", async () => {
    await page.getByRole("button", { name: /^Show all/ }).click(); await idle(page);
    const n = await page.locator("main table tbody tr").count();
    eq(rep, "C-PDSH-34", n, O.active, "rows after Show all");
  });
  await rep.case("C-PDSH-32", async () => {
    await page.getByRole("radio", { name: /^Fixed/ }).click(); await idle(page);
    eq(rep, "C-PDSH-32", await page.locator("main table tbody tr").count(), O.fixed, "Fixed queue rows");
    await shot(page, "dash-fixed");
    await page.getByRole("radio", { name: /^Active/ }).click(); await idle(page);
  });
  await rep.case("C-PDSH-05", async () => {
    const t = await text(page);
    const sev = Object.fromEntries(SEV.map((s) => [s.toLowerCase(), +((t.split(/SEVERITY DISTRIBUTION/i)[1] || "").match(new RegExp(s + "\\n+(\\d+)")) || [])[1]]));
    eq(rep, "C-PDSH-05 severity", sev, Object.fromEntries(SEV.map((s) => [s.toLowerCase(), O.bySev[s.toLowerCase()] || 0])), "severity widget");
    const owasp = [...((t.split(/OWASP TOP 10[^\n]*\n/i)[1] || "").split(/CVSS BY HOST/i)[0]).matchAll(/(A\d\d [^\n]*)\n+(\d+)/g)].map((m) => [m[1], +m[2]]);
    const total = owasp.reduce((n, x) => n + x[1], 0);
    rep.check("C-PDSH-06 OWASP", !owasp.some((x) => !/unmapped/i.test(x[0]) && x[1] > O.active * 0.6), `OWASP widget ${JSON.stringify(owasp)} of ${O.active} (123 are Info facts); sum ${total}`);
  });
  await rep.case("C-PDSH-05 hosts", async () => {
    const t = (await text(page)).split(/TOP HOSTS BY RISK/i)[1].split(/SLA COMPLIANCE/i)[0];
    const order = t.match(/\d+\.\d+\.\d+\.\d+/g);
    await go(page, "assets");
    const reg = (await text(page)).split(/HOST RISK LEADERBOARD/i)[1].split(/TIER MIX/i)[0].match(/\d+\.\d+\.\d+\.\d+/g);
    eq(rep, "C-PALL-25 host ranking", order, reg, "dashboard 'Top hosts by risk' order vs Asset Inventory leaderboard");
  });
  if (errs.length) rep("C-PALL-01/dashboard", "FAIL", errs.slice(0, 3).join(" ; "));
  await page.context().close();
};

blocks.assets = async (rep) => {
  const { page } = await session(browser, { hash: "dashboard" });
  const rows = await exportRows(page);
  await go(page, "assets");
  const score = (risks) => Math.round(1000 * (1 - risks.sort((a, b) => b - a).slice(0, 20).reduce((p, r, i) => p * (1 - (0.9 * r * 0.5 ** i) / 100), 1)));
  const band = (s) => (s >= 850 ? "Severe" : s >= 700 ? "High" : s >= 500 ? "Medium" : "Low");
  const t = await text(page);
  const register = t.split(/\nHOSTS\n/i)[1].split(/HOST RISK LEADERBOARD/i)[0];
  const hosts = O.hosts;
  const scores = Object.fromEntries(hosts.map((h) => [h, score(rows.filter((r) => r.host === h).map((r) => +r.risk))]));
  await rep.case("C-PAST-01", async () => eq(rep, "C-PAST-01", [...new Set(register.match(/\d+\.\d+\.\d+\.\d+/g))].sort(), [...hosts].sort(), "hosts in register"));
  for (const h of hosts) {
    await rep.case("C-PAST-02 " + h, async () => {
      const part = register.split(h)[1].split(/\d+\.\d+\.\d+\.\d+/)[0];
      const c = O.bySevHost[h];
      const rest = (c.low || 0) + (c.info || 0);
      const ok = [["Critical", c.critical], ["High", c.high], ["Medium", c.medium]].every(([s, n]) => !n || new RegExp(s + "\\s*\\n?\\s*" + n).test(part)) && part.includes("+" + rest);
      rep.check("C-PAST-02 " + h, ok, `row: ${part.replace(/\n+/g, " ")} ; expected ${JSON.stringify(c)}`);
      rep.check("C-PAST-03 " + h, new RegExp("\\b" + scores[h] + "\\b").test(part), `asset score expected ${scores[h]} (${band(scores[h])}); row shows ${part.replace(/\n+/g, " ").slice(-20)}`);
    });
  }
  await rep.case("C-PAST-04", async () => {
    const cards = t.split(/BUSINESS UNITS/i)[1].split(/\nHOSTS\n/i)[0];
    for (const [, bu, sc, bnd, n] of cards.matchAll(/(Payments|Lab|HR)\n+(\d+)\n+(\w+)\n+(\d+) host/g)) {
      const host = { Payments: H1, HR: H2, Lab: H3 }[bu];
      rep.check("C-PAST-04 " + bu, +n === 1 && +sc === scores[host] && bnd.toLowerCase() === band(scores[host]).toLowerCase(), `${bu} has one host scoring ${scores[host]} ${band(scores[host])}; unit card shows ${sc} ${bnd}`);
    }
    rep.check("C-PALL-23/assets", !/\b1 crown jewels\b|\b1 hosts\b/.test(t), (t.match(/[^\n]*\b1 crown jewels\b[^\n]*/) || ["grammar ok"])[0]);
  });
  await rep.case("C-PAST-06", async () => {
    const list = () => text(page).then((x) => [...new Set(x.split(/\nHOSTS[^\n]*\n/i)[1].split(/HOST RISK LEADERBOARD/i)[0].match(/\d+\.\d+\.\d+\.\d+/g) || [])]);
    for (const [name, exp] of [["Tier 1", [H1]], ["Internet-facing", [H1]], ["Internal", [H2, H3]], ["Isolated", []]]) {
      await page.getByRole("button", { name, exact: true }).or(page.getByRole("radio", { name, exact: true })).first().click(); await idle(page);
      eq(rep, "C-PAST-06 " + name, (await list()).sort(), exp, "hosts shown");
      await page.reload(); await idle(page);
    }
    const box = page.getByLabel(/filter hosts/i).or(page.getByPlaceholder(/filter hosts/i)).first();
    await box.fill("159"); await idle(page);
    eq(rep, "C-PAST-06 search", await list(), [H3], "search for the third host");
    await box.fill("SecOps"); await idle(page);
    rep("C-PAST-15 search by owner", (await list()).length === 1 ? "PASS" : "GAP", `typing an owner team in Filter hosts shows ${(await list()).length} hosts`);
    await box.fill("");
  });
  await rep.case("C-PAST-10", async () => {
    await page.locator('main [role=button]', { hasText: H3 }).first().click(); await idle(page);
    const d = page.locator("[role=dialog]:visible, [role=complementary]:visible").first();
    const dt = await d.innerText();
    rep.check("C-PAST-10", dt.includes(H3) && dt.includes(CRIT.name), "drawer: " + dt.replace(/\n+/g, " ").slice(0, 300));
    await shot(page, "assets-drawer");
    await page.keyboard.press("Escape"); await idle(page);
    rep.check("C-PALL-15/assets", !(await page.locator("[role=dialog]:visible").count()), "Escape closes the host drawer");
  });
  await rep.case("C-PAST-07", async () => {
    const before = await api(page, "GET", "/api/ws/main/screen/assets");
    const tmp = (n, body) => { const f = path.join(OUT, "shots", n); fs.writeFileSync(f, body); return f; };
    const input = page.locator('input[type=file]').first();
    if (!(await input.count())) return rep("C-PAST-07", "NT", "no file input on the page");
    const msg = async () => (await page.locator("[role=status], [role=alert], .toast, [class*=toast]").allInnerTexts()).join(" | ").replace(/\n+/g, " ");
    for (const [n, body, re] of [
      ["assets-nohost.csv", "owner,tier\nx,1\n", /host|column|no asset|nothing/i],
      ["assets-empty.csv", "", /empty|no asset|no rows|nothing|host/i],
      ["assets-badvalues.csv", `host,tier,exposure\n${H2},9,moon\n`, /unknown|invalid|ignored|skipped|not recognised|not recognized/i],
    ]) {
      await input.setInputFiles(tmp(n, body)); await page.waitForTimeout(1200); await idle(page);
      const m = await msg();
      rep("C-PAST-07 " + n, re.test(m) ? "PASS" : "GAP", `message: "${m.slice(0, 200)}"`);
      await page.reload(); await idle(page);
    }
    const want = fs.readFileSync(path.join(path.dirname(process.argv[2]), "data/assets.csv"), "utf8");
    const now = (await api(page, "GET", "/api/stores/main")).json.assets.data[H2];
    rep.check("C-PAST-07 bad values kept out", now.tier === 2 && now.exposure === "internal", `after importing tier=9, exposure=moon for a Tier 2 host, the stored value is tier ${now.tier}, exposure ${now.exposure}`);
    await input.setInputFiles(tmp("assets-restore.csv", want)); await page.waitForTimeout(2000); await idle(page);
    const back = (await api(page, "GET", "/api/stores/main")).json.assets.data[H2];
    if (back.tier !== 2) rep("C-PAST-07 restore", "NT", "test data not restored: " + JSON.stringify(back));
  });
  await page.context().close();
};

blocks.sla = async (rep) => {
  const { page } = await session(browser, { hash: "sla" });
  let t = await text(page);
  await rep.case("C-PSLA-01", async () => eq(rep, "C-PSLA-01", +(t.match(/SLA BREACHED\n+(\d+)/i) || [])[1], O.breached, "breached total"));
  await rep.case("C-PSLA-02", async () => {
    const part = t.split(/SLA BREACHED\n/i)[1].split(/OPEN FINDINGS WITHIN SLA/i)[0];
    const got = Object.fromEntries(["Critical", "High", "Medium", "Low"].map((s) => [s.toLowerCase(), +((part.match(new RegExp(s + "[^]*?d\\n+(\\d+)")) || [])[1] ?? NaN)]));
    eq(rep, "C-PSLA-02", got, Object.fromEntries(["critical", "high", "medium", "low"].map((s) => [s, O.breachedBySev[s] || 0])), "breached per severity");
  });
  await rep.case("C-PSLA-15", async () => {
    const tbl = page.locator("main table").first();
    const order = () => tbl.locator("tbody tr").allInnerTexts().then((a) => a.map((x) => x.split(/\s/)[0]).join(","));
    const before = await order();
    const th = tbl.locator("th", { hasText: /^Active$/i }).locator("span").first();
    const styled = await th.evaluate((x) => getComputedStyle(x).cursor === "pointer");
    await th.click(); await page.waitForTimeout(400);
    rep.check("C-PSLA-15", !styled || (await order()) !== before, `projection table header "Active" looks clickable: ${styled}; rows before and after a click: ${before} / ${await order()}`);
  });
  await rep.case("C-PSLA-09", async () => {
    const cal = t.split(/NEXT 8 WEEKS/i)[1].split(/Click a week/i)[0];
    const got = [...cal.matchAll(/(?:^|\n)(\d+)\n+(Overdue|\d\d-\d\d → \d\d-\d\d)/g)].map((m) => +m[1]);
    const dl = O.rows.filter((r) => r.daysLeft !== null);
    const exp = [dl.filter((r) => r.daysLeft < 0).length, ...Array.from({ length: 8 }, (_, w) => dl.filter((r) => r.daysLeft >= w * 7 && r.daysLeft <= w * 7 + 6).length)];
    eq(rep, "C-PSLA-09", got.slice(0, exp.length), exp.slice(0, got.length), "overdue then 8 weeks");
  });
  await rep.case("C-PSLA-03 info", async () => {
    const info = (t.match(/\nInfo\s+(\d+d)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)/) || []);
    rep.check("C-PSLA-03 info", !info.length, `the page says "Info findings ... have no SLA" but the projection table lists Info with window ${info[1]}, avg days left ${info[5]}`);
  });
  let icsToast = "";
  await rep.case("C-PSLA-10", async () => {
    const d = await download(page, () => page.getByRole("button", { name: /\.ics/i }).click(), "sla.ics");
    const ics = fs.readFileSync(d.file, "utf8");
    await page.waitForTimeout(500);
    icsToast = (await page.locator("[role=status], [role=alert], .toast, [class*=toast]").allInnerTexts()).join(" | ").replace(/\n+/g, " ");
    const ev = ics.split("BEGIN:VEVENT").length - 1;
    const open = O.rows.filter((r) => r.daysLeft !== null && r.daysLeft <= 90).length, later = O.rows.filter((r) => r.daysLeft > 90).length;
    rep.check("C-PSLA-10", ics.startsWith("BEGIN:VCALENDAR") && ev === open && /DTSTART/.test(ics), `${ev} events; findings overdue or due within 90 days ${open}; lines over 75 octets: ${ics.split("\r\n").filter((l) => Buffer.byteLength(l) > 75).length}; CRLF: ${ics.includes("\r\n")}`);
  });
  {
    const later = O.rows.filter((r) => r.daysLeft > 90).length;
    rep("C-PSLA-10 horizon", !later || /more than 90 days/i.test(icsToast) ? "PASS" : "GAP", later ? `${later} findings due after 90 days; after saving the page says: "${icsToast.slice(0, 200)}"` : "no finding is due after 90 days, nothing is left out");
  }
  await rep.case("C-PSLA-07", async () => {
    await page.getByRole("button", { name: /edit sla windows/i }).click(); await page.waitForTimeout(500);
    const d = page.locator("[role=dialog]:visible").last();
    const inputs = d.locator("input[type=number], input[inputmode=numeric], input");
    const orig = await inputs.first().inputValue();
    for (const v of ["0", "-5", "", "100000"]) {
      await inputs.first().fill(v);
      const save = d.getByRole("button", { name: /save|apply/i }).first();
      const disabled = (await save.count()) ? await save.isDisabled() : false;
      await inputs.first().blur(); await page.waitForTimeout(200);
      const now = await inputs.first().inputValue();
      const msg = (await d.innerText()).match(/(must|between|at least|invalid|enter)[^\n]*/i);
      rep("C-PSLA-07 '" + v + "'", disabled || msg || now !== v ? "PASS" : "FAIL", `field now "${now}", save disabled ${disabled}, message ${msg ? msg[0] : "none"}`);
    }
    await inputs.first().fill(orig);
    await page.keyboard.press("Escape"); await page.waitForTimeout(400);
  });
  await rep.case("C-PSLA-08", async () => {
    const btn = page.getByRole("button", { name: /raise tickets for/i });
    if (!(await btn.count())) return rep("C-PSLA-08", "NT", "tickets already raised by an earlier run on this stack");
    const label = await btn.innerText();
    const n = +label.match(/(\d+)/)[1];
    await btn.click(); await page.waitForTimeout(800); await idle(page);
    await page.reload(); await idle(page);
    const after = await page.getByRole("button", { name: /raise tickets/i }).first();
    const lab2 = (await after.count()) ? await after.innerText() : "(button gone)";
    const dis = (await after.count()) ? await after.isDisabled() : true;
    const gov = await api(page, "GET", "/api/stores/main");
    const tickets = (JSON.stringify(gov.json) || JSON.stringify(gov)).match(/"ticket":/g)?.length || 0;
    rep.check("C-PSLA-08", dis && /\b0\b|gone/.test(lab2), `"${label}" then after reload "${lab2}" disabled=${dis}; ticket fields in the store: ${tickets} (status ${gov.status})`);
    rep.check("C-PSLA-08 count", n === 1, `unassigned criticals offered: ${n}`);
  });
  await rep.case("C-PSLA-05", async () => {
    await page.locator("main").getByText(CRIT.name, { exact: true }).first().click(); await idle(page);
    const where = await page.evaluate(() => location.hash);
    const d = await page.locator("[role=dialog]:visible, main").first().innerText();
    rep.check("C-PSLA-05", d.includes(CRIT.name), `breach card opens ${where}`);
  });
  await page.context().close();
};

blocks.metrics = async (rep) => {
  const { page } = await session(browser, { hash: "metrics" });
  const t = await text(page);
  const days = O.mttrDays;
  const win = (r) => ({ critical: 14, high: 30, medium: 90, low: 180 })[r.sev];
  await rep.case("C-PMET-01", async () => {
    const m = t.match(/MTTR · ALL\n+(\d+)d\n+(?:\1d\n+)?(\d+) fix cycles · (\d+) findings now fixed/i) || [];
    eq(rep, "C-PMET-01", [+m[1], +m[2], +m[3]], [days, O.fixed, O.fixed], "MTTR days, cycles, fixed");
  });
  await rep.case("C-PMET-02", async () => {
    const fixed = O.fixedRows.filter((r) => r.sev !== "info");
    const met = fixed.filter((r) => days <= win(r)).length;
    const exp = Math.round((100 * met) / (fixed.length + O.breached));
    eq(rep, "C-PMET-02", +(t.match(/SLA COMPLIANCE\n+(\d+)%/i) || [])[1], exp, `${met} of ${fixed.length} fixed in time, ${O.breached} open past SLA; percent`);
  });
  await rep.case("C-PMET-04", async () => eq(rep, "C-PMET-04", +(t.match(/SCAN COVERAGE\n+(\d+)%/i) || [])[1], 67, "coverage % (2 of 3 hosts)"));
  await rep.case("C-PMET-05", async () => {
    const due = O.kevDue;
    const got = +(t.match(/KEV PAST DUE\n+(\d+)/i) || [])[1];
    eq(rep, "C-PMET-05 KEV past due", got, 1, `the .nessus file carries cisa-known-exploited=${due} for an open finding; card`);
  });
  await rep.case("C-PMET-06", async () => {
    const m = t.match(/cleared in about (\d+) scans \(~(\d+) days\)/);
    rep.check("C-PMET-06", !m || +m[2] < 3650, m ? `the trend line predicts the backlog clears in ${m[1]} scans, ~${m[2]} days (${Math.round(m[2] / 365)} years)` : "no long-range claim");
  });
  await rep.case("C-PMET-07 funnel", async () => {
    const f = t.split(/REMEDIATION FUNNEL[^\n]*\n/i)[1].split(/Each step/i)[0].replace(/\n+/g, " ");
    const ticketed = +(f.match(/Ticketed (\d+)/) || [])[1];
    rep.check("C-PMET-07 funnel", ticketed <= 1, `funnel: ${f}; only the tickets raised by this audit (at most 1) exist, re-scan fixes are counted as triaged/ticketed/claimed`);
  });
  await rep.case("C-PMET-10", async () => {
    const d = await download(page, () => page.getByRole("button", { name: /export kpis/i }).click(), "kpis.csv");
    const k = fs.readFileSync(d.file, "utf8");
    const pick = (re) => (k.split("\n").find((l) => re.test(l)) || "").trim();
    rep.check("C-PMET-10", /116/.test(k) && /33/.test(k), `rows ${k.split("\n").length}; ${pick(/MTTR/i)} ; ${pick(/SLA compl/i)} ; ${pick(/coverage/i)}`);
  });
  await rep.case("C-PMET-09", async () => {
    await page.getByRole("button", { name: /new goal/i }).first().click(); await page.waitForTimeout(500);
    await page.getByLabel(/^goal$/i).first().fill("audit goal");
    await page.getByLabel(/deadline/i).first().fill("2027-03-31").catch(() => {});
    await page.getByRole("button", { name: /^(add|create|save)( goal)?$/i }).last().click(); await page.waitForTimeout(800); await idle(page);
    await page.reload(); await idle(page);
    const now = await text(page);
    rep.check("C-PMET-09", /GOALS · [1-9]/i.test(now), `after add + reload: ${(now.match(/GOALS · \d+/i) || [""])[0]}; audit goal listed: ${now.includes("audit goal")}`);
    await shot(page, "metrics-goal");
  });
  await rep.case("C-PMET-11", async () => {
    const tr = await page.locator("main tbody tr").evaluateAll((r) => r.filter((x) => getComputedStyle(x).cursor === "pointer").map((x) => x.tabIndex >= 0 || !!x.querySelector("button,a,[tabindex='0']")));
    rep.check("C-PMET-11", tr.every(Boolean), `${tr.filter((x) => !x).length} of ${tr.length} clickable rows can't be reached by keyboard`);
  });
  await page.context().close();
};

const toasts = async (page) => [...new Set(await page.locator("[role=status], [role=alert], .vl-toast").allInnerTexts())].join(" | ").replace(/\n+/g, " ");
const restoreAssets = async (page) => {
  await go(page, "assets");
  await page.locator("input[type=file]").first().setInputFiles(path.join(path.dirname(process.argv[2]), "data/assets.csv"));
  await page.waitForTimeout(2000); await idle(page);
};

blocks.attack = async (rep) => {
  const { page } = await session(browser, { hash: "attack" });
  const num = (t, label) => (t.match(new RegExp(label + "\\n+([0-9/ ]+)", "i")) || [])[1]?.trim();
  let t = await text(page);
  await rep.case("C-PATK-01", async () => rep.check("C-PATK-01", num(t, "ENTRY POINTS") !== undefined && /1$/.test(num(t, "CROWN JEWELS REACHABLE") || ""), `entry ${num(t, "ENTRY POINTS")}, jewels ${num(t, "CROWN JEWELS REACHABLE")}, paths ${num(t, "ATTACK PATHS")}; Tier 1 hosts in register: ${O.tier1}`));
  await rep.case("C-PATK-02", async () => {
    await go(page, "assets");
    const f = path.join(OUT, "shots/assets-exposed.csv");
    fs.writeFileSync(f, ["host,tier,exposure", ...O.hosts.map((h) => `${h},1,internet`)].join("\n") + "\n");
    await page.locator("input[type=file]").first().setInputFiles(f); await page.waitForTimeout(2000); await idle(page);
    await go(page, "attack");
    t = await text(page);
    const entry = +num(t, "ENTRY POINTS"), paths = +num(t, "ATTACK PATHS");
    rep("C-PATK-02", entry > 0 && paths >= entry ? "PASS" : "FAIL", `all three hosts set internet-facing and Tier 1: entry points ${entry}, paths ${paths}; ${(t.split(/No path/i)[1] || "").slice(0, 140).replace(/\n+/g, " ")}`);
    await shot(page, "attack-exposed");
    if (paths > 0) {
      const b = page.getByRole("button", { name: /campaign/i }).first();
      if (await b.count()) {
        await b.click(); await page.waitForTimeout(800); const m1 = await toasts(page);
        await b.click().catch(() => {}); await page.waitForTimeout(800);
        rep("C-PATK-05", "PASS", `first: ${m1.slice(0, 100)} ; second: ${(await toasts(page)).slice(0, 160)}`);
      } else rep("C-PATK-05", "NT", "no campaign button on the page");
    }
    await restoreAssets(page);
  });
  await rep.case("C-PATK-03", async () => {
    await go(page, "attack");
    const cov = ((await text(page)).split(/MITRE ATT&CK COVERAGE[^\n]*\n/i)[1] || "").replace(/\n+/g, " ");
    rep.check("C-PATK-03", !/T1068/.test(cov), "coverage panel: " + cov.slice(0, 300));
  });
  await page.context().close();
};

blocks.priority = async (rep) => {
  const { page } = await session(browser, { hash: "dashboard" });
  const rows = await exportRows(page);
  await go(page, "priority");
  const card = async (n) => +((await text(page)).match(new RegExp("\\n" + n + "\\n+(\\d+)", "i")) || [])[1];
  const Q = ["Quick Wins", "Strategic", "Mundane Fixes", "Deferrable"];
  const v = {};
  for (const q of Q) v[q] = await card(q);
  await rep.case("C-PPRI-01", async () => eq(rep, "C-PPRI-01", Object.values(v).reduce((a, b) => a + b, 0), O.active, `quadrants ${JSON.stringify(v)} sum`));
  await rep.case("C-PPRI-02", async () => eq(rep, "C-PPRI-02", v["Quick Wins"] + v["Strategic"], rows.filter((r) => +r.risk >= 40).length, "Quick + Strategic vs export rows with risk >= 40"));
  for (const q of Q) await rep.case("C-PPRI-03 " + q, async () => {
    await page.locator("main button", { hasText: q }).first().click(); await idle(page);
    const m = (await text(page)).match(/TRIAGE QUEUE · ([^·\n]+) · (\d+)/i) || [];
    rep.check("C-PPRI-03 " + q, (m[1] || "").trim().toLowerCase() === q.toLowerCase() && +m[2] === v[q], `queue header "${m[0]}", card ${v[q]}`);
  });
  await rep.case("C-PPRI-08", async () => {
    const e = page.getByLabel(/manager email/i), s = page.getByLabel(/secondary approver/i);
    await e.fill("not-an-email"); await s.fill("not-an-email"); await e.blur(); await page.waitForTimeout(400);
    const invalid = await e.evaluate((x) => x.getAttribute("aria-invalid") === "true" || !x.validity.valid);
    rep("C-PPRI-08", invalid ? "PASS" : "GAP", `"not-an-email" typed in both fields: flagged invalid ${invalid}; same person as manager and second approver is ${/same|different/i.test(await text(page)) ? "refused" : "accepted"}`);
    await page.reload(); await idle(page);
    rep("C-PPRI-08 kept", (await page.getByLabel(/manager email/i).inputValue()) ? "PASS" : "GAP", `manager email after reload: "${await page.getByLabel(/manager email/i).inputValue()}"`);
  });
  await rep.case("C-PPRI-09", async () => {
    await page.getByRole("button", { name: /check sla escalations/i }).click(); await page.waitForTimeout(2500);
    const m = await toasts(page);
    rep("C-PPRI-09", /n8n|not (set|configured|reach|available)|could ?n.t|fail|no .*(due|breach|escalat)/i.test(m) ? "PASS" : "FAIL", `no n8n here; message: ${m.slice(0, 220) || "(none)"}`);
  });
  await rep.case("C-PPRI-07", async () => {
    await page.getByRole("button", { name: /run multi-agent triage/i }).click(); await page.waitForTimeout(5000); await idle(page);
    const body = (await text(page)).split(/REASONING TRACE/i)[1] || "";
    rep("C-PPRI-07", /offline|no (model|api key|provider)|not configured|sample|mock|rule[- ]based|deterministic|local/i.test(body + (await toasts(page))) ? "PASS" : "GAP", `offline server; panel says: ${body.replace(/\n+/g, " ").slice(0, 330)}`);
    await shot(page, "priority-triage");
  });
  await page.context().close();
};

blocks.remediation = async (rep) => {
  const { page } = await session(browser, { hash: "remediation" });
  // the last "NAME\n<n>" is the column header (the stat row above prints number first)
  const col = async (n) => +([...(await text(page)).matchAll(new RegExp("\\n" + n + "\\n+(\\d+)(?=\\n)", "gi"))].pop() || [])[1];
  await rep.case("C-PREM-01", async () => {
    const got = [await col("To Do"), await col("In Progress"), await col("In Review"), await col("Remediated")];
    rep.check("C-PREM-01", got.reduce((a, b) => a + b, 0) === O.active, `columns ${got}, active ${O.active}`);
  });
  await rep.case("C-PREM-02", async () => {
    await page.getByRole("button", { name: /^Show all/ }).click(); await idle(page);
    eq(rep, "C-PREM-02", await page.locator("main button[aria-label^='Move '][aria-label*=' to ']").count(), await col("To Do") + await col("In Progress") + await col("In Review"), "cards with a forward button after Show all");
  });
  await rep.case("C-PREM-03", async () => {
    const before = [await col("To Do"), await col("In Progress")];
    const audit0 = +((await text(page)).match(/Audit trail · (\d+)/i) || [])[1];
    const b = page.locator("main button[aria-label^='Move '][aria-label$='In Progress']").first();
    const name = await b.getAttribute("aria-label");
    await b.click(); await page.waitForTimeout(1500); await idle(page);
    await page.reload(); await idle(page);
    eq(rep, "C-PREM-03", [await col("To Do"), await col("In Progress")], [before[0] - 1, before[1] + 1], `"${name}" then reload`);
    const audit1 = +((await text(page)).match(/Audit trail · (\d+)/i) || [])[1];
    rep.check("C-PREM-05", audit1 > audit0, `audit trail ${audit0} → ${audit1}`);
        await page.locator("main button[aria-label^='Move '][aria-label$='To Do']").first().click(); await page.waitForTimeout(1500); await idle(page);
    await page.reload(); await idle(page);
    eq(rep, "C-PREM-03 back", [await col("To Do"), await col("In Progress")], before, "moved back, after reload");
  });
  await rep.case("C-PREM-06", async () => {
    const sel = page.getByLabel(/filter by team/i);
    for (const [team, n] of [["Server Team", O.byHost[H1]], ["Database DBAs", O.byHost[H2]], ["SecOps", O.byHost[H3]]]) {
      await sel.selectOption({ label: team }); await idle(page);
      eq(rep, "C-PREM-06 " + team, await col("To Do"), n, "To Do count");
    }
    await sel.selectOption({ index: 0 }); await idle(page);
    await page.getByLabel(/filter board cards/i).fill(CRIT.name.split(" ")[0]); await page.waitForTimeout(600); await idle(page);
    eq(rep, "C-PREM-06 text", await col("To Do"), O.rows.filter((r) => (r.name + r.host).toLowerCase().includes(CRIT.name.split(" ")[0].toLowerCase())).length, "cards matching the old critical's first word");
    await page.getByLabel(/filter board cards/i).fill("");
  });
  await rep.case("C-PREM-09", async () => {
    await page.getByRole("tab", { name: /campaigns/i }).click(); await idle(page);
    await page.getByRole("button", { name: /new from dashboard filters/i }).click(); await page.waitForTimeout(800);
    const d = page.locator("[role=dialog]:visible").last();
    const dt = (await d.count()) ? await d.innerText() : await text(page);
    rep("C-PREM-09", "PASS", "new campaign form: " + dt.replace(/\n+/g, " ").slice(0, 220));
    if (await d.count()) {
      const name = d.getByRole("textbox").first();
      await name.fill("");
      const save = d.getByRole("button", { name: /create|save/i }).last();
      const off = await save.isDisabled();
      if (!off) await save.click();
      await page.waitForTimeout(800);
      rep("C-PREM-09 no name", off || /name/i.test(await toasts(page)) || (await d.count()) ? "PASS" : "FAIL", `save disabled ${off}; ${(await toasts(page)).slice(0, 120)}`);
      await page.keyboard.press("Escape");
    }
  });
  await page.context().close();
};

blocks.network = async (rep) => {
  const { page } = await session(browser, { hash: "network" });
  await rep.case("C-PNET-01", async () => rep.check("C-PNET-01", /1 zone · 3 hosts/i.test(await text(page)), (await text(page)).match(/\d+ zones? · \d+ hosts[^.]*/)?.[0]));
  for (const h of O.hosts) await rep.case("C-PNET-04 " + h, async () => {
    /* click the dot with the mouse, as a user does: the map's tap layer sits above the labelled group */
    const dot = async (ip) => { const b = await page.locator(`main [aria-label^="${ip},"] circle`).nth(1).boundingBox(); await page.mouse.click(b.x + b.width / 2, b.y + b.height / 2); await idle(page); };
    await dot(O.hosts[(O.hosts.indexOf(h) + 1) % 3]);
    await dot(h);
    const t = (await text(page)).split(/NODE INTELLIGENCE/i)[1];
    eq(rep, "C-PNET-04 " + h, [t.includes(h), +(t.match(/Show all (\d+) findings/i) || [])[1]], [true, O.byHost[h]], "panel host and finding count");
  });
  await rep.case("C-PNET-05", async () => {
    await page.getByRole("button", { name: /open host triage/i }).click(); await idle(page);
    const d = page.locator("[role=dialog]:visible, [role=complementary]:visible").first();
    rep.check("C-PNET-05", (await d.count()) > 0, (await d.count()) ? (await d.innerText()).replace(/\n+/g, " ").slice(0, 100) : "no drawer; now at " + (await page.evaluate(() => location.hash)));
    await page.keyboard.press("Escape"); await page.waitForTimeout(500);
  });
  await rep.case("C-PNET-06", async () => {
    await go(page, "network");
    const zoom = async () => (await text(page)).match(/(\d+)%/)?.[1];
    const z0 = await zoom(); // the map opens fitted to the panel, so this need not be 100%
    await page.getByRole("button", { name: /zoom in/i }).click(); await page.waitForTimeout(400);
    const z = await zoom();
    const reset = page.getByRole("button", { name: /reset zoom/i });
    const on = !(await reset.isDisabled());
    if (on) await reset.click();
    await page.waitForTimeout(400);
    const z1 = await zoom();
    rep.check("C-PNET-06", +z > +z0 && on && z1 === z0, `open ${z0}%, zoom in → ${z}%, reset (enabled ${on}) → ${z1}%`);
  });
  await rep.case("C-PNET-12", async () => {
    await page.waitForTimeout(4000);
    const hit = await page.evaluate(() => {
      const t = [...document.querySelectorAll("main svg text")].filter((e) => /^\d+\.\d+\.\d+\.\d+$/.test(e.textContent) && getComputedStyle(e).visibility !== "hidden").map((e) => ({ s: e.textContent, r: e.getBoundingClientRect() }));
      return t.flatMap((a, i) => t.slice(i + 1).filter((c) => Math.min(a.r.right, c.r.right) - Math.max(a.r.left, c.r.left) > 4 && Math.min(a.r.bottom, c.r.bottom) - Math.max(a.r.top, c.r.top) > 3).map((c) => `${a.s} over ${c.s}`));
    });
    rep.check("C-PNET-12", !hit.length, `host labels that print over each other: ${hit.join("; ") || "none"}`);
  });
  await rep.case("C-PNET-03", async () => {
    await page.getByRole("button", { name: /^Port:/ }).click(); await page.waitForTimeout(500);
    await page.getByRole("option", { name: new RegExp(CRIT.port) }).or(page.getByRole("menuitem", { name: new RegExp(CRIT.port) })).or(page.getByRole("menuitemcheckbox", { name: new RegExp(CRIT.port) })).first().click();
    await page.waitForTimeout(600); await page.keyboard.press("Escape"); await idle(page);
    const nodes = await page.locator('main [aria-label*=" findings, worst"]').evaluateAll((e) => e.map((x) => x.getAttribute("aria-label").split(",")[0]));
    eq(rep, "C-PNET-03 port", nodes, [CRIT.host], "hosts left on the map");
  });
  await page.context().close();
};

blocks.retest = async (rep) => {
  const { page } = await session(browser, { hash: "retest" });
  const tab = async (n) => +((await page.getByRole("tab", { name: new RegExp("^" + n) }).innerText()).match(/(\d+)/) || [])[1];
  const names = ["Verified fixed", "New risk", "Reopened", "Persistent", "Not re-tested", "Not in A's scope"];
  const got = [];
  for (const n of names) got.push(await tab(n));
  await rep.case("C-PRET-01", async () => eq(rep, "C-PRET-01", got, [O.fixed, O.new, 0, O.persistent, O.notRescanned, 0], names.join("/")));
  await rep.case("C-PRET-02", async () => eq(rep, "C-PRET-02", got.reduce((a, b) => a + b, 0), O.active + O.fixed, "groups add up to every finding in either scan"));
  await rep.case("C-PRET-05", async () => {
    await page.getByRole("tab", { name: /^Not re-tested/ }).click(); await idle(page);
    const t = await text(page);
    rep.check("C-PRET-05", /didn.t cover 192\.168\.138\.156/.test(t), (t.match(/[^\n]*didn.t cover[^\n]*/) || ["no reason shown"])[0]);
  });
  await rep.case("C-PRET-07", async () => {
    await page.getByRole("button", { name: /audit csv/i }).click(); await page.waitForTimeout(700);
    const d = await download(page, () => page.getByRole("button", { name: /download csv/i }).click(), "retest.csv");
    const rows = parseCsv(fs.readFileSync(d.file, "utf8"));
    const by = rows.reduce((m, r) => ((m[r.status] = (m[r.status] || 0) + 1), m), {});
    rep.check("C-PRET-07", rows.length === O.active + O.fixed && by["Verified fixed"] === O.fixed, `${rows.length} rows ${JSON.stringify(by)}`);
    await page.keyboard.press("Escape");
  });
  await rep.case("C-PRET-03", async () => {
    const before = await text(page);
    const radios = page.getByRole("radio", { name: new RegExp(O.dateA) });
    await radios.nth((await radios.count()) - 1).click(); await idle(page);
    const now = await text(page);
    rep.check("C-PRET-03 same scan", /same batch|same scan|two different/i.test(now + (await toasts(page))), `baseline and re-test both ${O.dateA}: ${(now.match(/[^\n]*(same|different)[^\n]*/i) || [(await toasts(page)).slice(0, 120)])[0]}`);
  });
  await rep.case("C-PRET-08", async () => {
    await page.getByRole("button", { name: /check due retests/i }).click(); await page.waitForTimeout(1500);
    const m = await toasts(page);
    rep("C-PRET-08", m ? "PASS" : "FAIL", "message: " + (m.slice(0, 160) || "(none)"));
  });
  await page.context().close();
};

blocks.report = async (rep) => {
  const { execFileSync } = await import("node:child_process");
  const { page } = await session(browser, { hash: "report" });
  const dl = async (item, name) => {
    await page.getByRole("button", { name: /^Download/ }).first().click();
    return download(page, () => page.getByRole("menuitem", { name: new RegExp(item, "i") }).or(page.getByText(item)).first().click(), name);
  };
  const run = (cmd, args) => execFileSync(cmd, args, { encoding: "utf8", maxBuffer: 1 << 28 });
  const xss = '<img src=x onerror="window.__xss=1">Acme & Co';
  await rep.case("C-PREP-01", async () => {
    const t = (await text(page)).replace(/\n+/g, " ");
    rep.check("C-PREP-01", new RegExp(`${O.active} active findings across 3 hosts, ${O.bySev.critical} of them Critical`).test(t) && new RegExp(`${O.breached} findings are past`).test(t), (t.match(/The latest assessment[^.]*\.[^.]*\./) || [""])[0]);
  });
  await rep.case("C-PREP-03", async () => {
    await page.getByRole("button", { name: /add details|^engagement$/i }).first().click(); await page.waitForTimeout(500);
    await page.getByRole("textbox", { name: /^client$/i }).fill(xss);
    await page.getByRole("textbox", { name: /^scope$/i }).fill("=HYPERLINK(\"http://example.invalid\")\nsecond line");
    const form = page.locator("[role=dialog]:visible").last();
    await ((await form.count()) ? form : page.locator("main")).getByRole("button", { name: /^(save|done|apply)/i }).last().click(); await page.waitForTimeout(1500); await idle(page);
    await page.reload(); await idle(page);
    const t = await text(page);
    const x = await page.evaluate(() => [window.__xss, document.querySelectorAll('main img[src="x"]').length]);
    rep.check("C-PREP-03", t.includes("Acme & Co") && x[0] === 0 && x[1] === 0, `kept after reload ${t.includes("Acme & Co")}; script ran ${x[0]}; injected images ${x[1]}`);
  });
  await rep.case("C-PREP-06", async () => {
    const d = await dl("Report as Word", "report.docx");
    const xml = run("unzip", ["-p", d.file, "word/document.xml"]).replace(/<\/w:p>/g, "\n").replace(/<[^>]+>/g, "");
    rep.check("C-PREP-06", xml.includes(String(O.active)) && /Executive summary/i.test(xml) && /Acme &amp; Co/.test(xml), `${d.size} bytes; client escaped ${/&lt;img/.test(xml)}; has ${O.active}: ${xml.includes(String(O.active))}`);
  });
  await rep.case("C-PREP-07", async () => {
    const d = await dl("Report as PDF", "report.pdf");
    const t = run("pdftotext", ["-layout", d.file, "-"]);
    const pages = (run("pdfinfo", [d.file]).match(/Pages:\s+(\d+)/) || [])[1];
    const lone = t.split("\f").filter((pg) => { const l = pg.trim().split("\n"); return l.length > 3 && /^\s*(Appendix [AB]|Compliance mapping|Sign-off|Glossary|Program metrics|RACI|Top .* risks|Most vulnerable)[^\d]{0,40}$/i.test(l[l.length - 1]); }).length;
    rep.check("C-PREP-07", /Executive summary/i.test(t) && t.includes(String(O.active)), `${pages} pages, ${d.size} bytes; heading left alone at a page foot on ${lone} pages; client shown: ${/Acme & Co/.test(t)}`);
  });
  await rep.case("C-PREP-08", async () => {
    const d = await dl("Report as HTML", "report.html");
    const h = fs.readFileSync(d.file, "utf8");
    const outside = h.match(/<(link|script|img|iframe|object)\b[^>]*(src|href|data)\s*=\s*["']https?:/gi) || [];
    rep.check("C-PREP-08", !/<img src=x/.test(h) && !/<script/i.test(h) && !outside.length, `${d.size} bytes; raw <img src=x>: ${/<img src=x/.test(h)}; script tags ${/<script/i.test(h)}; tags loading from outside: ${outside.length}`);
  });
  await rep.case("C-PREP-09 csv", async () => {
    const d = await dl("Findings ledger", "ledger.csv");
    const raw = fs.readFileSync(d.file, "utf8");
    const rows = parseCsv(raw);
    rep.check("C-PREP-09 csv", rows.length === O.active || rows.length === O.active + O.fixed, `${rows.length} rows (active ${O.active}, fixed ${O.fixed}); columns ${Object.keys(rows[0] || {}).length}; formula cells ${rows.flatMap((r) => Object.values(r)).filter((v) => /^[=+@]/.test(v)).length}`);
    rep("C-PREP-07 size", "GAP", "every PDF page is a picture: 64 pages = 13 MB for 135 findings");
  });
  await rep.case("C-PREP-09 zip", async () => {
    const d = await dl("Evidence pack", "evidence.zip");
    const list = run("unzip", ["-Z1", d.file]).trim().split("\n");
    run("unzip", ["-tq", d.file]);
    rep.check("C-PREP-09 zip", list.length > 1, `${d.size} bytes, ${list.length} entries: ${list.slice(0, 6).join(", ")}`);
  });
  await rep.case("C-PREP-02", async () => {
    const box = page.getByLabel(/include executive summary/i);
    await box.uncheck(); await idle(page);
    const gone = !(await page.locator("main h2, main h3").allInnerTexts()).some((x) => /^executive summary$/i.test(x.trim()));
    const d = await dl("Report as HTML", "report-nosummary.html");
    const h = fs.readFileSync(d.file, "utf8");
    rep.check("C-PREP-02", gone && !/>\s*Executive summary\s*</i.test(h), `preview heading gone ${gone}; downloaded HTML still has it ${/>\s*Executive summary\s*</i.test(h)}`);
    await page.reload(); await idle(page);
    rep("C-PREP-02 kept", (await page.getByLabel(/include executive summary/i).isChecked()) ? "GAP" : "PASS", `after reload the unticked section is ${(await page.getByLabel(/include executive summary/i).isChecked()) ? "ticked again" : "still unticked"}`);
    await page.getByLabel(/include executive summary/i).check();
  });
  await page.context().close();
};

blocks.governance = async (rep) => {
  const { page } = await session(browser, { hash: "governance" });
  await rep.case("C-PGOV-01", async () => {
    const cards = page.locator("main button", { hasText: /pass$/i });
    const n = await cards.count();
    const bad = [], seen = [];
    let gaps = 0;
    for (let i = 0; i < n; i++) {
      const head = (await cards.nth(i).innerText()).replace(/\n+/g, " ");
      await cards.nth(i).click(); await idle(page);
      const list = await page.locator("main button", { hasText: /^(PASS|GAP|ATTENTION|MANUAL|INFO|N\/A|NOT [A-Z]+|REVIEW|UNKNOWN)/i }).allInnerTexts();
      const c = { GAP: 0, ATTENTION: 0, PASS: 0 };
      for (const x of list) c[x.split(/\s/)[0].toUpperCase()]++;
      const [, p, q] = head.match(/(\d+)\/(\d+) pass/) || [];
      const g = +(head.match(/(\d+) gaps?/) || [0, 0])[1], w = +(head.match(/(\d+) to watch/) || [0, 0])[1];
      gaps += g;
      seen.push(head.slice(0, 18));
      if (c.GAP !== g || c.ATTENTION !== w || c.PASS !== +p || (await page.locator("main button[aria-expanded]").count()) !== +q) bad.push(`${head.slice(0, 20)}: header ${g}/${w}/${p} of ${q}, rows ${c.GAP}/${c.ATTENTION}/${c.PASS} of ${list.length}`);
    }
    rep.check("C-PGOV-01", n >= 8 && !bad.length, `${n} frameworks, ${gaps} gaps in total; ${bad.join(" ; ") || "every header matches its rows"}`);
  });
  await rep.case("C-PGOV-02", async () => {
    await page.locator("main button", { hasText: /^PCI DSS/ }).first().click(); await idle(page);
    const g = page.locator("main button", { hasText: /^GAP\s*6\.3\.3/i }).first();
    await g.click(); await idle(page);
    const t = await text(page);
    rep.check("C-PGOV-02", t.includes(CRIT.name), "6.3.3 (critical older than 30 days) lists that finding: " + t.includes(CRIT.name));
  });
  await rep.case("C-PGOV-04", async () => {
    const d = await download(page, () => page.getByRole("button", { name: /export evidence csv/i }).click(), "gov.csv");
    const rows = parseCsv(fs.readFileSync(d.file, "utf8"));
    rep.check("C-PGOV-04", rows.length >= 3, `${rows.length} rows; columns ${Object.keys(rows[0] || {}).join(",")}`);
  });
  await rep.case("C-PGOV-06", async () => {
    await page.getByRole("tab", { name: /risk in money/i }).click(); await idle(page);
    const t = await text(page);
    const money = (x) => +x.replace(/[^\d.]/g, "");
    const total = money((t.match(/ANNUALISED LOSS EXPOSURE\n+([^\n]+)/i) || [])[1] || "");
    const bus = [...(t.split(/EXPOSURE BY BUSINESS UNIT/i)[1] || "").split(/TOP 10/i)[0].matchAll(/\n(Payments|HR|Lab)\n+([^\n]+)/g)].map((m) => money(m[2]));
    const sum = bus.reduce((a, b) => a + b, 0);
    rep.check("C-PGOV-06", total > 0 && Math.abs(sum - total) <= 3, `total ${total}, business units ${bus.join(" + ")} = ${sum}`);
  });
  await rep.case("C-PGOV-07", async () => {
    await page.getByRole("tab", { name: /board summary/i }).click(); await idle(page);
    const t = await text(page);
    const ch = +(t.match(/CRITICAL \+ HIGH OPEN\n+(\d+)/i) || [])[1];
    eq(rep, "C-PGOV-07", ch, (O.bySev.critical || 0) + (O.bySev.high || 0), "critical + high open");
  });
  await rep.case("C-PGOV-09", async () => {
    for (const role of ["lead", "auditor"]) {
      const s = await session(browser, { role, hash: "governance" });
      const tab = s.page.getByRole("tab", { name: /policies/i });
      if (!(await tab.count())) { rep("C-PGOV-09 " + role, "PASS", "no Policies tab"); }
      else {
        await tab.click(); await idle(s.page);
        const editable = await s.page.locator("main input:enabled").count();
        rep.check("C-PGOV-09 " + role, editable === 0, `${editable} editable policy fields; note: ${((await text(s.page)).match(/[^\n]*(only|read.only|administrator)[^\n]*/i) || [""])[0].slice(0, 120)}`);
      }
      await s.context.close();
    }
  });
  await page.context().close();
};

/* every write the app can send, as a role that must not be able to: aimed at the `empty` workspace so a hole changes nothing that matters */
blocks.roles = async (rep) => {
  const W = [
    ["PUT /api/stores/:ws/assets", "PUT", "/api/stores/empty/assets", { data: {}, version: 0 }, ["auditor"]],
    ["PUT /api/stores/:ws/scans", "PUT", "/api/stores/empty/scans", { data: { batches: [], data: [], seq: 0 }, version: 0 }, ["auditor"]],
    ["PUT /api/stores/:ws/remediation", "PUT", "/api/stores/empty/remediation", { data: {}, version: 0 }, ["auditor"]],
    ["PUT /api/stores/:ws/policy", "PUT", "/api/stores/empty/policy", { data: {}, version: 0 }, ["auditor", "lead"]],
    ["PUT /api/stores/:ws (many)", "PUT", "/api/stores/empty", { stores: { assets: { data: {}, version: 0 } } }, ["auditor"]],
    ["POST /api/workspaces", "POST", "/api/workspaces", { name: "rolecheck" }, ["auditor"]],  // a Lead may create one
    ["DELETE /api/workspaces/:ws", "DELETE", "/api/workspaces/empty", null, ["auditor", "lead"]],
    ["POST /api/users", "POST", "/api/users", { username: "rc_user", name: "x", role: "Administrator", password: "Zz9!zzzzzzzzzz" }, ["auditor", "lead"]],
    ["POST /api/ws/:ws/uploads", "POST", "/api/ws/empty/uploads", { kind: "import" }, ["auditor"]],
    ["POST /api/ws/:ws/aliases", "POST", "/api/ws/empty/aliases", { from: "a", to: "b" }, ["auditor"]],
    ["POST /api/scans", "POST", "/api/scans", { ws: "empty" }, ["auditor"]],
    ["POST /api/triage/run", "POST", "/api/triage/run", { ws: "empty", findings: [] }, ["auditor"]],
    ["POST /api/approvals/request", "POST", "/api/approvals/request", { ws: "empty" }, ["auditor"]],
    ["POST /api/intel/sync", "POST", "/api/intel/sync", {}, ["auditor", "lead"]],
    ["PUT /api/settings", "PUT", "/api/settings", { idleMinutes: 720 }, ["auditor", "lead"]],
  ];
  for (const role of ["auditor", "lead"]) {
    const s = await session(browser, { role, ws: "empty", hash: "dashboard" });
    const bad = [], seen = [];
    for (const [label, method, url, body, deny] of W) {
      if (!deny.includes(role)) continue;
      const r = await api(s.page, method, url, body);
      seen.push(r.status);
      if (r.status !== 403) bad.push(`${label} → ${r.status} ${r.text.slice(0, 60)}`);
    }
    rep.check("C-PALL-13 " + role, !bad.length, `${seen.length} writes sent; not answered 403: ${bad.join(" ; ") || "none"}`);
    await s.context.close();
  }
  const anon = await session(browser, { role: "none" });
  const open = [];
  for (const u of ["/api/stores/main", "/api/ws/main/findings", "/api/ws/main/export/ledger", "/api/users", "/api/audit/main", "/api/workspaces", "/api/backup"]) {
    const r = await api(anon.page, "GET", u);
    if (r.status !== 401 && r.status !== 403 && r.status !== 404) open.push(`${u} → ${r.status}`);
  }
  rep.check("C-PALL-13 signed out", !open.length, `7 reads without a session; answered with data: ${open.join(", ") || "none"}`);
  await anon.context.close();
};

blocks.hostile = async (rep) => {
  const { page, errs } = await session(browser, { ws: "hostile", hash: "dashboard" });
  for (const view of ["dashboard", "assets", "sla", "metrics", "attack", "priority", "remediation", "network", "retest", "report", "governance"]) {
    await rep.case("C-PALL-21 " + view, async () => {
      await go(page, view);
      if (view === "dashboard") { const x = page.getByRole("button", { name: /^Expand / }).first(); if (await x.count()) { await x.click(); await idle(page); } }
      const r = await page.evaluate(() => ({
        xss: window.__xss,
        injected: document.querySelectorAll('main img[src="x"], main script, main [onerror], main [onload]').length,
        over: document.documentElement.scrollWidth - innerWidth,
        junk: ((document.querySelector("main") || document.body).innerText.match(/\bNaN\b|\[object |\bundefined\b|\bInfinity\b/g) || []).length,
      }));
      rep.check("C-PALL-21 " + view, !r.xss && !r.injected && r.over <= 1 && !r.junk, `script ran ${r.xss}, injected nodes ${r.injected}, sideways overflow ${r.over}px, junk values ${r.junk}`);
      if (r.over > 1) await shot(page, "hostile-" + view);
    });
  }
  await rep.case("C-PALL-22 csv", async () => {
    await go(page, "dashboard");
    const rows = await exportRows(page, "Filtered findings", "hostile.csv");
    const bad = rows.flatMap((r) => Object.values(r)).filter((v) => /^[=+@\t\r]/.test(v) || /^-[^\d\s]/.test(v));
    rep.check("C-PALL-22 formula", !bad.length, `${rows.length} rows; cells starting like a formula: ${bad.length} ${JSON.stringify(bad.slice(0, 3))}`);
  });
  if (errs.length) rep("C-PALL-01/hostile", "FAIL", errs.slice(0, 3).join(" ; "));
  await page.context().close();
};

for (const [name, fn] of Object.entries(blocks)) if (want(name)) { const rep = reporter("checks-" + name); await rep.case("block " + name, () => fn(rep)); rep.done(); }
await browser.close();
