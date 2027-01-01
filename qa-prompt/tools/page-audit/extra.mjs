// What the page, shell and request scripts don't cover: the account-menu pages, audit log screen, leaving mid-upload,
// the two-person rule, screen-reader basics, the landing page, and a real upload past the large-data threshold.
// usage: node extra.mjs <dataDir> <badDir> [block…]        after seed.mjs (badDir from mkbad.py)
import fs from "node:fs";
import path from "node:path";
import { launch, session, api, idle, go, reporter, download, parseCsv, B, OUT } from "./lib.mjs";

const [data, bad, ...only] = process.argv.slice(2);
const browser = await launch();
const RUN = Date.now().toString(36).slice(-4);
const b = (f) => path.join(bad, f);
const d = (f) => path.join(data, f);
const flat = (s) => String(s).replace(/\s+/g, " ").trim();
const text = async (page) => flat(await page.locator("main").innerText());
const stats = async (page) => flat((await page.locator(".st-item").allInnerTexts()).join(" | "));
const active = async (page) => +((await stats(page)).match(/ACTIVE\s*(\d+)/) || [])[1];
const store = async (page, ws, name) => (await api(page, "GET", `/api/stores/${ws}/${name}`)).json;
const VIEWS = ["dashboard", "assets", "sla", "metrics", "attack", "priority", "remediation", "network", "retest", "report", "governance"];
const MENU = ["account", "admin", "audit", "help"];

/* names, labels, headings: what a screen reader would be missing */
const a11y = (page) =>
  page.evaluate(() => {
    const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== "hidden"; };
    const c = window.__qaControls();
    const ids = [...document.querySelectorAll("[id]")].map((e) => e.id);
    const levels = [...document.querySelectorAll("h1,h2,h3,h4,h5,h6")].filter(vis).map((h) => +h.tagName[1]);
    return {
      unnamed: c.controls.filter((x) => x.visible && !x.name).map((x) => (x.tag || "") + " " + (x.type || x.role || "")).slice(0, 4),
      noLabel: [...document.querySelectorAll("input:not([type=hidden]):not([type=file]),select,textarea")].filter(vis).filter((e) => !(e.labels && e.labels.length) && !e.getAttribute("aria-label") && !e.getAttribute("aria-labelledby") && !e.title).map((e) => e.tagName + " " + (e.placeholder || e.type)).slice(0, 4),
      noAlt: [...document.querySelectorAll("img")].filter(vis).filter((e) => e.getAttribute("alt") === null).length,
      dupIds: [...new Set(ids.filter((x, i) => ids.indexOf(x) !== i))].slice(0, 4),
      h1: levels.filter((l) => l === 1).length,
      jumps: levels.filter((l, i) => i && l - levels[i - 1] > 1).length,
      over: document.documentElement.scrollWidth - innerWidth,
      lang: document.documentElement.lang,
    };
  });

const blocks = {};

blocks.a11y = async (rep) => {
  const s = await session(browser, { ws: "main", hash: "dashboard" });
  for (const v of [...VIEWS, ...MENU]) {
    await rep.case("C-A11Y " + v, async () => {
      await go(s.page, v);
      const x = await a11y(s.page);
      const bads = [];
      if (x.unnamed.length) bads.push("controls with no name: " + x.unnamed.join(", "));
      if (x.noLabel.length) bads.push("fields with no label: " + x.noLabel.join(", "));
      if (x.noAlt) bads.push(x.noAlt + " images with no alt");
      if (x.dupIds.length) bads.push("repeated ids: " + x.dupIds.join(", "));
      if (x.h1 !== 1) bads.push(x.h1 + " h1 headings");
      if (!x.lang) bads.push("no page language");
      rep.check("C-A11Y " + v, !bads.length, bads.join("; ") || `names, labels, alt, ids, one h1 all fine; heading level skips ${x.jumps}`);
    });
  }
  await s.context.close();
};

blocks.menu = async (rep) => {
  for (const [w, h, scheme] of [[1440, 900, "light"], [1440, 900, "dark"], [390, 844, "light"]]) {
    const s = await session(browser, { ws: "main", w, h, scheme, hash: "dashboard" });
    for (const v of MENU) {
      await rep.case(`C-MENU ${v} ${w}-${scheme}`, async () => {
        s.errs.length = 0;
        await go(s.page, v);
        const x = await a11y(s.page), t = await text(s.page);
        await s.page.screenshot({ path: `${OUT}/shots/menu-${v}-${w}-${scheme}.png` });
        rep.check(`C-MENU ${v} ${w}-${scheme}`, t.length > 40 && x.over <= 1 && !s.errs.length && !/Something went wrong|NaN|\[object/.test(t), `overflow ${x.over}px; errors ${s.errs.slice(0, 2).join(" ; ") || "none"}; "${t.slice(0, 60)}"`);
      });
    }
    await s.context.close();
  }
  for (const role of ["lead", "auditor"]) {
    await rep.case("C-MENU admin " + role, async () => {
      const s = await session(browser, { ws: "main", role, hash: "dashboard" });
      await go(s.page, "admin");
      const t = await text(s.page);
      const forms = await s.page.locator("main input:enabled, main select:enabled").count();
      rep.check("C-MENU admin " + role, /administrator|not allowed|no access|only/i.test(t) && forms === 0, `"${t.slice(0, 120)}"; editable fields ${forms}`);
      await s.context.close();
    });
  }
  await rep.case("C-MENU account password", async () => {
    const s = await session(browser, { ws: "main", role: "lead", hash: "dashboard" });
    await go(s.page, "account");
    const t = await text(s.page);
    rep.check("C-MENU account password", /password/i.test(t), t.slice(0, 120));
    await s.context.close();
  });
};

blocks.audit = async (rep) => {
  const s = await session(browser, { ws: "main", hash: "audit" });
  const { page } = s;
  /* make sure there is something to find */
  const keys = (await api(page, "GET", "/api/ws/main/findings?limit=2")).json.rows.map((r) => r.key);
  const gov = (await store(page, "main", "remediation")) || {};
  await api(page, "PUT", "/api/stores/main/remediation", { data: { ...(gov.data || {}), [keys[0]]: { status: "In Progress", ticket: "AUD-" + RUN } }, version: gov.version || 0 });
  await page.reload();
  await idle(page);
  const count = async () => +((await text(page)).match(/(\d+) (entries|actions|events)/i) || [])[1];
  let total = 0;
  await rep.case("C-AUD-01 export", async () => {
    const dl = await download(page, () => page.getByRole("button", { name: /export csv/i }).click(), "audit.csv");
    const rows = parseCsv(fs.readFileSync(dl.file, "utf8"));
    total = rows.length;
    const api1 = (await api(page, "GET", "/api/audit/main")).json;
    const n = (Array.isArray(api1) ? api1 : api1.entries || api1.rows || []).length;
    rep.check("C-AUD-01 export", rows.length > 0 && (rows.length === n || !n), `${rows.length} rows in the file, ${n} from the server; columns ${Object.keys(rows[0] || {}).join(",")}`);
  });
  await rep.case("C-AUD-02 search", async () => {
    const before = await text(page);
    await page.getByLabel("Search the audit trail").fill("AUD-" + RUN);
    await page.waitForTimeout(800);
    const hit = await text(page);
    await page.getByLabel("Search the audit trail").fill("zzz-nothing-zzz");
    await page.waitForTimeout(800);
    const none = await text(page);
    await page.getByLabel("Search the audit trail").fill("");
    rep.check("C-AUD-02 search", hit.includes("AUD-" + RUN) && /no (entries|matches|results|actions)|nothing|0 of/i.test(none) && hit.length < before.length + 200, `a ticket number finds its entry ${hit.includes("AUD-" + RUN)}; nonsense says: ${(none.match(/[^.]*(no |nothing|0 of)[^.]*/i) || [none.slice(-120)])[0].slice(0, 100)}`);
  });
  await rep.case("C-AUD-03 filters", async () => {
    const opts = await page.getByLabel("Filter by action").locator("option").allInnerTexts().catch(() => []);
    const who = await page.getByLabel("Filter by person").locator("option").allInnerTexts().catch(() => []);
    rep.check("C-AUD-03 filters", opts.length > 1 && who.length > 1, `action choices: ${opts.slice(0, 6).join(", ")}; people: ${who.slice(0, 4).join(", ")}`);
  });
  await rep.case("C-AUD-04 verify", async () => {
    await page.getByRole("button", { name: /verify chain/i }).click();
    await page.waitForTimeout(2500);
    const t = flat((await page.locator(".vl-toast").allInnerTexts()).join(" ") + " " + (await text(page)));
    rep.check("C-AUD-04 verify", /intact|verified|valid|ok\b/i.test(t) && !/broken|tamper|mismatch/i.test(t), (t.match(/[^.]*(intact|verified|valid)[^.]*/i) || [t.slice(0, 140)])[0].slice(0, 160));
  });
  await rep.case("C-AUD-05 auditor", async () => {
    const a = await session(browser, { ws: "main", role: "auditor", hash: "audit" });
    rep.check("C-AUD-05 auditor", (await a.page.getByRole("button", { name: /export csv/i }).count()) > 0, "the auditor can open the log and export it: " + (await text(a.page)).slice(0, 80));
    await a.context.close();
  });
  await s.context.close();
};

/* export of main restored into a fresh workspace */
async function cloneMain(page, name) {
  await api(page, "POST", "/api/workspaces", { name });
  const status = await page.evaluate(async (ws) => {
    const t = await (await fetch("/api/workspaces/main/export", { credentials: "same-origin" })).text();
    return (await fetch(`/api/workspaces/${ws}/import`, { method: "POST", headers: { "Content-Type": "application/json" }, body: t, credentials: "same-origin" })).status;
  }, name);
  if (status >= 300) throw new Error("clone failed " + status);
}

blocks.twoperson = async (rep) => {
  const s = await session(browser, { ws: "main" });
  const { page } = s;
  const ws = "x-two-" + RUN;
  await cloneMain(page, ws);
  const cur = (await store(page, ws, "policy")) || {};
  const pol = await api(page, "PUT", `/api/stores/${ws}/policy`, { data: { ...(cur.data || {}), sod: false, twoPerson: true }, version: cur.version || 0 });
  let rows = [];
  for (let i = 0; i < 60 && !rows.length; i++) { await page.waitForTimeout(1000); rows = (await api(page, "GET", `/api/ws/${ws}/findings?limit=200`)).json.rows || []; }
  const sev = (r) => String(r.severity || r.sev).toLowerCase();
  const crit = rows.find((r) => sev(r) === "critical").key, med = rows.find((r) => sev(r) === "medium").key;
  const put = async (key, entry) => {
    const g = (await store(page, ws, "remediation")) || {};
    return api(page, "PUT", `/api/stores/${ws}/remediation`, { data: { ...(g.data || {}), [key]: entry }, version: g.version || 0 });
  };
  const req = { state: "requested", requestedState: "accepted", requestedBy: "au_admin", reason: "two person", requestedUntil: "2027-03-31" };
  const ok = { ...req, state: "accepted", requestedState: null, requestedUntil: null, until: "2027-03-31", approvedBy: "au_admin" };
  for (const [id, key, want, what] of [["critical", crit, 403, "approves their own critical"], ["medium", med, 200, "approves their own medium (separation of duties is off)"]]) {
    await rep.case("C-TWO " + id, async () => {
      await put(key, req);
      const r = await put(key, ok);
      rep.check("C-TWO " + id, pol.status < 300 && r.status === want, `two-person rule on: an admin ${what}: ${r.status}, expected ${want} ${r.status === want ? "" : r.text.slice(0, 120)}`);
    });
  }
  await s.context.close();
};

/* BRD1: open again but saved as Remediated: To Do on the Board and in the detail; choosing Remediated marks it fixed */
blocks.reopened = async (rep) => {
  const s = await session(browser, { ws: "main" });
  const { page } = s;
  const ws = "x-reop-" + RUN;
  await cloneMain(page, ws);
  let rows = [];
  for (let i = 0; i < 60 && !rows.length; i++) { await page.waitForTimeout(1000); rows = (await api(page, "GET", `/api/ws/${ws}/findings?limit=200`)).json.rows || []; }
  const f = rows.find((r) => rows.filter((x) => x.name === r.name).length === 1 && String(r.sev).toLowerCase() === "critical") || rows[0];
  const g = (await store(page, ws, "remediation")) || {};
  await api(page, "PUT", `/api/stores/${ws}/remediation`, { data: { ...(g.data || {}), [f.key]: { status: "Remediated", ticket: "RE-" + RUN, notes: [{ text: "keep me", at: "2026-12-01", by: "qa" }] } }, version: g.version || 0 });
  const t = await session(browser, { ws, hash: "remediation" });
  const entry = async () => ((await store(t.page, ws, "remediation")).data || {})[f.key] || {};
  await rep.case("C-REOP-01 board", async () => {
    const n = await t.page.locator("main button[aria-label^='Move '][aria-label$='In Progress']").evaluateAll((b, name) => b.filter((x) => x.getAttribute("aria-label").includes(name)).length, f.name);
    const e = await entry();
    rep.check("C-REOP-01 board", n === 1 && e.status === "Remediated" && e.ticket === "RE-" + RUN && !e.fixed, `card is in To Do (move-forward buttons: ${n}), tag shown ${/reopened/i.test(await text(t.page))}; saved status still ${e.status}, ticket ${e.ticket}`);
  });
  await rep.case("C-REOP-02 detail", async () => {
    await go(t.page, "dashboard");
    await t.page.getByRole("searchbox").first().fill(f.name);
    await t.page.waitForTimeout(2000);
    await t.page.getByRole("button", { name: /^Expand / }).first().click();
    await idle(t.page);
    const sel = t.page.locator("main select").filter({ has: t.page.locator("option", { hasText: "Remediated" }) }).first();
    const shown = await sel.inputValue();
    await sel.selectOption("Remediated");
    await t.page.waitForTimeout(3000);
    const e = await entry();
    rep.check("C-REOP-02 detail", shown === "To Do" && e.status === "Remediated" && e.fixed === true && e.ticket === "RE-" + RUN && ((e.notes || [])[0] || {}).text === "keep me", `detail showed ${shown}; after choosing Remediated: status ${e.status}, fixed ${e.fixed}, ticket ${e.ticket}, note ${e.notes}`);
  });
  await t.context.close();
  await s.context.close();
};

blocks.leave = async (rep) => {
  const s = await session(browser, { ws: "main" });
  for (const [id, waitMs] of [["at once", 150], ["after 2 s", 2000], ["after 4 s", 4000]]) {
    await rep.case("C-LEAVE " + id, async () => {
      const ws = `x-leave-${waitMs}-${RUN}`;
      await api(s.page, "POST", "/api/workspaces", { name: ws });
      const t = await session(browser, { ws });
      await t.page.getByRole("button", { name: /upload scan/i }).first().click();
      await t.page.locator("#scan-files").setInputFiles(b("big.nessus"));
      const btn = t.page.getByRole("button", { name: /^Import |^Apply / });
      await btn.waitFor({ timeout: 150000 });
      const want = +((await btn.innerText()).match(/\d[\d,]*/) || ["0"])[0].replace(/,/g, "");
      await btn.click();
      await t.page.waitForTimeout(waitMs);
      const warns = await t.page.evaluate(() => { const e = new Event("beforeunload", { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; });
      const saving = /sav|import|upload/i.test(flat(await t.page.locator("body").innerText()).slice(0, 4000));
      await t.page.close({ runBeforeUnload: false }); // the tab is gone, as in a crash
      await s.page.waitForTimeout(6000);
      const got = ((await store(s.page, ws, "scans"))?.data?.data || []).length;
      rep.check("C-LEAVE " + id, got === 0 || got === want, `tab closed ${waitMs} ms after Import: ${got} of ${want} saved (all or nothing); warned before closing ${warns}${saving ? "" : " (no progress text)"}`);
      await t.context.close();
    });
  }
  await s.context.close();
};

blocks.landing = async (rep) => {
  for (const [w, h, motion] of [[1440, 900, "no-preference"], [390, 844, "no-preference"], [1440, 900, "reduce"]]) {
    const id = `C-LAND ${w}${motion === "reduce" ? " reduced motion" : ""}`;
    await rep.case(id, async () => {
      const c = await browser.newContext({ baseURL: B, viewport: { width: w, height: h }, reducedMotion: motion });
      const p = await c.newPage();
      const errs = [];
      p.on("pageerror", (e) => errs.push(e.message.slice(0, 120)));
      p.on("console", (m) => m.type() === "error" && errs.push(m.text().slice(0, 120)));
      p.on("request", (r) => !r.url().startsWith(B) && !r.url().startsWith("data:") && !r.url().startsWith("blob:") && errs.push("outside request " + r.url().slice(0, 80)));
      await p.goto("/");
      await p.waitForTimeout(4000);
      for (let y = 0; y < 30; y++) { await p.mouse.wheel(0, h); await p.waitForTimeout(150); }
      const x = await p.evaluate(() => ({
        over: document.documentElement.scrollWidth - innerWidth,
        dead: [...document.querySelectorAll('a[href^="#"]')].map((a) => a.getAttribute("href")).filter((hr) => hr.length > 1 && !document.getElementById(hr.slice(1))),
        h1: document.querySelectorAll("h1").length,
        app: [...document.querySelectorAll("a[href]")].some((a) => /app\/?$/.test(a.getAttribute("href"))),
      }));
      await p.screenshot({ path: `${OUT}/shots/landing-${w}-${motion}.png` });
      rep.check(id, x.over <= 1 && !errs.length && !x.dead.length && x.h1 === 1 && x.app, `overflow ${x.over}px; errors ${errs.slice(0, 2).join(" ; ") || "none"}; dead in-page links ${x.dead.slice(0, 3).join(",") || "none"}; h1 ${x.h1}; link to the app ${x.app}`);
      await c.close();
    });
  }
};

/* past bigRows (50,000) the browser holds no rows: a real upload that size, then the screens */
blocks.huge = async (rep) => {
  const src = fs.readFileSync(d("new-lin.nessus"), "utf8");
  const hosts = src.match(/<ReportHost [\s\S]*?<\/ReportHost>/g);
  const perHost = (hosts[0].match(/<ReportItem /g) || []).length;
  const N = 1300, want = N * perHost, file = b("huge.nessus");
  const fd = fs.openSync(file, "w");
  fs.writeSync(fd, src.slice(0, src.indexOf("<ReportHost ")));
  for (let i = 0; i < N; i++) fs.writeSync(fd, hosts[0].replace(/<ReportHost name="[^"]*"/, `<ReportHost name="10.40.${Math.floor(i / 250)}.${(i % 250) + 1}"`).replace(/name="host-ip">/g, 'name="host-ip-old">'));
  fs.writeSync(fd, src.slice(src.lastIndexOf("</ReportHost>") + 13));
  fs.closeSync(fd);
  const ws = "x-huge-" + RUN;
  const a = await session(browser, { ws: "main" });
  await api(a.page, "POST", "/api/workspaces", { name: ws });
  await a.context.close();
  const s = await session(browser, { ws });
  const { page } = s;
  /* kept in sessionStorage so a reload during the import cannot lose it */
  const watch = () => new PerformanceObserver((l) => l.getEntries().forEach((e) => sessionStorage.setItem("qaLong", Math.max(+sessionStorage.getItem("qaLong") || 0, e.duration)))).observe({ entryTypes: ["longtask"] });
  await page.addInitScript(watch);
  await page.evaluate(() => sessionStorage.removeItem("qaLong"));
  await page.evaluate(watch);
  await rep.case("C-HUGE import", async () => {
    const t0 = Date.now();
    await page.getByRole("button", { name: /upload scan/i }).first().click();
    await page.locator("#scan-files").setInputFiles(file);
    const btn = page.getByRole("button", { name: /^Import |^Apply / });
    await btn.waitFor({ timeout: 300000 });
    const read = Date.now() - t0, label = await btn.innerText();
    const t1 = Date.now();
    await btn.click();
    await page.locator("#scan-files").waitFor({ state: "detached", timeout: 420000 });
    await idle(page, 120000);
    const saved = Date.now() - t1, long = Math.round(await page.evaluate(() => +sessionStorage.getItem("qaLong") || 0));
    let sum = null;
    for (let i = 0; i < 90; i++) {
      sum = (await api(page, "GET", `/api/ws/${ws}/findings?limit=1`)).json;
      if (sum && sum.total >= want) break;
      await page.waitForTimeout(2000);
    }
    const ready = Date.now() - t1;
    await page.reload();
    await idle(page, 120000);
    rep.check("C-HUGE import", (await active(page)) === want, `${Math.round(fs.statSync(file).size / 1e6)} MB, ${want} findings: "${label}"; read ${read} ms, saved ${saved} ms, queryable ${ready} ms; longest freeze ${long} ms; screen says ACTIVE ${await active(page)}`);
    rep("C-HUGE freeze", Number.isNaN(long) ? "NT" : long > 2000 ? "GAP" : "PASS", `page did not respond for ${long} ms at the longest`);
  });
  for (const v of [...VIEWS, "audit"]) {
    await rep.case("C-HUGE " + v, async () => {
      s.errs.length = 0;
      const t0 = Date.now();
      await go(page, v);
      const ms = Date.now() - t0, t = await text(page), x = await a11y(page);
      await page.screenshot({ path: `${OUT}/shots/huge-${v}.png` });
      const notBuilt = /isn.t available for a workspace this large/i.test(t);
      rep("C-HUGE " + v, notBuilt ? "GAP" : s.errs.length || /Something went wrong|NaN|\[object/.test(t) || x.over > 1 ? "FAIL" : "PASS", `${notBuilt ? "not available at this size" : `ready in ${ms} ms`}; errors ${s.errs.slice(0, 2).join(" ; ") || "none"}; "${t.slice(0, 70)}"`);
    });
  }
  await rep.case("C-HUGE search", async () => {
    await go(page, "dashboard");
    const t0 = Date.now();
    await page.getByRole("searchbox").first().fill("10.40.3.7");
    await page.waitForTimeout(600);
    await idle(page, 60000);
    const n = +((await text(page)).match(/Findings\s*·\s*([\d,]+)/i) || [])[1]?.replace(/,/g, "");
    rep.check("C-HUGE search", n === perHost * 11, `search matches text, so 10.40.3.7 also finds .70-.79 (11 hosts): ${n} rows of ${perHost * 11} in ${Date.now() - t0} ms`);
  });
  await rep.case("C-HUGE ledger", async () => {
    const t0 = Date.now();
    const lines = await page.evaluate(async (ws) => {
      const t = await (await fetch(`/api/ws/${ws}/export/ledger`, { credentials: "same-origin" })).text();
      let n = 0, q = false;
      for (let i = 0; i < t.length; i++) { if (t[i] === '"') q = !q; else if (t[i] === "\n" && !q) n++; }
      return n - (t.endsWith("\n") ? 1 : 0);
    }, ws);
    rep.check("C-HUGE ledger", lines === want, `full CSV: ${lines} rows of ${want} in ${Date.now() - t0} ms`);
  });
  fs.rmSync(file, { force: true });
  await s.context.close();
};

for (const [name, fn] of Object.entries(blocks)) {
  if (only.length && !only.includes(name)) continue;
  const rep = reporter("extra-" + name);
  try { await fn(rep); } catch (e) { rep("block " + name, "NT", "script error: " + e.message.split("\n")[0].slice(0, 250)); }
  rep.done();
}
await browser.close();
