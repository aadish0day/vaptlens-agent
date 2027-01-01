// Static checks on every page: widths, themes, roles, empty workspace, large-data mode. No writes.
// usage: node sweep.mjs [page…]   → results/sweep.md, results/sweep-<page>.json, shots/<page>-*.png
import fs from "node:fs";
import path from "node:path";
import { launch, session, go, reporter, OUT, PAGES } from "./lib.mjs";

const pages = process.argv.slice(2).length ? process.argv.slice(2) : PAGES;
const rep = reporter("sweep");
const browser = await launch();
const open = (o) => session(browser, o);

const measure = (page) =>
  page.evaluate(() => {
    const main = document.querySelector("main") || document.body;
    const t = main.innerText.replace(/\s+/g, " ");
    const c = window.__qaControls();
    const vis = c.controls.filter((x) => x.visible);
    const inMain = new Set([...main.querySelectorAll("*")]);
    const over = window.__qaOverflow();
    const small = [...main.querySelectorAll("button,a[href],input,select,[role=button],[role=radio],[role=switch],[role=checkbox]")]
      .filter((e) => { const r = e.getBoundingClientRect(); return r.width && r.height && (r.width < 24 || r.height < 24) && !(e.tagName === "A" && e.closest("p")); })
      .map((e) => (e.getAttribute("aria-label") || e.innerText || e.type || e.tagName).trim().slice(0, 30) + " " + Math.round(e.getBoundingClientRect().width) + "x" + Math.round(e.getBoundingClientRect().height));
    const unlabelled = [...main.querySelectorAll("input:not([type=hidden]),select,textarea")]
      .filter((e) => e.getBoundingClientRect().width && !e.labels?.length && !e.getAttribute("aria-label") && !e.getAttribute("aria-labelledby"))
      .map((e) => e.tagName.toLowerCase() + " " + (e.placeholder || e.type));
    const ids = [...document.querySelectorAll("[id]")].map((e) => e.id);
    const heads = [...main.querySelectorAll("h1,h2,h3,h4")].filter((h) => h.getBoundingClientRect().width).map((h) => +h.tagName[1]);
    return {
      title: document.title,
      h1: [...document.querySelectorAll("h1")].filter((h) => h.getBoundingClientRect().width).map((h) => h.innerText.trim()),
      headingJumps: heads.filter((l, i) => i && l - heads[i - 1] > 1).length,
      text: t,
      bad: [...new Set(t.match(/\bNaN\b|\bundefined\b|\bInfinity\b|\[object [A-Za-z]+\]|\bnull\b(?=%| findings| days)/g) || [])],
      overflow: over.overflow ? over.scrollW - over.W : 0,
      off: over.off.slice(0, 4),
      contrast: window.__qaContrast(),
      unnamed: vis.filter((x) => !x.name).map((x) => x.role),
      small: [...new Set(small)],
      unlabelled,
      dupIds: [...new Set(ids.filter((x, i) => ids.indexOf(x) !== i))].slice(0, 5),
      imgsNoAlt: [...main.querySelectorAll("img:not([alt])")].length,
      fake: c.nonSemanticClickables.slice(0, 8),
      controls: vis.map((x) => ({ role: x.role, name: x.name, disabled: x.disabled, why: x.why.slice(0, 80), main: true })),
      csp: window.__qaLog.csp.slice(0, 4),
      third: window.__qaLog.thirdParty.slice(0, 4),
      nodes: document.getElementsByTagName("*").length,
      longest: Math.max(0, ...window.__qaLog.longTasks),
      focusable: main.querySelectorAll('button:not([disabled]),a[href],input,select,textarea,[tabindex="0"]').length,
    };
  });

const data = Object.fromEntries(pages.map((p) => [p, {}]));
const views = [[1440, 900, "light"], [1440, 900, "dark"], [768, 1000, "light"], [390, 800, "light"], [390, 800, "dark"]];
for (const [w, h, scheme] of views) {
  const s = await open({ w, h, scheme });
  for (const p of pages) {
    s.errs.length = 0;
    const t0 = Date.now();
    await go(s.page, p);
    const ms = Date.now() - t0;
    const m = await measure(s.page);
    m.errors = [...new Set(s.errs)];
    m.ms = ms;
    data[p][`${w}-${scheme}`] = m;
    await s.page.screenshot({ path: path.join(OUT, "shots", `${p}-${w}-${scheme}.png`), fullPage: false }); // full-length shots of 100+ rows blow a 2.5 GB cap
  }
  await s.context.close();
}
for (const [role, key, ws, big] of [["lead", "lead", "main"], ["auditor", "auditor", "main"], ["admin", "empty", "empty"], ["admin", "big", "main", true]]) {
  const s = await open({ role, ws, big });
  for (const p of pages) {
    s.errs.length = 0;
    await go(s.page, p);
    const m = await measure(s.page);
    m.errors = [...new Set(s.errs)];
    data[p][key] = m;
    if (key !== "lead") await s.page.screenshot({ path: path.join(OUT, "shots", `${p}-${key}.png`) });
  }
  await s.context.close();
}
await browser.close();

for (const p of pages) {
  const d = data[p], id = "S-" + p.toUpperCase();
  fs.writeFileSync(path.join(OUT, "results", `sweep-${p}.json`), JSON.stringify(d, null, 1));
  const all = Object.entries(d);
  const agg = (f) => [...new Set(all.flatMap(([k, m]) => [].concat(f(m, k) || [])))];
  const list = (f) => agg((m, k) => (f(m) && [].concat(f(m)).length ? [].concat(f(m)).map((x) => `${k}: ${typeof x === "string" ? x : JSON.stringify(x)}`) : []));
  const row = (n, label, found) => rep(`${id}-${n}`, found.length ? "FAIL" : "PASS", label + (found.length ? ": " + found.slice(0, 6).join(" ; ") : ""));
  row("01", "no console/page errors or failed requests", list((m) => m.errors));
  row("02", "no sideways scroll", list((m) => (m.overflow ? [`${m.overflow}px ${m.off[0] || ""}`] : [])));
  row("03", "no NaN/undefined/[object] on screen", list((m) => m.bad));
  row("04", "exactly one h1", agg((m, k) => (m.h1.length !== 1 ? [`${k}: ${m.h1.length} h1 ${m.h1.join("/")}`] : [])));
  row("05", "every control has a name", list((m) => m.unnamed));
  row("06", "every field has a label", list((m) => m.unlabelled));
  row("07", "text contrast ≥ 4.5:1", agg((m, k) => (m.contrast.fails ? [`${k}: ${m.contrast.fails} e.g. ${JSON.stringify(m.contrast.sample[0])}`] : [])));
  row("08", "hit targets ≥ 24px (1440 and 390)", agg((m, k) => (/^(1440-light|390-light)$/.test(k) && m.small.length ? [`${k}: ${m.small.length} e.g. ${m.small.slice(0, 4).join(", ")}`] : [])));
  row("09", "no CSP violation or third-party request", list((m) => m.csp.concat(m.third)));
  row("10", "no duplicate ids, images have alt, no heading jumps", agg((m, k) => (m.dupIds.length || m.imgsNoAlt || m.headingJumps ? [`${k}: ids ${m.dupIds} imgs ${m.imgsNoAlt} jumps ${m.headingJumps}`] : [])));
  row("11", "clickable things are buttons or links (keyboard reachable)", list((m) => m.fake));
  const a = d["1440-light"], names = (m) => new Set(m.controls.filter((c) => !c.disabled).map((c) => c.role + " " + c.name));
  if (a && d.auditor) {
    const aud = names(d.auditor);
    rep(`${id}-12`, "PASS", `enabled controls admin ${names(a).size} / lead ${names(d.lead).size} / auditor ${aud.size}. Auditor can use: ` + [...aud].filter((n) => !/^a /.test(n)).slice(0, 40).join(" · "));
    const noWhy = d.auditor.controls.filter((c) => c.disabled && !c.why);
    rep(`${id}-13`, noWhy.length ? "GAP" : "PASS", "disabled for auditor without a reason: " + [...new Set(noWhy.map((c) => c.name))].slice(0, 12).join(", "));
  }
  rep(`${id}-14`, "PASS", "empty workspace: " + d.empty.text.slice(0, 220));
  rep(`${id}-15`, /isn.t available for a workspace this large/.test(d.big.text) ? "GAP" : "PASS", "large-data mode: " + d.big.text.slice(0, 160));
  rep(`${id}-16`, a.ms > 3000 || a.longest > 500 ? "FAIL" : "PASS", `open ${a.ms} ms, longest task ${a.longest} ms, ${a.nodes} DOM nodes`);
}
rep.done();
