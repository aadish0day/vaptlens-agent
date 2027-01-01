// Puts every file of a list through the real Upload screen, each into its own new workspace, and records what was
// stored. usage: node corpus.mjs <list.txt> <out.jsonl>   (after seed.mjs; files are only read; resumes where it stopped)
import fs from "node:fs";
import { launch, session, api, idle } from "./lib.mjs";

const [listFile, outFile] = process.argv.slice(2);
const done = new Set(fs.existsSync(outFile) ? fs.readFileSync(outFile, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).file) : []);
const todo = fs.readFileSync(listFile, "utf8").split("\n").filter((f) => f && !done.has(f));
const RUN = Date.now().toString(36).slice(-4);
let browser = await launch(), s = null, used = 0, n = 0;
const flat = (x) => String(x).replace(/\s+/g, " ").trim();

async function fresh() {
  if (s) await s.context.close().catch(() => {});
  if (!browser.isConnected()) browser = await launch();
  s = await session(browser, { ws: "empty" });
  used = 0;
}

for (const file of todo) {
  const ws = `c-${RUN}-${++n}`, rec = { file };
  const t0 = Date.now();
  try {
    if (!s || used >= 15 || !browser.isConnected()) await fresh(); // a new tab now and then keeps memory flat
    used++;
    const { page } = s;
    await api(page, "POST", "/api/workspaces", { name: ws });
    await page.evaluate((w) => localStorage.setItem("vaptlens.ws.current", w), ws);
    await s.context.addInitScript((w) => localStorage.setItem("vaptlens.ws.current", w), ws);
    await page.reload();
    await idle(page);
    await page.evaluate(() => { window.__long = 0; new PerformanceObserver((l) => l.getEntries().forEach((e) => (window.__long = Math.max(window.__long, e.duration)))).observe({ entryTypes: ["longtask"] }); });
    await page.getByRole("button", { name: /upload scan/i }).first().click();
    await page.locator("#scan-files").setInputFiles(file);
    const btn = page.getByRole("button", { name: /^Import |^Apply / });
    const dlg = page.locator("[role=dialog]:visible").last();
    /* wait until the file is read: an enabled button, or the card says why not */
    for (let i = 0; i < 1200; i++) {
      await page.waitForTimeout(250);
      if ((await btn.count()) && (await btn.isEnabled())) break;
      const t = flat(await dlg.innerText().catch(() => ""));
      if (/couldn.t|not recognised|skipped|no findings|unsupported|isn.t|empty|too large|0 findings/i.test(t) && !/Reading|Parsing/i.test(t)) break;
    }
    rec.parseMs = Date.now() - t0;
    const text = flat(await dlg.innerText());
    rec.said = text.slice(text.indexOf(file.split("/").pop().slice(0, 12)), text.indexOf(file.split("/").pop().slice(0, 12)) + 420) || text.slice(0, 420);
    if ((await btn.count()) && (await btn.isEnabled())) {
      rec.button = await btn.innerText();
      const t1 = Date.now();
      await btn.click();
      await page.locator("#scan-files").waitFor({ state: "detached", timeout: 420000 });
      await idle(page, 60000);
      rec.saveMs = Date.now() - t1;
      const st = await page.evaluate(async (w) => { const r = await fetch(`/api/stores/${w}/scans`, { credentials: "same-origin" }); const j = await r.json().catch(() => null); const d = j && j.data; return d ? { rows: d.data.length, batches: d.batches.length, hosts: new Set(d.data.map((x) => x.host)).size } : { rows: 0, status: r.status }; }, ws);
      Object.assign(rec, st);
      if (!st.rows) rec.summary = (await api(page, "GET", `/api/ws/${ws}/summary`)).text.slice(0, 200);
    } else rec.rows = null;
    rec.longMs = Math.round(await page.evaluate(() => window.__long || 0));
    const errs = s.errs.splice(0).filter((e) => !/40[49] /.test(e));
    if (errs.length) rec.errors = [...new Set(errs)].slice(0, 3);
    await api(page, "DELETE", "/api/workspaces/" + ws);
  } catch (e) {
    rec.crash = e.message.split("\n")[0].slice(0, 200);
    await fresh().catch(() => {});
  }
  rec.ms = Date.now() - t0;
  fs.appendFileSync(outFile, JSON.stringify(rec) + "\n");
}
await browser.close();
console.log("done", n);
