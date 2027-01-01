// Upload, Data drawer, workspaces, backup, failures, two tabs, approvals, accounts and sign-in (pages/12-shell.md,
// C-PALL-14..20). Destructive, but only on workspaces and users it makes itself.
// usage: node shell.mjs <dataDir> <badDir> [block…]     run after seed.mjs; `signin` last (it uses up login attempts)
//   dataDir: the seed folder · badDir: truncated/empty/picture .nessus, shopping.csv, noreport.xml, big.nessus
import fs from "node:fs";
import path from "node:path";
import { launch, session, api, idle, go, reporter, download, login, B, USERS, password } from "./lib.mjs";

const [data, bad, ...only] = process.argv.slice(2);
const browser = await launch();
const eq2 = (rep, id, got, want, what) => rep.check(id, got === want, `${what}: answered ${got}, expected ${want}`);
const RUN = Date.now().toString(36).slice(-4); // a deleted workspace name can't be reused (its audit history is kept)
const d = (f) => path.join(data, f);
const b = (f) => path.join(bad, f);
const flat = (s) => String(s).replace(/\s+/g, " ").trim();
const main = async (page) => flat(await page.locator("main").innerText());
const toasts = async (page) => flat((await page.locator(".vl-toast").allInnerTexts()).join(" / "));
const stats = async (page) => flat((await page.locator(".st-item").allInnerTexts()).join(" | "));
const active = async (page) => +((await stats(page)).match(/ACTIVE\s*(\d+)/) || [])[1];
const scans = async (page) => +((await stats(page)).match(/SCANS\s*(\d+)/) || [])[1];
const dialog = (page) => page.locator("[role=dialog]:visible, [role=alertdialog]:visible").last();
const store = async (page, ws, name) => (await api(page, "GET", `/api/stores/${ws}/${name}`)).json;

async function makeWs(page, name) {
  const r = await api(page, "POST", "/api/workspaces", { name });
  return r.status;
}
/* a signed-in page on `ws` (created if missing) */
async function on(ws, opts = {}) {
  if (!["main", "Default", "empty"].includes(ws)) {
    const s = await session(browser, { ws: "empty" });
    await makeWs(s.page, ws);
    await s.context.close();
  }
  return session(browser, { ws, ...opts });
}
async function pick(page, files) {
  if (!(await page.locator("#scan-files").count())) await page.getByRole("button", { name: /upload scan/i }).first().click();
  await page.locator("#scan-files").setInputFiles(files);
  await page.waitForTimeout(2500);
  await idle(page);
}
async function importNow(page) {
  await page.getByRole("button", { name: /^Import |^Apply /  }).click();
  await page.locator("#scan-files").waitFor({ state: "detached", timeout: 180000 });
  await idle(page);
}
/* the upload dialog asks before dropping staged files: answer it */
async function closeDialogs(page) {
  for (let i = 0; i < 4 && (await dialog(page).count()); i++) {
    const discard = page.getByRole("button", { name: "Discard", exact: true });
    if (await discard.count()) await discard.click();
    else await page.keyboard.press("Escape");
    await page.waitForTimeout(500);
  }
}
/* the dialog that holds this button (a confirm opens on top of a drawer that is also a dialog) */
const confirmBox = (page, name) => page.locator("[role=dialog]:visible, [role=alertdialog]:visible").filter({ has: page.getByRole("button", { name, exact: true }) }).last();

const blocks = {};

blocks.upload = async (rep) => {
  const { page, errs } = await on("shell-up-" + RUN);
  for (const [id, file] of [["truncated", "truncated.nessus"], ["empty", "empty.nessus"], ["picture", "picture.nessus"], ["unrelated csv", "shopping.csv"], ["unrelated xml", "noreport.xml"]]) {
    await rep.case("C-PXT-02 " + id, async () => {
      await pick(page, [b(file)]);
      const t = flat(await dialog(page).innerText());
      const btn = page.getByRole("button", { name: /^Import |^Apply / });
      const canImport = (await btn.count()) > 0 && (await btn.isEnabled());
      const says = (t.match(/[^.]*(couldn.t|can.t|not recognised|not recognized|no findings|empty|skipped|unsupported|isn.t|invalid|damaged)[^.]*\./i) || [""])[0];
      rep.check("C-PXT-02 " + id, !canImport && !!says, `import button enabled: ${canImport}; says: ${says || t.slice(0, 250)}`);
      await closeDialogs(page);
    });
  }
  await rep.case("C-PXT-02 good+bad", async () => {
    await pick(page, [b("truncated.nessus"), d("new-lin.nessus")]);
    const t = flat(await dialog(page).innerText());
    await importNow(page);
    rep.check("C-PXT-02 good+bad", (await active(page)) > 0, `bad file named: ${/truncated/.test(t)}; after import: ${(await stats(page)).slice(0, 90)}`);
  });
  await rep.case("C-PXT-02 same file again", async () => {
    const before = await stats(page);
    await pick(page, [d("new-lin.nessus")]);
    const t = flat(await dialog(page).innerText());
    rep.check("C-PXT-02 same file again", /already imported/i.test(t), (t.match(/[^.]*already imported[^.]*/i) || [t.slice(0, 200)])[0]);
    await closeDialogs(page);
    await page.reload();
    await idle(page);
    rep.check("C-PXT-02 same file unchanged", (await stats(page)) === before, "numbers unchanged after cancelling");
  });
  await rep.case("C-PXT-02 same file twice", async () => {
    const n = await scans(page);
    const a0 = await active(page);
    fs.copyFileSync(d("old-top.nessus"), b("copy-of-old-top.nessus"));
    await pick(page, [d("old-top.nessus"), b("copy-of-old-top.nessus")]);
    const t = flat(await dialog(page).innerText());
    await importNow(page);
    rep.check("C-PXT-02 same file twice", (await scans(page)) === n + 1 && (await active(page)) - a0 <= 49, `the same content under two names in one go: scans ${n} → ${await scans(page)}, active ${a0} → ${await active(page)} (the file holds 49); dialog said: ${(t.match(/[^.]*(already|duplicate|same)[^.]*/i) || ["nothing"])[0]}`);
  });
  await rep.case("C-PXT-02 large", async () => {
    await page.evaluate(() => {
      window.__long = 0;
      new PerformanceObserver((l) => l.getEntries().forEach((e) => (window.__long = Math.max(window.__long, e.duration)))).observe({ entryTypes: ["longtask"] });
    });
    const t0 = Date.now();
    await pick(page, [b("big.nessus")]);
    await page.getByRole("button", { name: /^Import |^Apply / }).waitFor({ timeout: 150000 });
    const parsed = Date.now() - t0;
    const t1 = Date.now();
    await importNow(page);
    const saved = Date.now() - t1;
    const long = Math.round(await page.evaluate(() => window.__long));
    const shown = await active(page);
    await page.reload();
    await idle(page, 90000);
    rep.check("C-PXT-02 large", shown > 1000 && (await active(page)) === shown, `18,800 items: read ${parsed} ms, saved ${saved} ms, longest freeze ${long} ms; active ${shown}, after reload ${await active(page)}`);
    rep("C-PXT-02 large freeze", long > 2000 ? "GAP" : "PASS", `page did not respond for ${long} ms at the longest`);
  });
  if (errs.length) rep("C-PALL-01 upload", "FAIL", [...new Set(errs)].slice(0, 4).join(" ; "));
  await page.context().close();
};

blocks.delete = async (rep) => {
  const { page } = await on("shell-del-" + RUN);
  await pick(page, [d("old-cyb.nessus"), d("old-lin.nessus")]);
  await importNow(page);
  await pick(page, [d("new-cyb.nessus"), d("new-lin.nessus")]);
  await importNow(page);
  const before = await stats(page);
  const scanRows = () => page.getByRole("button", { name: /^Delete scan|^Delete /i }).filter({ visible: true });
  await rep.case("C-PXT-03", async () => {
    await page.locator('[aria-label="Data"]').click();
    await page.waitForTimeout(800);
    const labels = await dialog(page).locator('button[aria-label^="Delete "]').evaluateAll((e) => e.map((x) => x.getAttribute("aria-label")));
    await dialog(page).locator('button[aria-label^="Delete "]').first().click();
    await page.waitForTimeout(600);
    const asks = flat(await confirmBox(page, "Delete scan").innerText());
    rep.check("C-PXT-03 asks", /delete/i.test(asks) && /\d/.test(asks), asks.slice(0, 260));
    await page.getByRole("button", { name: "Delete scan", exact: true }).click();
    await page.waitForTimeout(1500);
    await closeDialogs(page);
    await idle(page);
    const after = await stats(page);
    const undo = page.locator(".vl-toast").getByRole("button", { name: /undo/i });
    const hasUndo = (await undo.count()) > 0;
    if (hasUndo) await undo.first().click();
    await page.waitForTimeout(2500);
    await idle(page);
    await page.reload();
    await idle(page);
    rep.check("C-PXT-03 undo", hasUndo && (await stats(page)) === before, `${labels.length} scans; before ${before.slice(0, 80)} · deleted ${after.slice(0, 80)} · after Undo+reload ${(await stats(page)).slice(0, 80)}`);
  });
  await page.context().close();
};

blocks.workspaces = async (rep) => {
  const { page } = await session(browser, { ws: "main" });
  for (const [id, name, ok] of [["blank", "   ", false], ["duplicate", "main", false], ["200 chars", "x".repeat(200), false], ["html", "<b>bold</b>", null], ["slash", "a/b", null]]) {
    await rep.case("C-PXT-04 " + id, async () => {
      const r = await api(page, "POST", "/api/workspaces", { name });
      const made = r.status < 300;
      rep.check("C-PXT-04 " + id, ok === null ? r.status < 500 : made === ok, `${r.status} ${r.text.slice(0, 90)}`);
    });
  }
  await rep.case("C-PXT-04 delete", async () => {
    await makeWs(page, "shell-gone-" + RUN);
    await page.locator('[aria-label="Data"]').click();
    await dialog(page).getByRole("tab", { name: /workspaces/i }).or(dialog(page).getByText("Workspaces", { exact: true })).first().click();
    await page.waitForTimeout(1200);
    await page.getByRole("button", { name: "Delete workspace shell-gone-" + RUN }).click();
    await page.waitForTimeout(600);
    const dlg = confirmBox(page, "Delete workspace");
    const t = flat(await dlg.innerText());
    const confirm = dlg.getByRole("button", { name: "Delete workspace", exact: true });
    const lockedFirst = !(await confirm.isEnabled());
    await dlg.locator("input").fill("shell-gone-" + RUN);
    await confirm.click();
    await page.waitForTimeout(1500);
    const list = (await api(page, "GET", "/api/workspaces")).text;
    rep.check("C-PXT-04 delete", lockedFirst && !list.includes("shell-gone-" + RUN), `button disabled until the name is typed: ${lockedFirst}; gone: ${!list.includes("shell-gone-" + RUN)}; says: ${t.slice(0, 180)}`);
    await closeDialogs(page);
  });
  await rep.case("C-PXT-04 isolated", async () => {
    const e = await session(browser, { ws: "empty" });
    rep.check("C-PXT-04 isolated", !(await active(e.page)), "the empty workspace shows nothing from main: " + (await stats(e.page)).slice(0, 80));
    await e.context.close();
  });
  await page.context().close();
};

/* raw POST of a backup file's text to a workspace's restore route */
const restore = (page, ws, text) =>
  page.evaluate(async ([url, body]) => {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body, credentials: "same-origin" });
    return { status: r.status, text: (await r.text()).slice(0, 300) };
  }, [`/api/workspaces/${ws}/import`, text]);
const backupText = (page, ws) => page.evaluate(async (u) => (await fetch(u, { credentials: "same-origin" })).text(), `/api/workspaces/${ws}/export`);
/* a fresh workspace holding a copy of main */
async function cloneMain(name) {
  const s = await session(browser, { ws: "main" });
  const text = await backupText(s.page, "main");
  await makeWs(s.page, name);
  const r = await restore(s.page, name, text);
  await s.context.close();
  if (r.status >= 300) throw new Error("clone failed: " + r.status + " " + r.text);
}
const STORES = ["scans", "assets", "remediation", "goals", "policy", "vex", "aliases", "rules", "library", "campaigns", "report"];
const snapshot = async (page, ws) => {
  const o = {};
  for (const n of STORES) o[n] = JSON.stringify((await store(page, ws, n))?.data ?? null);
  return o;
};

blocks.backup = async (rep) => {
  const { page } = await session(browser, { ws: "main" });
  /* decisions to carry over */
  const keys = (await api(page, "GET", "/api/ws/main/findings?limit=3")).json.rows.map((r) => r.key);
  const gov = (await store(page, "main", "remediation")) || {};
  const put = await api(page, "PUT", "/api/stores/main/remediation", { data: { ...(gov.data || {}), [keys[0]]: { status: "In Progress", ticket: "SHELL-1" }, [keys[1]]: { ticket: "SHELL-2" } }, version: gov.version || 0 });
  const goals = (await store(page, "main", "goals")) || {};
  await api(page, "PUT", "/api/stores/main/goals", { data: [{ id: "g1", name: "Shell goal", metric: "critical", target: 0, deadline: "2027-03-31" }], version: goals.version || 0 });
  await page.reload();
  await idle(page);
  const src = await snapshot(page, "main");
  const srcStats = await stats(page);
  let file = "";
  await rep.case("C-PXT-05 export", async () => {
    await page.locator('[aria-label="Data"]').click();
    await dialog(page).getByRole("tab", { name: /^backup/i }).or(dialog(page).getByText("Backup", { exact: true })).first().click();
    await page.waitForTimeout(800);
    const dl = await download(page, () => page.getByRole("button", { name: /export workspace/i }).click(), "backup.json");
    file = dl.file;
    const t = fs.readFileSync(file, "utf8");
    rep.check("C-PXT-05 export", put.status < 300 && /SHELL-1/.test(t) && !/pw_hash/.test(t), `${dl.size} bytes, ${t.trim().split("\n").length} lines; holds the decisions ${/SHELL-1/.test(t)}; holds passwords ${/pw_hash/.test(t)}`);
    await closeDialogs(page);
  });
  const target = "shell-res-" + RUN;
  await makeWs(page, target);
  const r = await on(target);
  await rep.case("C-PXT-05 restore", async () => {
    await r.page.locator('[aria-label="Data"]').click();
    await dialog(r.page).getByRole("tab", { name: /^backup/i }).or(dialog(r.page).getByText("Backup", { exact: true })).first().click();
    await r.page.waitForTimeout(800);
    await dialog(r.page).locator('input[type=file][accept=".json"]').setInputFiles(file);
    await r.page.waitForTimeout(1500);
    const box = r.page.locator("[role=dialog]:visible, [role=alertdialog]:visible").filter({ hasText: /Replaces this workspace/ }).last();
    const says = flat(await box.innerText());
    const go1 = box.getByRole("button", { name: /replace everything/i });
    const lockedFirst = !(await go1.isEnabled());
    await box.locator("input:not([type=file])").fill(target);
    await go1.click();
    await r.page.waitForTimeout(4000);
    await r.page.reload();
    await idle(r.page);
    const now = await snapshot(r.page, target);
    const differ = STORES.filter((n) => now[n] !== src[n]);
    const st = await stats(r.page);
    rep.check("C-PXT-05 restore", lockedFirst && !differ.length && st === srcStats, `button locked until the name is typed ${lockedFirst}; stores that differ from the source: ${differ.join(",") || "none"}; numbers equal ${st === srcStats} (${st.slice(0, 80)}); asked: ${says.slice(0, 120)}`);
  });
  const good = file ? fs.readFileSync(file, "utf8") : await backupText(page, "main");
  const lines = good.trim().split("\n");
  const before = await snapshot(r.page, target);
  const unchanged = async () => JSON.stringify(await snapshot(r.page, target)) === JSON.stringify(before);
  for (const [id, text] of [
    ["cut short", good.slice(0, Math.floor(good.length / 2))],
    ["a line removed", [lines[0], ...lines.slice(2)].join("\n") + "\n"],
    ["not a backup", '{"hello":"world"}\n'],
  ]) {
    await rep.case("C-PXT-05 " + id, async () => {
      const x = await restore(r.page, target, text);
      rep.check("C-PXT-05 " + id, x.status >= 400 && x.status < 500 && (await unchanged()), `${x.status} ${x.text.slice(0, 160)}; workspace unchanged ${await unchanged()}`);
    });
  }
  await rep.case("C-PXT-05 edited value", async () => {
    const edited = good.replace(/"sev":"critical"/, '"sev":"info"');
    const x = await restore(r.page, target, edited);
    rep("C-PXT-05 edited value", edited === good ? "NT" : x.status >= 400 ? "PASS" : "GAP", `one severity changed by hand from critical to info: restore answered ${x.status} (the file has a line count, no checksum)`);
    if (x.status < 300) await restore(r.page, target, good);
  });
  await rep.case("C-PXT-05 smaller backup", async () => {
    const e = await backupText(r.page, "empty");
    const held = JSON.stringify(await snapshot(r.page, target));
    const x = await restore(r.page, target, e);
    rep.check("C-PXT-05 smaller backup", x.status === 409 && JSON.stringify(await snapshot(r.page, target)) === held, `restoring an empty workspace over a full one: ${x.status} ${x.text.slice(0, 140)}`);
  });
  await rep.case("C-PXT-05 safety copy", async () => {
    const x = (await api(r.page, "GET", `/api/workspaces/${target}/safety`)).json;
    rep.check("C-PXT-05 safety copy", Array.isArray(x) && x.length > 0, `${Array.isArray(x) ? x.length : 0} safety copies listed after restores`);
  });
  await r.context.close();
  await page.context().close();
};

/* the Remediation Board: move buttons and what column a card is in */
const forward = (page) => page.locator("main button[aria-label^='Move '][aria-label$='In Progress']");
const cardButtons = (page, card) => page.locator("main button[aria-label^='Move ']").evaluateAll((e, c) => e.map((x) => x.getAttribute("aria-label")).filter((l) => l.startsWith(c + " to ")).map((l) => l.slice(c.length + 4)).sort().join("+"), card);
async function board(page) {
  const all = page.getByRole("button", { name: /^Show all/ });
  while (await all.count()) await all.first().click(), await page.waitForTimeout(400);
  await idle(page);
}
const cardOf = async (btn) => (await btn.getAttribute("aria-label")).replace(/ to In Progress$/, "");
const chip = async (page) => flat(await page.locator(".st-local").innerText());

blocks.offline = async (rep) => {
  const ws = "shell-off-" + RUN;
  await cloneMain(ws);
  const s = await session(browser, { ws, hash: "remediation" });
  const { page, context } = s;
  await board(page);
  await rep.case("C-PALL-19", async () => {
    const b1 = forward(page).first();
    const card = await cardOf(b1);
    await context.setOffline(true);
    await b1.click();
    await page.waitForTimeout(2500);
    const shown = await chip(page), said = await toasts(page);
    rep.check("C-PALL-19 told", /unreachable|retrying|offline|not saved/i.test(shown + said), `status chip "${shown}"; message: ${said.slice(0, 120) || "none"}`);
    const warns = await page.evaluate(() => { const e = new Event("beforeunload", { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; });
    rep.check("C-PALL-19 leave warning", warns, "closing the tab with an unsaved change asks first: " + warns);
    await context.setOffline(false);
    for (let i = 0; i < 40 && !/^SAVED/.test(await chip(page)); i++) await page.waitForTimeout(1000);
    const after = await chip(page);
    await page.reload();
    await idle(page);
    await board(page);
    const col = await cardButtons(page, card);
    rep.check("C-PALL-19 kept", /In Review/.test(col), `back online the chip says "${after}"; after reload the card moves to: ${col}`);
  });
  await rep.case("C-PALL-19 session ended", async () => {
    /* signed out elsewhere while a change is waiting to be saved: it must not vanish silently */
    const card = await cardOf(forward(page).first());
    await context.setOffline(true);
    await forward(page).first().click();
    await page.waitForTimeout(1500);
    await context.clearCookies();
    await context.setOffline(false);
    await page.waitForTimeout(8000);
    const t = flat(await page.locator("body").innerText());
    rep.check("C-PALL-19 session ended", /sign|password|not saved|couldn.t save/i.test(t), `session gone before the save: screen says: ${(t.match(/[^.]*(signed out|not saved|sign in)[^.]*/i) || [t.slice(0, 160)])[0].slice(0, 200)}`);
    await login(page, USERS.admin);
    await context.storageState({ path: "qa-report/run-4/state/admin.json" });
    await page.goto("/app/#remediation");
    await idle(page);
    await board(page);
    const col = await cardButtons(page, card);
    rep("C-PALL-19 after sign-in", /In Review/.test(col) ? "PASS" : "GAP", `the change made just before the session ended: ${/In Review/.test(col) ? "saved after signing in again" : "gone after signing in again"}`);
  });
  await context.close();
};

blocks.slow = async (rep) => {
  const ws = "shell-slow-" + RUN;
  await cloneMain(ws);
  const s = await session(browser, { ws, hash: "dashboard" });
  const { page } = s;
  const full = await stats(page);
  const delay = async (route) => { await new Promise((r) => setTimeout(r, 2500)); await route.continue().catch(() => {}); };
  await rep.case("C-PALL-17 loading", async () => {
    await page.route("**/api/**", delay);
    await page.reload();
    await page.waitForTimeout(1500);
    const early = flat(await page.locator("body").innerText());
    const wrong = /ACTIVE 0\b|No scans|Upload your first|no data yet/i.test(early);
    const busy = await page.locator('[role=status]:visible, [aria-busy=true]:visible, [class*=spinner]:visible, [class*=skeleton]:visible, progress:visible').count();
    await page.screenshot({ path: "qa-report/run-4/shots/slow-load.png" });
    rep("C-PALL-17 loading", wrong ? "FAIL" : early || busy ? "PASS" : "GAP", `while the server is slow: text "${early.slice(0, 100) || "(none)"}", loading indicators ${busy}`);
    await page.unroute("**/api/**");
    await page.reload();
    await idle(page);
  });
  await rep.case("C-PALL-17 double import", async () => {
    const n = await scans(page);
    /* a file the workspace doesn't have yet: one seeded report under another host name */
    fs.writeFileSync(b("other-host.nessus"), fs.readFileSync(d("new-lin.nessus"), "utf8").replace(/<ReportHost name="[^"]*"/g, '<ReportHost name="10.99.0.1"').replace(/name="host-ip">/g, 'name="host-ip-old">'));
    await pick(page, [b("other-host.nessus")]);
    await page.route("**/api/**", delay);
    const btn = page.getByRole("button", { name: /^Import |^Apply / });
    await btn.click();
    await btn.click({ timeout: 1500 }).catch(() => {});
    await btn.click({ timeout: 1500, force: true }).catch(() => {});
    await page.locator("#scan-files").waitFor({ state: "detached", timeout: 60000 });
    await page.waitForTimeout(8000);
    await page.unroute("**/api/**");
    await page.reload();
    await idle(page);
    rep.check("C-PALL-17 double import", (await scans(page)) === n + 1, `Import clicked three times on a slow server: scans ${n} → ${await scans(page)}`);
  });
  await rep.case("C-PALL-17 double move", async () => {
    await go(page, "remediation");
    await board(page);
    const card = await cardOf(forward(page).first());
    await page.route("**/api/**", delay);
    await forward(page).first().dblclick();
    await page.waitForTimeout(9000);
    await page.unroute("**/api/**");
    await page.reload();
    await idle(page);
    await board(page);
    const col = await cardButtons(page, card);
    rep.check("C-PALL-17 double move", col === "In Review+To Do", `double-click on "move to In Progress": the card is one step on: ${col}`);
  });
  await s.context.close();
};

blocks.error = async (rep) => {
  const ws = "shell-err-" + RUN;
  await cloneMain(ws);
  const s = await session(browser, { ws, hash: "remediation" });
  const { page } = s;
  await board(page);
  const fail = (route) => route.fulfill({ status: 500, contentType: "application/json", body: '{"error":"Test failure"}' });
  await rep.case("C-PALL-18 save", async () => {
    const card = await cardOf(forward(page).first());
    await page.route("**/api/stores/**", (route) => (route.request().method() === "PUT" ? fail(route) : route.continue()));
    await forward(page).first().click();
    await page.waitForTimeout(3000);
    const c = await chip(page), t = await toasts(page);
    rep.check("C-PALL-18 save told", !/^SAVED$/.test(c), `server answers 500 to the save: chip "${c}"; message: ${t.slice(0, 140) || "none"}`);
    await page.unroute("**/api/stores/**");
    for (let i = 0; i < 40 && !/^SAVED/.test(await chip(page)); i++) await page.waitForTimeout(1000);
    await page.reload();
    await idle(page);
    await board(page);
    const col = await cardButtons(page, card);
    rep.check("C-PALL-18 save kept", /In Review/.test(col), `once the server recovers, after reload the card is: ${col}`);
  });
  for (const [id, pattern] of [["load stores", "**/api/stores/**"], ["load sign-in", "**/api/auth/state"]]) {
    await rep.case("C-PALL-18 " + id, async () => {
      await page.route(pattern, fail);
      await page.reload();
      await page.waitForTimeout(5000);
      const t = flat(await page.locator("body").innerText());
      const retry = await page.getByRole("button", { name: /retry|try again|reload/i }).count();
      rep.check("C-PALL-18 " + id, t.length > 20 && retry > 0 && !/ACTIVE 0\b|Upload your first/i.test(t), `500 on ${pattern}: "${t.slice(0, 150) || "(blank page)"}"; retry button ${retry > 0}`);
      await page.unroute(pattern);
    });
  }
  await s.context.close();
};

blocks.twotabs = async (rep) => {
  const ws = "shell-two-" + RUN;
  await cloneMain(ws);
  const A = await session(browser, { ws, hash: "remediation" });
  const Bb = await session(browser, { ws, role: "lead", hash: "remediation" });
  await board(A.page);
  await board(Bb.page);
  const reload = async (p) => { await p.reload(); await idle(p); await board(p); };
  await rep.case("C-PALL-20 different cards", async () => {
    const x = await cardOf(forward(A.page).nth(0)), y = await cardOf(forward(Bb.page).nth(1));
    await forward(A.page).nth(0).click();
    await A.page.waitForTimeout(2000);
    await Bb.page.locator(`main button[aria-label="${y.replace(/"/g, '\\"')} to In Progress"]`).click();
    await Bb.page.waitForTimeout(3000);
    const said = (await toasts(Bb.page)) || "";
    await reload(A.page);
    const cx = await cardButtons(A.page, x), cy = await cardButtons(A.page, y);
    rep.check("C-PALL-20 different cards", /In Review/.test(cx) && /In Review/.test(cy), `admin moved one card, lead (stale screen) another: after reload first ${cx}, second ${cy}; lead was told: ${said.slice(0, 100) || "nothing needed"}`);
  });
  await rep.case("C-PALL-20 same card", async () => {
    await reload(Bb.page);
    const z = await cardOf(forward(A.page).first());
    const btn = (p, to) => p.locator(`main button[aria-label="${z.replace(/"/g, '\\"')} to ${to}"]`);
    await btn(A.page, "In Progress").click();
    await A.page.waitForTimeout(1500);
    await btn(A.page, "In Review").click();
    await A.page.waitForTimeout(2500);
    await btn(Bb.page, "In Progress").click(); // lead still sees it in To Do
    await Bb.page.waitForTimeout(4000);
    const said = await toasts(Bb.page);
    const bodyB = flat(await Bb.page.locator("main").innerText());
    await reload(A.page);
    const cz = await cardButtons(A.page, z);
    const kept = !/In Review/.test(cz) && /In Progress/.test(cz); // from In Review the buttons go back to In Progress
    const told = /someone else|changed|conflict|newer|reload|updated/i.test(said + (bodyB.match(/[^.]*(someone else|conflict|changed elsewhere)[^.]*/i) || [""])[0]);
    rep.check("C-PALL-20 same card", kept || told, `admin moved it to In Review, lead's stale screen then moved it to In Progress: card now offers ${cz}; lead told: ${said.slice(0, 160) || "nothing"}`);
  });
  await A.context.close();
  await Bb.context.close();
};

const putGov = async (page, ws, key, entry) => {
  const cur = (await store(page, ws, "remediation")) || {};
  const data = { ...(cur.data || {}) };
  if (entry) data[key] = entry;
  else delete data[key];
  return api(page, "PUT", `/api/stores/${ws}/remediation`, { data, version: cur.version || 0 });
};

/* separation of duties, sent straight to the server (what the screen hides is not a rule) */
blocks.approvals = async (rep) => {
  const ws = "shell-ok-" + RUN;
  await cloneMain(ws);
  const A = await session(browser, { ws });
  const L = await session(browser, { ws, role: "lead" });
  const rows = (await api(A.page, "GET", `/api/ws/${ws}/findings?limit=200`)).json.rows;
  const [k1, k2, k3] = rows.filter((r) => r.severity === "medium" || r.sev === "medium").map((r) => r.key);
  const request = (me) => ({ state: "requested", requestedState: "accepted", requestedBy: me, reason: "shell test", requestedUntil: "2027-03-31", requestedAt: new Date().toISOString() });
  const approved = (by, from) => ({ ...from, state: "accepted", requestedState: null, requestedUntil: null, until: "2027-03-31", approvedBy: by, approvedAt: new Date().toISOString() });
  const status = async (who, key, entry) => (await putGov(who.page, ws, key, entry)).status;
  await rep.case("C-PXT-06 request", async () => eq2(rep, "C-PXT-06 request", await status(L, k1, request("au_lead")), 200, "lead asks to accept a risk"));
  await rep.case("C-PXT-06 lead approves own", async () => eq2(rep, "C-PXT-06 lead approves own", await status(L, k1, approved("au_lead", request("au_lead"))), 403, "lead approves their own request"));
  await rep.case("C-PXT-06 lead fakes approver", async () => eq2(rep, "C-PXT-06 lead fakes approver", await status(L, k1, approved("au_admin", request("au_lead"))), 403, "lead writes an approval under the admin's name"));
  await rep.case("C-PXT-06 lead accepts directly", async () => eq2(rep, "C-PXT-06 lead accepts directly", await status(L, k2, approved("au_admin", { reason: "x" })), 403, "lead writes 'accepted' with no request"));
  await rep.case("C-PXT-06 lead in another name", async () => eq2(rep, "C-PXT-06 lead in another name", await status(L, k2, request("au_admin")), 403, "lead files a request in the admin's name"));
  await rep.case("C-PXT-06 inbox", async () => {
    await A.page.reload(); await idle(A.page);
    const label = await A.page.locator('button[aria-label^="Inbox"]').getAttribute("aria-label");
    await A.page.locator('button[aria-label^="Inbox"]').click(); await A.page.waitForTimeout(800);
    const t = flat(await A.page.locator("body").innerText());
    rep.check("C-PXT-06 inbox", /au_lead|shell test/i.test(t) && /approve/i.test(t), `button says "${label}"; the list shows the request and an Approve button`);
    await closeDialogs(A.page);
  });
  await rep.case("C-PXT-06 admin approves", async () => eq2(rep, "C-PXT-06 admin approves", await status(A, k1, approved("au_admin", request("au_lead"))), 200, "admin approves the lead's request"));
  await rep.case("C-PXT-06 admin approves own", async () => {
    await putGov(A.page, ws, k3, request("au_admin"));
    eq2(rep, "C-PXT-06 admin approves own", await status(A, k3, approved("au_admin", request("au_admin"))), 403, "admin approves their own request");
    await A.page.reload(); await idle(A.page);
    await A.page.locator('button[aria-label^="Inbox"]').click(); await A.page.waitForTimeout(800);
    const t = flat(await A.page.locator("body").innerText());
    rep("C-PXT-06 own request looks so", /another administrator|your request|yours|separation/i.test(t) ? "PASS" : "GAP", `inbox text about their own request: ${(t.match(/[^.]*(another administrator|your own|yours|separation)[^.]*/i) || ["nothing says it can't be approved by them"])[0].slice(0, 160)}`);
    await closeDialogs(A.page);
  });
  await rep.case("C-PXT-06 lead revokes", async () => eq2(rep, "C-PXT-06 lead revokes", await status(L, k1, null), 403, "lead deletes an approved exception"));
  await rep.case("C-PXT-10 decisions logged", async () => {
    const log = (await api(A.page, "GET", `/api/audit/${ws}`)).json;
    const list = Array.isArray(log) ? log : log.entries || log.rows || [];
    const acts = [...new Set(list.map((x) => x.action))];
    rep.check("C-PXT-10 decisions logged", acts.some((x) => /APPROVE/.test(x)) && acts.some((x) => /REQUEST/.test(x)), "actions in the log: " + acts.join(", "));
  });
  await rep.case("C-PXT-10 chain", async () => {
    const v = await api(A.page, "GET", `/api/audit/${ws}/verify`);
    rep.check("C-PXT-10 chain", v.status === 200 && v.json && v.json.ok !== false && !v.json.broken, v.text.slice(0, 160));
  });
  await A.context.close();
  await L.context.close();
};

blocks.misc = async (rep) => {
  const { page, errs } = await session(browser, { ws: "main", hash: "dashboard" });
  await rep.case("C-PXT-01 number keys", async () => {
    const got = [];
    for (const k of ["2", "3", "4", "5", "6", "7", "8", "9", "0", "1"]) {
      await page.locator("body").press(k);
      await page.waitForTimeout(300);
      got.push(await page.evaluate(() => location.hash.slice(1)));
    }
    rep.check("C-PXT-01 number keys", new Set(got).size === 10, got.join(","));
    await go(page, "dashboard");
    const box = page.getByRole("searchbox").first();
    await box.fill("");
    await box.press("5");
    rep.check("C-PXT-01 typing", (await page.evaluate(() => location.hash)) !== "#attack" && (await box.inputValue()) === "5", "a digit typed in the search box stays there and doesn't change page");
    await box.fill("");
  });
  await rep.case("C-PXT-07 palette", async () => {
    await page.locator("main h1").first().click();
    await page.keyboard.press("Control+k");
    await page.waitForTimeout(600);
    const items = await dialog(page).locator('[role=option], [role=menuitem], li button').allInnerTexts();
    await page.getByRole("combobox", { name: /search commands/i }).or(page.getByRole("textbox", { name: /search commands/i })).first().fill("network");
    await page.keyboard.press("Enter");
    await page.waitForTimeout(800);
    rep.check("C-PXT-07 palette", items.length > 8 && (await page.evaluate(() => location.hash)) === "#network", `${items.length} commands; "network"+Enter opens ${await page.evaluate(() => location.hash)}`);
  });
  await rep.case("C-PXT-07 help", async () => {
    await page.locator("main h1").first().click();
    await page.keyboard.press("?");
    await page.waitForTimeout(600);
    const t = (await dialog(page).count()) ? flat(await dialog(page).innerText()) : "";
    rep.check("C-PXT-07 help", /shortcut/i.test(t), t.slice(0, 160) || "no dialog");
    await closeDialogs(page);
  });
  await rep.case("C-PXT-11 assistant", async () => {
    const st = await api(page, "GET", "/api/assistant/status");
    const ask = await page.getByRole("button", { name: /ask vaptlens/i }).count();
    const answers = st.json && (st.json.available || st.json.enabled);
    let note = `server says ${st.text.slice(0, 90)}; Ask button shown ${ask > 0}`;
    if (ask) {
      await page.getByRole("button", { name: /ask vaptlens/i }).click();
      await page.waitForTimeout(800);
      note += "; panel: " + flat(await dialog(page).innerText()).slice(0, 140);
      await closeDialogs(page);
    }
    rep.check("C-PXT-11 assistant", !ask || !!answers || /offline|not available|no provider|without/i.test(note), note);
  });
  await rep.case("C-PXT-12 unknown address", async () => {
    await page.goto("/app/#nope");
    await idle(page);
    const t = flat(await page.locator("main").innerText());
    rep.check("C-PXT-12 unknown address", t.length > 40, `#nope shows: ${t.slice(0, 120)} (hash now ${await page.evaluate(() => location.hash)})`);
    await page.goto("/nothing-here");
    await page.waitForTimeout(1200);
    const n = flat(await page.locator("body").innerText());
    rep("C-PXT-12 unknown path", /not found|404/i.test(n) && (await page.locator("a").count()) > 0 ? "PASS" : "GAP", `/nothing-here: "${n.slice(0, 100)}"; links ${await page.locator("a").count()}`);
  });
  await rep.case("C-PALL-16 back", async () => {
    await page.goto("/app/#dashboard");
    await idle(page);
    await go(page, "sla");
    await go(page, "network");
    await page.goBack();
    await idle(page);
    const one = await page.evaluate(() => location.hash);
    await page.reload();
    await idle(page);
    rep.check("C-PALL-16 back", one === "#sla" && (await page.evaluate(() => location.hash)) === "#sla", `Back from Network → ${one}; reload keeps ${await page.evaluate(() => location.hash)}`);
  });
  await rep.case("C-PXT-13 first run", async () => {
    const e = await session(browser, { ws: "empty", hash: "dashboard" });
    const t = flat(await e.page.locator("main").innerText());
    const up = await e.page.getByRole("button", { name: /upload/i }).count();
    rep.check("C-PXT-13 first run", up > 0 && /upload|import/i.test(t), `empty workspace: ${t.slice(0, 140)}; upload buttons ${up}`);
    await e.context.close();
  });
  if (errs.filter((x) => !/404/.test(x)).length) rep("C-PALL-01 shell", "FAIL", [...new Set(errs)].slice(0, 4).join(" ; "));
  await page.context().close();
};

blocks.keyboard = async (rep) => {
  const { page } = await session(browser, { ws: "main", hash: "dashboard" });
  for (const view of ["dashboard", "assets", "sla", "metrics", "attack", "priority", "remediation", "network", "retest", "report", "governance"]) {
    await rep.case("C-PALL-14 " + view, async () => {
      await go(page, view);
      await page.evaluate(() => { document.activeElement && document.activeElement.blur(); scrollTo(0, 0); });
      const bad = new Set(), seen = new Set();
      let stuck = 0, last = "";
      for (let i = 0; i < 90; i++) {
        await page.keyboard.press("Tab");
        const x = await page.evaluate(() => {
          const a = document.activeElement;
          if (!a || a === document.body) return null;
          const ring = (e) => { const s = getComputedStyle(e); return (s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0) || s.boxShadow !== "none"; };
          const r = a.getBoundingClientRect();
          const id = a.tagName + "|" + (a.getAttribute("aria-label") || a.innerText || a.className || "").toString().trim().slice(0, 40) + "|" + Math.round(r.x) + "," + Math.round(r.top + scrollY);
          const thick = a.tagName === "g" && [...a.querySelectorAll("*")].some((c) => parseFloat(getComputedStyle(c).strokeWidth) >= 2 && getComputedStyle(c).stroke !== "none"); // SVG groups draw their ring on a child
          return { id, ring: thick || ring(a) || ring(a.parentElement) || !!(a.labels && a.labels[0] && ring(a.labels[0])) || (a.parentElement.parentElement && ring(a.parentElement.parentElement)), gone: r.width === 0 || r.height === 0 || getComputedStyle(a).visibility === "hidden" };
        });
        if (!x) continue;
        stuck = x.id === last ? stuck + 1 : 0;
        last = x.id;
        seen.add(x.id);
        if (!x.ring || x.gone) bad.add((x.gone ? "hidden: " : "no focus ring: ") + x.id.split("|").slice(0, 2).join(" "));
        if (stuck > 2) break;
      }
      rep.check("C-PALL-14 " + view, stuck <= 2 && !bad.size && seen.size > 10, `${seen.size} stops in 90 Tabs, trapped ${stuck > 2}; ${bad.size} with no visible focus: ${[...bad].slice(0, 4).join(" ; ") || "none"}`);
    });
  }
  await page.context().close();
};

blocks.dialogs = async (rep) => {
  const { page } = await session(browser, { ws: "main", hash: "dashboard" });
  const openers = [
    ["Data", () => page.locator('[aria-label="Data"]')],
    ["Inbox", () => page.locator('button[aria-label^="Inbox"]')],
    ["Upload", () => page.getByRole("button", { name: /upload scan/i }).first()],
    ["Keyboard shortcuts", () => page.getByRole("button", { name: "Keyboard shortcuts" })],
    ["Account", () => page.getByRole("button", { name: /^Account:/ })],
    ["Command palette", null],
  ];
  for (const [name, loc] of openers) {
    await rep.case("C-PALL-15 " + name, async () => {
      await go(page, "dashboard");
      const layer = "[role=dialog], [role=alertdialog], [role=menu]";
      if (loc) { await loc().focus(); await page.keyboard.press("Enter"); }
      else { await page.locator("main h1").first().click(); await page.keyboard.press("Control+k"); }
      await page.waitForTimeout(900);
      const open = await page.locator(layer).filter({ visible: true }).count();
      const inside = () => page.evaluate((l) => !!(document.activeElement && document.activeElement.closest(l)), layer);
      const moved = await inside();
      const isMenu = name === "Account"; // a small non-modal pop-up: Tab may leave it, Esc must still return focus
      let escaped = 0;
      if (!isMenu) for (let i = 0; i < 30; i++) { await page.keyboard.press("Tab"); if (!(await inside())) escaped++; }
      await page.keyboard.press("Escape");
      await page.waitForTimeout(700);
      const closed = (await page.locator(layer).filter({ visible: true }).count()) === 0;
      const back = loc ? await loc().evaluate((e) => e === document.activeElement || e.contains(document.activeElement)) : true;
      rep.check("C-PALL-15 " + name, open > 0 && moved && !escaped && closed && back, `opens ${open > 0}; focus moves in ${moved}; Tab left it ${escaped} times; Esc closes ${closed}; focus back on the button ${back}`);
    });
  }
  await page.context().close();
};

blocks.users = async (rep) => {
  const A = await session(browser, { ws: "main" });
  const P = password(), TMP = P + "T";
  const u = "au_tmp_" + RUN;
  const create = (body) => api(A.page, "POST", "/api/users", { name: "tmp", role: "Remediation Lead", ...body });
  await rep.case("C-PXT-08 weak password", async () => eq2(rep, "C-PXT-08 weak password", (await create({ username: u, password: "password" })).status, 400, "a weak password"));
  await rep.case("C-PXT-08 bad username", async () => eq2(rep, "C-PXT-08 bad username", (await create({ username: "a b<c", password: TMP })).status, 400, "a username with spaces and <"));
  const made = await create({ username: u, password: TMP });
  await rep.case("C-PXT-08 duplicate", async () => eq2(rep, "C-PXT-08 duplicate", (await create({ username: u, password: TMP })).status, 409, "the same username again"));
  const list = async () => { const j = (await api(A.page, "GET", "/api/users")).json; return Array.isArray(j) ? j : j.users; };
  const id = (await list()).find((x) => x.username === u)?.id;
  const c = await browser.newContext({ baseURL: B });
  const p = await c.newPage();
  await p.goto("/app/");
  await api(p, "POST", "/api/auth/login", { username: u, password: TMP });
  await rep.case("C-PXT-08 temp password", async () => eq2(rep, "C-PXT-08 temp password", (await api(p, "GET", "/api/stores/main")).status, 403, "data with a temporary password, before changing it"));
  await api(p, "POST", "/api/auth/password", { current: TMP, next: P });
  await rep.case("C-PXT-08 after change", async () => eq2(rep, "C-PXT-08 after change", (await api(p, "GET", "/api/stores/main")).status, 200, "data after changing it"));
  await rep.case("C-PXT-08 role change live", async () => {
    await api(A.page, "PATCH", "/api/users/" + id, { role: "Security Auditor" });
    const r = await api(p, "PUT", "/api/stores/main/library", { data: [], version: 0 });
    rep.check("C-PXT-08 role change live", r.status === 401 || r.status === 403, `made Auditor while signed in, then saves: ${r.status}`);
  });
  await rep.case("C-PXT-08 disable", async () => {
    await api(A.page, "PATCH", "/api/users/" + id, { disabled: true });
    const r = await api(p, "GET", "/api/stores/main");
    const again = await api(p, "POST", "/api/auth/login", { username: u, password: P });
    rep.check("C-PXT-08 disable", r.status === 401 && again.status >= 400, `their open session: ${r.status}; signing in again: ${again.status} ${again.text.slice(0, 60)}`);
  });
  await rep.case("C-PXT-08 delete self", async () => {
    const me = (await list()).find((x) => x.username === "au_admin").id;
    eq2(rep, "C-PXT-08 delete self", (await api(A.page, "DELETE", "/api/users/" + me)).status, 409, "deleting your own account");
  });
  await rep.case("C-PXT-08 last admin", async () => {
    const all = await list();
    const me = all.find((x) => x.username === "au_admin").id;
    const others = all.filter((x) => x.role === "Administrator" && x.username !== "au_admin" && !x.disabled);
    for (const o of others) await api(A.page, "PATCH", "/api/users/" + o.id, { role: "Remediation Lead" });
    const r = await api(A.page, "PATCH", "/api/users/" + me, { role: "Remediation Lead" });
    const r2 = await api(A.page, "PATCH", "/api/users/" + me, { disabled: true });
    for (const o of others) await api(A.page, "PATCH", "/api/users/" + o.id, { role: "Administrator" });
    rep.check("C-PXT-08 last admin", r.status === 409 && r2.status === 409, `only administrator demotes themselves: ${r.status}; disables themselves: ${r2.status}`);
  });
  await rep.case("C-PXT-08 delete", async () => eq2(rep, "C-PXT-08 delete", (await api(A.page, "DELETE", "/api/users/" + id)).status, 200, "deleting the test user"));
  await c.close();
  await A.context.close();
};

/* last: locks accounts and uses up the per-address attempt limit */
blocks.signin = async (rep) => {
  const A = await session(browser, { ws: "main" });
  const P = password(), u = "au_lock_" + RUN;
  await api(A.page, "POST", "/api/users", { name: "lock", role: "Remediation Lead", username: u, password: P + "T" });
  const c = await browser.newContext({ baseURL: B });
  const p = await c.newPage();
  const attempt = async (name, pw) => { await p.goto("/app/"); await p.getByLabel(/username/i).fill(name); await p.getByLabel(/^password/i).first().fill(pw); await p.keyboard.press("Enter"); await p.waitForTimeout(1500); return flat(await p.locator("body").innerText()); };
  const msg = (t) => (t.match(/(Wrong username[^.]*\.|Too many[^.]*\.[^.]*\.)/) || [t.slice(-120)])[0];
  await rep.case("C-PXT-09 wrong password", async () => {
    const x = msg(await attempt(u, "nope-nope-nope")), y = msg(await attempt("nobody_" + RUN, "nope-nope-nope"));
    rep.check("C-PXT-09 wrong password", x === y && /wrong/i.test(x), `real account: "${x}" · unknown name: "${y}"`);
  });
  await rep.case("C-PXT-09 lockout", async () => {
    for (let i = 0; i < 4; i++) await attempt(u, "nope-nope-nope");
    const t = msg(await attempt(u, P + "T"));
    rep.check("C-PXT-09 lockout", /too many/i.test(t), `after 5 wrong passwords the right one gets: "${t}"`);
  });
  await rep.case("C-PXT-09 sign out and Back", async () => {
    const s = await session(browser, { ws: "main", role: "auditor", hash: "dashboard" });
    await s.page.getByRole("button", { name: /^Account:/ }).click();
    await s.page.waitForTimeout(600);
    await s.page.getByRole("button", { name: /sign out/i }).or(s.page.getByRole("menuitem", { name: /sign out/i })).first().click();
    await s.page.waitForTimeout(2000);
    await s.page.goBack().catch(() => {});
    await s.page.waitForTimeout(2000);
    const t = flat(await s.page.locator("body").innerText());
    const r = await api(s.page, "GET", "/api/stores/main").catch(() => ({ status: "no page" }));
    rep.check("C-PXT-09 sign out and Back", !/CRITICAL \d|ACTIVE \d/.test(t) && r.status !== 200, `after sign-out + Back: "${t.slice(0, 90)}"; data request ${r.status}`);
    await s.context.close();
    fs.rmSync("qa-report/run-4/state/auditor.json", { force: true });
  });
  await rep.case("C-PXT-09 idle", async () => {
    await api(A.page, "PUT", "/api/settings", { idleMinutes: 5 });
    const s = await session(browser, { ws: "main", role: "lead", hash: "dashboard" });
    await s.page.clock.install();
    await s.page.reload();
    await idle(s.page);
    await s.page.clock.fastForward("03:30");
    await s.page.waitForTimeout(800);
    const warned = /signed out in about/i.test(await toasts(s.page));
    await s.page.clock.fastForward("02:00");
    await s.page.waitForTimeout(2500);
    const t = flat(await s.page.locator("body").innerText());
    rep.check("C-PXT-09 idle", warned && /idle|sign in/i.test(t) && !/ACTIVE \d/.test(t), `warned before: ${warned}; after 5½ idle minutes (browser clock moved on): "${(t.match(/[^.]*idle[^.]*/i) || [t.slice(0, 80)])[0].slice(0, 100)}"`);
    await s.context.close();
    await api(A.page, "PUT", "/api/settings", { idleMinutes: 720 });
    fs.rmSync("qa-report/run-4/state/lead.json", { force: true });
  });
  await rep.case("C-PXT-09 rate limit", async () => {
    let at = 0, status = 0;
    for (let i = 1; i <= 60 && !at; i++) { status = (await api(p, "POST", "/api/auth/login", { username: "x" + i + RUN, password: "nope" })).status; if (status === 429) at = i; }
    rep.check("C-PXT-09 rate limit", at > 0, at ? `blocked with 429 after ${at} more attempts from one address` : `60 attempts, never blocked (last ${status})`);
  });
  await c.close();
  await A.context.close();
};

for (const [name, fn] of Object.entries(blocks)) {
  if (only.length && !only.includes(name)) continue;
  const rep = reporter("shell-" + name);
  try { await fn(rep); } catch (e) { rep("block " + name, "NT", "script error: " + e.message.split("\n")[0].slice(0, 250)); }
  rep.done();
}
await browser.close();
