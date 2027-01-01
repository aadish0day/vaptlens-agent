// Shared helpers for the page audit (qa-prompt/pages/README.md). Runs only against a throwaway stack.
// env: VL_URL (default http://localhost:5188) · VL_OUT (default qa-report/run-4) · VL_PLAYWRIGHT (path to playwright's index.mjs)
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../..");
export const B = process.env.VL_URL || "http://localhost:5188";
// 8080 and 5050 are the owner's running app with real data (CLAUDE.md: never test there)
if (/:(8080|5050)(\/|$)/.test(B)) throw new Error("refusing to audit the live app at " + B + ": start a throwaway stack");
export const OUT = path.resolve(ROOT, process.env.VL_OUT || "qa-report/run-4");
for (const d of ["state", "shots", "results"]) fs.mkdirSync(path.join(OUT, d), { recursive: true, mode: 0o700 });
const PW_PATH = process.env.VL_PLAYWRIGHT || path.join(ROOT, "qa-report/run-3/harness/node_modules/playwright/index.mjs");
export const { chromium } = await import(PW_PATH);

export const PAGES = ["dashboard", "assets", "sla", "metrics", "attack", "priority", "remediation", "network", "retest", "report", "governance"];
export const USERS = { admin: "au_admin", admin2: "au_admin2", lead: "au_lead", auditor: "au_auditor" };

export function password() {
  const f = path.join(OUT, "state/pw");
  if (!fs.existsSync(f)) fs.writeFileSync(f, "Au" + crypto.randomBytes(9).toString("base64url") + "9a!", { mode: 0o600 });
  return fs.readFileSync(f, "utf8");
}

// Chrome moves itself into its own systemd scope over D-Bus and escapes a memory cap: point the bus at nothing.
export const launch = () =>
  chromium.launch({ env: { ...process.env, DBUS_SESSION_BUS_ADDRESS: "unix:path=/nonexistent", DBUS_SYSTEM_BUS_ADDRESS: "unix:path=/nonexistent" } });

/* one signed-in page. role: admin|admin2|lead|auditor|none. big: force the large-data (server) mode on any workspace */
export async function session(browser, { role = "admin", ws = "main", w = 1440, h = 900, scheme = "light", big = false, hash = "" } = {}) {
  const state = path.join(OUT, "state", role + ".json");
  const context = await browser.newContext({
    baseURL: B, viewport: { width: w, height: h }, colorScheme: scheme, acceptDownloads: true,
    ...(role !== "none" && fs.existsSync(state) ? { storageState: state } : {}),
  });
  await context.addInitScript({ path: path.join(ROOT, "qa-prompt/toolkit.js") });
  await context.addInitScript(
    ([ws, big]) => {
      try {
        localStorage.setItem("vaptlens.ws.current", ws);
        if (big) localStorage.setItem("vaptlens.bigRows", "1");
        else localStorage.removeItem("vaptlens.bigRows");
      } catch {}
      window.__xss = 0;
    },
    [ws, big],
  );
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errs = [];
  page.on("pageerror", (e) => errs.push("PAGEERROR " + e.message.slice(0, 200)));
  page.on("console", (m) => m.type() === "error" && errs.push("console " + m.text().slice(0, 200)));
  page.on("response", (r) => r.status() >= 400 && r.url().includes("/api/") && errs.push(r.status() + " " + r.request().method() + " " + r.url().replace(B, "")));
  page.on("dialog", (d) => (errs.push("NATIVE DIALOG " + d.message().slice(0, 100)), d.dismiss()));
  await page.goto("/app/" + (hash ? "#" + hash : ""));
  if (role !== "none") {
    await page.locator('input[type=password], [aria-label="Data"], button:has-text("Upload scan")').first().waitFor({ timeout: 20000 });
    if (await page.locator("input[type=password]").count()) {
      await login(page, USERS[role]);
      await context.storageState({ path: state });
      fs.chmodSync(state, 0o600);
      if (hash) await page.goto("/app/#" + hash);
    }
  }
  await idle(page);
  return { context, page, errs };
}

export async function login(page, username) {
  await page.getByLabel(/username/i).fill(username);
  await page.getByLabel(/^password/i).first().fill(password());
  await page.keyboard.press("Enter");
  await page.locator('[aria-label="Data"], button:has-text("Upload scan")').first().waitFor({ timeout: 20000 });
}

/* wait until the screen has stopped loading: no in-flight app requests and the DOM text holds still */
export async function idle(page, max = 30000) {
  const end = Date.now() + max;
  await page.waitForLoadState("networkidle", { timeout: max }).catch(() => {});
  let last = "";
  while (Date.now() < end) {
    const t = await page.evaluate(() => (document.querySelector("main") || document.body).innerText).catch(() => "");
    if (t === last && !/Loading…|Building…|Preparing…|Updating…/.test(t.slice(0, 800))) return;
    last = t;
    await page.waitForTimeout(400);
  }
}

export async function go(page, view) {
  await page.evaluate((v) => (location.hash = v), view);
  await idle(page);
}

export const api = (page, method, url, body) =>
  page.evaluate(
    async ([method, url, body]) => {
      const r = await fetch(url, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined, credentials: "same-origin" });
      const t = await r.text();
      let json = null;
      try { json = JSON.parse(t); } catch {}
      return { status: r.status, json, text: t.slice(0, 400) };
    },
    [method, url, body],
  );

/* result rows: printed and appended to results/<name>.md. status: PASS | FAIL | GAP | NT */
export function reporter(name) {
  const file = path.join(OUT, "results", name + ".md");
  fs.writeFileSync(file, `# ${name} — ${new Date().toISOString()}\n\n| ID | Result | Evidence |\n|---|---|---|\n`);
  const counts = {};
  const rep = (id, status, evidence = "") => {
    counts[status] = (counts[status] || 0) + 1;
    const line = `| ${id} | ${status} | ${String(evidence).replace(/\s+/g, " ").replace(/\|/g, "\\|").slice(0, 600)} |`;
    fs.appendFileSync(file, line + "\n");
    console.log(line.slice(0, 330));
  };
  rep.check = (id, ok, evidence) => rep(id, ok ? "PASS" : "FAIL", evidence);
  /* run one case; a thrown error is recorded, never swallowed, and the next case still runs */
  rep.case = async (id, fn) => {
    try { await fn(); } catch (e) { rep(id, "NT", "script error: " + e.message.split("\n")[0].slice(0, 200)); }
  };
  rep.done = () => console.log("== " + name, JSON.stringify(counts));
  return rep;
}

/* minimal CSV reader for the app's own exports (quoted fields, CRLF, BOM) */
export function parseCsv(text) {
  const rows = [];
  let row = [], cell = "", q = false;
  const t = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (q) { if (c === '"') { if (t[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && t[i + 1] === "\n") i++; row.push(cell); rows.push(row); row = []; cell = ""; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const [head, ...rest] = rows;
  return rest.filter((r) => r.length > 1).map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ""])));
}

export async function download(page, click, name) {
  const wait = page.waitForEvent("download", { timeout: 60000 });
  await click();
  const d = await wait;
  const file = path.join(OUT, "shots", name || d.suggestedFilename());
  await d.saveAs(file);
  return { file, suggested: d.suggestedFilename(), size: fs.statSync(file).size };
}
