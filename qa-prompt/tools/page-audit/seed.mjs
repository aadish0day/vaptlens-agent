// Creates the audit accounts and workspaces on a FRESH throwaway stack and imports the data.
// usage: node seed.mjs <dataDir> [extra scan files…]
//   dataDir: old-*.nessus, new-*.nessus, assets.csv, hostile.csv (pages/README.md, "Test data")
import fs from "node:fs";
import path from "node:path";
import { launch, session, api, idle, go, USERS, password, B } from "./lib.mjs";

const [dir, ...extra] = process.argv.slice(2);
const files = (re) => fs.readdirSync(dir).filter((f) => re.test(f)).map((f) => path.join(dir, f));
const browser = await launch();
const { context, page, errs } = await session(browser, { role: "none" });
const st = await api(page, "GET", "/api/auth/state");
if (!st.json || !st.json.setupNeeded) {
  const login = await api(page, "POST", "/api/auth/login", { username: USERS.admin, password: password() });
  if (login.status !== 200) throw new Error("this server already has users that the audit didn't create: refusing to seed " + B);
} else {
  const r = await api(page, "POST", "/api/auth/setup", { username: USERS.admin, name: "Audit Admin", password: password() });
  console.log("setup", r.status, r.text.slice(0, 120));
}
await context.close();

const a = await session(browser, { ws: "Default" });
console.log("idle", (await api(a.page, "PUT", "/api/settings", { idleMinutes: 720 })).status);
for (const [role, name] of [["admin2", "Administrator"], ["lead", "Remediation Lead"], ["auditor", "Security Auditor"]]) {
  const tmp = password() + "T";
  const made = await api(a.page, "POST", "/api/users", { username: USERS[role], name: "Audit " + role, role: name, password: tmp });
  console.log("user", role, made.status, made.status >= 400 ? made.text : "");
  /* first sign-in of a new account: change the temporary password */
  const c = await browser.newContext({ baseURL: B });
  const p = await c.newPage();
  await p.goto("/app/");
  await api(p, "POST", "/api/auth/login", { username: USERS[role], password: tmp });
  const ch = await api(p, "POST", "/api/auth/password", { current: tmp, next: password() });
  console.log("first password", role, ch.status);
  await c.close();
}
for (const ws of ["main", "empty", "hostile", "multi"]) console.log("workspace", ws, (await api(a.page, "POST", "/api/workspaces", { name: ws })).status);

async function upload(ws, list, label) {
  await a.page.evaluate((w) => localStorage.setItem("vaptlens.ws.current", w), ws);
  await a.context.addInitScript((w) => localStorage.setItem("vaptlens.ws.current", w), ws);
  await a.page.reload();
  await idle(a.page);
  await a.page.getByRole("button", { name: /upload scan/i }).first().click();
  await a.page.locator("#scan-files").setInputFiles(list);
  const btn = a.page.getByRole("button", { name: /^Import |^Apply / });
  await btn.waitFor({ timeout: 90000 });
  console.log(label, "dialog:", await btn.innerText());
  await btn.click();
  await a.page.locator("#scan-files").waitFor({ state: "detached", timeout: 120000 }).catch(() => console.log("upload dialog stayed open"));
  await idle(a.page);
  console.log(label, (await a.page.locator(".st-item").allInnerTexts()).join(" | ").replace(/\n/g, " ").slice(0, 200));
}

await upload("main", files(/^old-.*\.nessus$/), "main scan A");
await upload("main", files(/^new-.*\.nessus$/), "main scan B");
await go(a.page, "assets");
await a.page.locator('input[type=file][accept=".csv"]').first().setInputFiles(path.join(dir, "assets.csv"));
await idle(a.page);
console.log("assets:", (await a.page.locator(".vl-toast").allInnerTexts()).join(" / ").replace(/\n/g, " ").slice(0, 160));
await upload("hostile", files(/^hostile\.csv$/), "hostile");
if (extra.length) await upload("multi", extra, "multi");
console.log("errors", [...new Set(errs.concat(a.errs))].slice(0, 8));
await browser.close();
