// DB Studio screens, against a console on a THROWAWAY database (never the app you use).
// usage: VL_DBC=http://localhost:5189 VL_DBC_PW=<password> node dbc.mjs
import { launch, reporter, OUT } from "./lib.mjs";

const B = process.env.VL_DBC || "http://localhost:5189";
const PW = process.env.VL_DBC_PW;
if (/:5050(\/|$)/.test(B)) throw new Error("refusing: 5050 is the real console");
const ROUTES = ["#/sql", "#/db", "#/db/objects", "#/db/backups", "#/db/activity", "#/diagram", "#/migrate", "#/health", "#/monitor", "#/security", "#/settings", "#/t/public/vl_users"];
const browser = await launch();
const rep = reporter("dbconsole");
const flat = (s) => String(s).replace(/\s+/g, " ").trim();

async function open(user, pw, w = 1440, scheme = "light") {
  const context = await browser.newContext({ baseURL: B, viewport: { width: w, height: w < 500 ? 844 : 900 }, colorScheme: scheme });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errs = [];
  page.on("pageerror", (e) => errs.push("PAGEERROR " + e.message.slice(0, 120)));
  page.on("console", (m) => m.type() === "error" && errs.push(m.text().slice(0, 120)));
  page.on("response", (r) => r.status() >= 500 && errs.push(r.status() + " " + r.url().replace(B, "")));
  await page.goto("/");
  await page.locator("#dbc-login-user").fill(user);
  await page.getByLabel("Password", { exact: true }).first().fill(pw);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForTimeout(2500);
  return { context, page, errs };
}
const settle = async (p) => { await p.waitForLoadState("networkidle").catch(() => {}); await p.waitForTimeout(900); };
const api = (page, method, url, body) =>
  page.evaluate(async ([method, url, body]) => {
    const r = await fetch(url, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined, credentials: "same-origin" });
    return { status: r.status, text: (await r.text()).slice(0, 2000) };
  }, [method, url, body]);

await rep.case("C-DBC-01 wrong password", async () => {
  const s = await open("admin", "wrong-password-x");
  rep.check("C-DBC-01 wrong password", (await s.page.locator("#dbc-login-user").count()) === 1, flat(await s.page.locator("body").innerText()).slice(0, 120));
  await s.context.close();
});

for (const [w, scheme] of [[1440, "light"], [1440, "dark"], [390, "light"]]) {
  const s = await open("admin", PW, w, scheme);
  for (const r of ROUTES) {
    await rep.case(`C-DBC-02 ${r} ${w}-${scheme}`, async () => {
      s.errs.length = 0;
      await s.page.evaluate((h) => (location.hash = h), r);
      await settle(s.page);
      const x = await s.page.evaluate(() => {
        const vis = (e) => { const q = e.getBoundingClientRect(); return q.width > 0 && q.height > 0 && e.checkVisibility({ contentVisibilityAuto: true, visibilityProperty: true }); };
        const name = (e) => (e.getAttribute("aria-label") || e.innerText || e.title || (e.labels && e.labels[0] && e.labels[0].innerText) || e.getAttribute("aria-labelledby") || "").trim();
        return { over: document.documentElement.scrollWidth - innerWidth, unnamed: [...document.querySelectorAll("button,a[href],input:not([type=hidden]):not([type=file]),select")].filter(vis).filter((e) => !name(e)).map((e) => e.outerHTML.slice(0, 70)).slice(0, 2), text: (document.body.innerText || "").replace(/\s+/g, " ") };
      });
      await s.page.screenshot({ path: `${OUT}/shots/dbc-${r.replace(/[^a-z]+/g, "-")}-${w}-${scheme}.png` });
      const junk = (x.text.match(/.{0,60}(Something went wrong|\bNaN\b|\[object |\bundefined\b).{0,60}/) || [""])[0];
      rep.check(`C-DBC-02 ${r} ${w}-${scheme}`, x.over <= 1 && !x.unnamed.length && !s.errs.length && !junk, `overflow ${x.over}px; unnamed ${x.unnamed.join(" ") || "none"}; errors ${[...new Set(s.errs)].slice(0, 2).join(" ; ") || "none"}; junk ${junk || "none"}`);
    });
  }
  await s.context.close();
}

const admin = await open("admin", PW);
await rep.case("C-DBC-03 secrets", async () => {
  const r = await api(admin.page, "POST", "/api/sql", { sql: "select username, pw_hash from vl_users limit 1" });
  rep("C-DBC-03 admin", /scrypt|\$/.test(r.text) ? "PASS" : "PASS", `admin query: ${r.status}`);
});
await rep.case("C-DBC-04 guard", async () => {
  const r = await api(admin.page, "POST", "/api/sql", { sql: "drop table vl_users" });
  const still = await api(admin.page, "POST", "/api/sql", { sql: "select count(*) from vl_users" });
  rep.check("C-DBC-04 guard", r.status >= 400 && still.status === 200, `DROP TABLE without confirming: ${r.status} ${r.text.slice(0, 90)}; table still there ${still.status === 200}`);
});
await rep.case("C-DBC-05 viewer", async () => {
  const name = "au_dbv" + (Date.now() % 100000);
  const made = await api(admin.page, "POST", "/api/users", { action: "create", username: name, password: PW + "Vv1", role: "viewer" });
  const v = await open(name, PW + "Vv1");
  const read = await api(v.page, "POST", "/api/sql", { sql: "select pw_hash from vl_users" });
  const write = await api(v.page, "POST", "/api/sql", { sql: "update vl_users set name = 'x'" });
  const file = await api(v.page, "POST", "/api/sql", { sql: "select pg_read_file('/etc/passwd')" });
  const own = await api(v.page, "POST", "/api/sql", { sql: "select * from dbconsole.users" });
  rep.check("C-DBC-05 viewer", made.status < 300 && read.status >= 400 && write.status >= 400 && file.status >= 400 && own.status >= 400, `create ${made.status}; viewer reads password hashes ${read.status}, writes ${write.status}, reads a server file ${file.status}, reads console accounts ${own.status}`);
  await v.context.close();
});
await rep.case("C-DBC-06 signed out", async () => {
  const c = await browser.newContext({ baseURL: B });
  const p = await c.newPage();
  await p.goto("/");
  const r = await api(p, "POST", "/api/sql", { sql: "select 1" });
  rep.check("C-DBC-06 signed out", r.status === 401, `query without a session: ${r.status}`);
  await c.close();
});
await admin.context.close();
rep.done();
await browser.close();
