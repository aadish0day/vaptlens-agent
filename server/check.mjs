/* node server/check.mjs — API self-check. SQLite in a temp dir by default; set DATABASE_URL to run it against Postgres
   (use a throwaway database: the check creates users and workspaces). */
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

if (!process.env.DATABASE_URL) {
  delete process.env.POSTGRES_URL;
  delete process.env.POSTGRES_HOST;
  process.env.DB_PATH = join(
    mkdtempSync(join(tmpdir(), "vl-test-")),
    "test.db",
  );
}
/* no Postgres config and no SQLite opt-in: the server must refuse to start and must not create a database file */
{
  const { spawnSync } = await import("node:child_process");
  const { readdirSync } = await import("node:fs");
  const cwd = mkdtempSync(join(tmpdir(), "vl-nodb-"));
  const env = Object.assign({}, process.env);
  for (const k of ["DATABASE_URL", "POSTGRES_URL", "POSTGRES_HOST", "DB_PATH", "VL_DEV_SQLITE"]) delete env[k];
  const r = spawnSync(process.execPath, [new URL("./server.mjs", import.meta.url).pathname], { cwd, env, encoding: "utf8", timeout: 15000 });
  assert.equal(r.status, 1, "server without a database exits 1");
  assert.match(r.stderr, /PostgreSQL is required/);
  assert.match(r.stderr, /VL_DEV_SQLITE=1/);
  assert.deepEqual(readdirSync(cwd), [], "no database file created");
}
process.env.VL_QUIET = "1";
process.env.VL_TEST = "1";
/* no live calls to FIRST/NVD/CISA from the test suite (C-REL-02); a test that needs a feed passes a data: URL */
process.env.VL_OFFLINE = process.env.VL_OFFLINE ?? "1";
const { handler, verifyAuditChain, q, intel } = await import("./server.mjs");
const { calculateCvss3BaseScore, parseCsv } = await import("./intel.mjs");
const srv = createServer(handler);
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + srv.address().port;

/* a tiny cookie-jar client per user */
function client() {
  let cookie = "";
  return async function api(path, o = {}) {
    const headers = Object.assign(
      { "Content-Type": "application/json" },
      cookie ? { Cookie: cookie } : {},
      o.headers || {},
    );
    const res = await fetch(base + path, {
      method: o.method || "GET",
      headers,
      body:
        o.body === undefined
          ? undefined
          : typeof o.body === "string"
            ? o.body
            : JSON.stringify(o.body),
    });
    const sc = res.headers.get("set-cookie");
    const m = sc && /vl_sid=([^;]*)/.exec(sc);
    if (m) cookie = m[1] ? "vl_sid=" + m[1] : "";
    let data = null;
    try {
      data = await res.json();
    } catch (e) {}
    return { status: res.status, data };
  };
}
const step = (s) => console.log("-> " + s);
const PW = "Correct-Horse-9";

step("health checks the database");
assert.equal((await fetch(base + "/api/health")).status, 200);

step("B-02: an over-limit body is answered 413 (not a reset socket, which nginx turns into 502)");
{
  const big = JSON.stringify({ username: "x", password: "y".repeat(17 * 1024) });
  const r = await fetch(base + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: big });
  assert.equal(r.status, 413);
}

step("fresh install needs setup; nothing else is reachable");
const admin = client();
assert.deepEqual((await admin("/api/auth/state")).data, { setupNeeded: true });
assert.equal((await admin("/api/workspaces")).status, 401);
assert.equal(
  (
    await admin("/api/auth/setup", {
      method: "POST",
      body: { username: "root", password: "short" },
    })
  ).status,
  400,
);

step("setup creates the admin, a session and the Default workspace");
const s = await admin("/api/auth/setup", {
  method: "POST",
  body: { username: "Root", name: "Root User", password: PW },
});
assert.equal(s.status, 200);
assert.equal(s.data.user.role, "Administrator");
assert.equal(s.data.user.username, "root");
assert.equal(
  (
    await client()("/api/auth/setup", {
      method: "POST",
      body: { username: "evil", password: PW },
    })
  ).status,
  409,
  "setup only once",
);
assert.deepEqual(
  (await admin("/api/workspaces")).data.map((w) => w.name),
  ["Default"],
);

step("host allowlist and cross-site guard");
const rebound = await new Promise((r) =>
  request(
    base + "/api/health",
    { headers: { Host: "attacker.example:8080" } },
    (res) => r(res.statusCode),
  ).end(),
);
assert.equal(rebound, 421, "DNS-rebinding host refused");
assert.equal(
  (
    await admin("/api/workspaces", {
      headers: { "Sec-Fetch-Site": "cross-site" },
    })
  ).status,
  403,
);
assert.equal(
  (
    await admin("/api/workspaces", {
      method: "POST",
      body: "{}",
      headers: { "Content-Type": "text/plain" },
    })
  ).status,
  415,
);

step("users: add a lead and an auditor with temporary passwords");
const addLead = await admin("/api/users", {
  method: "POST",
  body: {
    username: "lead",
    name: "Lea",
    role: "Remediation Lead",
    password: PW + "x",
  },
});
assert.equal(addLead.status, 201);
assert.equal(addLead.data.mustChange, true);
const addAud = await admin("/api/users", {
  method: "POST",
  body: { username: "aud", role: "Security Auditor", password: PW + "y" },
});
assert.equal(addAud.status, 201);
assert.equal(
  (
    await admin("/api/users", {
      method: "POST",
      body: { username: "lead", role: "Security Auditor", password: PW },
    })
  ).status,
  409,
);

{
  /* BUG-P03-04: control and bidi characters are stripped from display names */
  const odd = await admin("/api/users", {
    method: "POST",
    body: { username: "oddname", name: "Ev\u0007il\u202Egnp.exe", role: "Security Auditor", password: PW + "z" },
  });
  assert.equal(odd.status, 201);
  assert.equal(odd.data.user ? odd.data.user.name : odd.data.name, "Evilgnp.exe");
  /* B-19: a passphrase in a non-Latin script is fine (cased scripts need both cases; caseless ones count) */
  for (const [i, pw] of ["Пароль очень длинная фраза 9", "長いパスフレーズです安全な123"].entries()) {
    const r = await admin("/api/users", {
      method: "POST",
      body: { username: "intl" + i, role: "Security Auditor", password: pw },
    });
    assert.equal(r.status, 201, pw + " → " + r.status + " " + JSON.stringify(r.data));
  }
  /* B-08: an unknown name locks after as many tries as a real one, so 423 doesn't reveal which names exist */
  {
    const g = client();
    const codes = [];
    for (let i = 0; i < 5; i++)
      codes.push((await g("/api/auth/login", { method: "POST", body: { username: "ghost_b08", password: "nope" } })).status);
    assert.deepEqual(codes, [401, 401, 401, 401, 423]);
  }
  /* BUG-P08-02: a value nested thousands deep is a bad request, not a server error */
  /* built as text: JSON.stringify of an object this deep overflows the stack on Node 22, in the test itself */
  const deep = '{"a":'.repeat(5000) + "{}" + "}".repeat(5000);
  const dr = await admin("/api/workspaces/Default/import", { method: "POST", body: '{"stores":{"notes":' + deep + "}}" });
  assert.ok(dr.status < 500, "deep import gave " + dr.status);
}

step("login: wrong password, must-change gate, change password");
const lead = client();
assert.equal(
  (
    await lead("/api/auth/login", {
      method: "POST",
      body: { username: "lead", password: "nope" },
    })
  ).status,
  401,
);
const li = await lead("/api/auth/login", {
  method: "POST",
  body: { username: "lead", password: PW + "x" },
});
assert.equal(li.status, 200);
assert.equal(li.data.mustChange, true);
assert.equal(li.data.hadFails, 1);
assert.equal(
  (await lead("/api/workspaces")).status,
  403,
  "temporary password must be changed first",
);
assert.equal(
  (
    await lead("/api/auth/password", {
      method: "POST",
      body: { current: PW + "x", next: "Remediate-Now-22" },
    })
  ).status,
  200,
);
assert.equal((await lead("/api/workspaces")).status, 200);

step("lockout after 5 failures");
const brute = client();
for (let i = 0; i < 4; i++)
  assert.equal(
    (
      await brute("/api/auth/login", {
        method: "POST",
        body: { username: "aud", password: "bad" },
      })
    ).status,
    401,
  );
assert.equal(
  (
    await brute("/api/auth/login", {
      method: "POST",
      body: { username: "aud", password: "bad" },
    })
  ).status,
  423,
);
assert.equal(
  (
    await brute("/api/auth/login", {
      method: "POST",
      body: { username: "aud", password: PW + "y" },
    })
  ).status,
  423,
  "locked even with the right password",
);
const unlocked = await admin("/api/users/" + addAud.data.id, {
  method: "PATCH",
  body: { unlock: true, resetPassword: true },
});
assert.equal(unlocked.status, 200);
const auditor = client();
assert.equal(
  (
    await auditor("/api/auth/login", {
      method: "POST",
      body: { username: "aud", password: unlocked.data.tempPassword },
    })
  ).status,
  200,
);
assert.equal(
  (
    await auditor("/api/auth/password", {
      method: "POST",
      body: { current: unlocked.data.tempPassword, next: "Read-Only-View-33" },
    })
  ).status,
  200,
);

step("stores: versions, conflicts and the store allowlist");
const put = (api, name, data, version) =>
  api("/api/stores/Default/" + name, {
    method: "PUT",
    body: { data, version },
  });
assert.equal((await put(admin, "scans", { data: [1] }, 0)).data.version, 1);
assert.equal((await put(admin, "scans", { data: [1, 2] }, 1)).data.version, 2);
const stale = await put(lead, "scans", { data: ["stale"] }, 1);
assert.equal(stale.status, 409, "a stale write is refused");
assert.deepEqual(stale.data.data, { data: [1, 2] });
assert.equal(stale.data.version, 2);
assert.equal(
  (await put(lead, "scans", { data: [1, 2, 3] }, 2)).data.version,
  3,
);
assert.equal(
  (await put(admin, "scans", { data: [] }, 0)).status,
  409,
  "create-only when version is 0",
);
assert.equal((await put(admin, "nonsense", {}, 0)).status, 404);
assert.equal((await put(admin, "scans", {}, "1")).status, 400);
/* B-03: out-of-range versions are a 400, not a 500 */
assert.equal((await put(admin, "scans", {}, 2147483648)).status, 400);
assert.equal((await put(admin, "scans", {}, 1e20)).status, 400);
const all = (await lead("/api/stores/Default")).data;
assert.deepEqual(all.scans, { data: { data: [1, 2, 3] }, version: 3 });
assert.equal((await admin("/api/stores/Nope")).status, 404);

step("roles: auditor is read-only, lead can't touch policy or users");
assert.equal((await put(auditor, "remediation", {}, 0)).status, 403);
assert.equal(
  (
    await auditor("/api/evidence/Default/k1", {
      method: "PUT",
      body: { data: [], version: 0 },
    })
  ).status,
  403,
);
assert.equal(
  (await auditor("/api/workspaces", { method: "POST", body: { name: "X" } }))
    .status,
  403,
);
assert.equal((await put(lead, "policy", { sod: false }, 0)).status, 403);
assert.equal((await put(admin, "policy", { sod: true }, 0)).status, 200);
assert.equal((await lead("/api/users")).status, 403);
assert.equal(
  (
    await lead("/api/users/" + addAud.data.id, {
      method: "PATCH",
      body: { role: "Administrator" },
    })
  ).status,
  403,
);
assert.equal(
  (await lead("/api/workspaces/Default", { method: "DELETE" })).status,
  403,
);
assert.equal(
  (await auditor("/api/stores/Default")).status,
  200,
  "auditor can read",
);

step("prefs are per user, any role, and private");
assert.equal(
  (
    await put(
      auditor,
      "prefs",
      { aud: { cols: ["risk"] }, root: { cols: ["hacked"] } },
      0,
    )
  ).status,
  200,
);
assert.equal(
  (await put(admin, "prefs", { root: { cols: ["mine"] } }, 0)).status,
  200,
);
assert.deepEqual((await auditor("/api/stores/Default")).data.prefs.data, {
  aud: { cols: ["risk"] },
});
assert.deepEqual((await admin("/api/stores/Default")).data.prefs.data, {
  root: { cols: ["mine"] },
});
/* BUG-P03-08: prefs need a valid version, and an edit for a row that's gone (workspace recreated) is refused */
assert.equal((await put(admin, "prefs", { root: {} }, -1)).status, 400);
assert.equal((await put(lead, "prefs", { lead: { cols: [] } }, 7)).status, 409);

step("evidence: list keys, versioned writes");
assert.deepEqual((await lead("/api/evidence/Default/a%7C1")).data, {
  data: [],
  version: 0,
});
const samplePng =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

/* rejecting SVG and blob: URLs */
assert.equal(
  (
    await lead("/api/evidence/Default/a%7C1", {
      method: "PUT",
      body: {
        data: [
          {
            name: "evil.svg",
            url: "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
          },
        ],
        version: 0,
      },
    })
  ).status,
  400,
  "rejects SVG data URLs",
);
assert.equal(
  (
    await lead("/api/evidence/Default/a%7C1", {
      method: "PUT",
      body: {
        data: [{ name: "blob.png", url: "blob:http://localhost/1234" }],
        version: 0,
      },
    })
  ).status,
  400,
  "rejects blob: URLs",
);
assert.equal(
  (
    await lead("/api/evidence/Default/a%7C1", {
      method: "PUT",
      body: {
        data: [{ name: "../../etc/passwd", url: samplePng }],
        version: 0,
      },
    })
  ).status,
  400,
  "rejects path traversal in name",
);

/* valid evidence upload */
assert.equal(
  (
    await lead("/api/evidence/Default/a%7C1", {
      method: "PUT",
      body: {
        data: [{ id: "ev1", name: "proof.png", url: samplePng }],
        version: 0,
      },
    })
  ).data.version,
  1,
);
assert.equal(
  (
    await admin("/api/evidence/Default/a%7C1", {
      method: "PUT",
      body: { data: [], version: 0 },
    })
  ).status,
  409,
);
assert.deepEqual((await admin("/api/evidence/Default")).data, ["a|1"]);

step("audit: server stamps the user, chain verifies, nobody can rewrite it");
const a1 = await lead("/api/audit/Default", {
  method: "POST",
  body: { action: "ACCEPT_RISK", detail: "accepted X", ref: "a|1" },
});
assert.equal(a1.status, 201);
assert.equal(a1.data.user, "lead");
assert.equal(a1.data.role, "Remediation Lead");
assert.equal(
  (
    await auditor("/api/audit/Default", {
      method: "POST",
      body: { action: "EXPORT", detail: "pdf" },
    })
  ).status,
  201,
);
assert.equal(
  (
    await lead("/api/audit/Default", {
      method: "POST",
      body: { action: "bad action!" },
    })
  ).status,
  400,
);
/* N-27: server-written actions can't be posted by any client role */
for (const [who, action] of [[lead, "APPROVAL_DECIDED"], [lead, "RESTORE"], [lead, "TRIAGE_RUN"], [lead, "STORE_SAVE"], [admin, "APPROVAL_DECIDED"]])
  assert.equal(
    (await who("/api/audit/Default", { method: "POST", body: { action } })).status,
    403,
    action + " is the server's to write",
  );
const log1 = (await auditor("/api/audit/Default")).data;
assert.equal(log1.entries[0].action, "EXPORT");
assert.equal(log1.entries[0].user, "aud");
assert.deepEqual((await admin("/api/audit/Default/verify")).data.ok, true);
assert.equal(
  (await lead("/api/audit/_system")).status,
  403,
  "system log is admin-only",
);
const sys = (await admin("/api/audit/_system")).data.entries.map(
  (e) => e.action,
);
assert.ok(
  sys.includes("LOGIN_FAILED") &&
    sys.includes("USER_ADD") &&
    sys.includes("SETUP"),
);
await q(
  "UPDATE vl_audit SET detail = 'edited' WHERE workspace = 'Default' AND seq = 2",
);
assert.equal(
  (await verifyAuditChain("Default")).ok,
  false,
  "tampering in the DB is detected",
);

step("workspaces: create, backup, restore, delete keeps audit");
assert.equal(
  (
    await lead("/api/workspaces", {
      method: "POST",
      body: { name: "Client A" },
    })
  ).status,
  201,
);
assert.equal(
  (
    await lead("/api/workspaces", {
      method: "POST",
      body: { name: "Client A" },
    })
  ).status,
  409,
);
assert.equal(
  (await lead("/api/workspaces", { method: "POST", body: { name: "../x" } }))
    .status,
  400,
);
assert.equal(
  (await lead("/api/workspaces", { method: "POST", body: { name: "_system" } }))
    .status,
  400,
);
const bk = await admin("/api/workspaces/Default/export");
assert.equal(bk.status, 200);
assert.deepEqual(bk.data.evidence, {
  "a|1": [{ id: "ev1", name: "proof.png", url: samplePng }],
});
assert.equal(bk.data.stores.prefs, undefined, "prefs stay out of backups");
assert.equal((await lead("/api/workspaces/Default/export")).status, 403);
const rs = await admin("/api/workspaces/Client%20A/import", {
  method: "POST",
  body: bk.data,
});
assert.deepEqual(rs.data, { ok: true, stores: 2, evidence: 1 });
assert.deepEqual((await lead("/api/stores/Client%20A")).data.scans.data, {
  data: [1, 2, 3],
});
assert.equal(
  (await admin("/api/scans", { method: "POST", body: { workspace: "Client A", scanner: "Nessus", findings: [{ title: "Old finding", host: "HOST-0001", severity: "high", cvss: 7.5 }] } })).status,
  201,
);
assert.equal(
  (await admin("/api/workspaces/Client%20A", { method: "DELETE" })).status,
  200,
);
/* BUG-P03-06: the delete leaves nothing behind but the audit chain, in every table that has a workspace column */
{
  const cols = process.env.DATABASE_URL
    ? await q("SELECT table_name AS t FROM information_schema.columns WHERE column_name = 'workspace' AND table_name LIKE 'vl\\_%'")
    : await q("SELECT m.name AS t FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table' AND c.name = 'workspace' AND m.name LIKE 'vl\\_%' ESCAPE '\\'");
  const tables = cols.map((r) => r.t).filter((t) => t !== "vl_audit");
  assert.ok(tables.includes("vl_scans") && tables.includes("vl_approvals"), "found the workspace tables: " + tables);
  for (const t of tables)
    assert.equal(Number((await q(`SELECT COUNT(*) AS n FROM ${t} WHERE workspace = 'Client A'`))[0].n), 0, t + " kept rows of a deleted workspace");
}
assert.equal((await lead("/api/stores/Client%20A")).status, 404);
assert.ok(
  (await admin("/api/audit/Client%20A/verify")).status === 404,
  "deleted workspace is gone from the API",
);
assert.ok(
  (
    await q("SELECT COUNT(*) AS n FROM vl_audit WHERE workspace = 'Client A'")
  )[0].n > 0,
  "but its audit rows remain",
);
/* BUG-P03-05: a Lead's workspace is private (the auditor is not a member); BUG-P03-06: a deleted name can't be reused */
assert.equal((await auditor("/api/stores/Client%20A")).status, 404);
assert.equal(
  (await lead("/api/workspaces", { method: "POST", body: { name: "Lead Only" } }))
    .data.restricted,
  true,
);
assert.equal((await auditor("/api/stores/Lead%20Only")).status, 403);
assert.equal((await lead("/api/stores/Lead%20Only")).status, 200);
assert.equal(
  (await admin("/api/workspaces", { method: "POST", body: { name: "Client A" } }))
    .status,
  409,
  "a deleted workspace's name (and audit chain) is not handed to a new owner",
);

step("workspace membership isolation and member management");
assert.equal(
  (
    await admin("/api/workspaces", {
      method: "POST",
      body: { name: "Project Alpha" },
    })
  ).status,
  201,
);
/* before members assigned: open to all authenticated users */
assert.equal((await lead("/api/stores/Project%20Alpha")).status, 200);
/* add auditor as member */
const addM = await admin("/api/workspaces/Project%20Alpha/members", {
  method: "POST",
  body: { username: "aud" },
});
assert.equal(addM.status, 201);
/* now restricted: member 'aud' can access, non-member 'lead' is 403 Forbidden */
assert.equal((await auditor("/api/stores/Project%20Alpha")).status, 200);
assert.equal((await lead("/api/stores/Project%20Alpha")).status, 403);
assert.equal((await lead("/api/evidence/Project%20Alpha")).status, 403);
/* GET /api/workspaces lists Project Alpha for auditor and admin, but NOT for non-member lead */
assert.ok(
  (await auditor("/api/workspaces")).data.some(
    (w) => w.name === "Project Alpha",
  ),
);
assert.ok(
  (await admin("/api/workspaces")).data.some((w) => w.name === "Project Alpha"),
);
assert.ok(
  !(await lead("/api/workspaces")).data.some((w) => w.name === "Project Alpha"),
);
/* remove member */
assert.equal(
  (
    await admin("/api/workspaces/Project%20Alpha/members/aud", {
      method: "DELETE",
    })
  ).status,
  200,
);
/* SEC-17: once restricted, removing all members must NOT fail-open to all users */
assert.equal(
  (await lead("/api/stores/Project%20Alpha")).status,
  403,
  "lead remains forbidden",
);
assert.equal(
  (await auditor("/api/stores/Project%20Alpha")).status,
  403,
  "auditor remains forbidden",
);
assert.ok(
  !(await lead("/api/workspaces")).data.some((w) => w.name === "Project Alpha"),
);
assert.ok(
  !(await auditor("/api/workspaces")).data.some(
    (w) => w.name === "Project Alpha",
  ),
);
/* admin retains access */
assert.equal(
  (await admin("/api/stores/Project%20Alpha")).status,
  200,
  "admin can access",
);
await admin("/api/workspaces/Project%20Alpha", { method: "DELETE" });

/* explicitly restricted workspace created with { restricted: true } */
assert.equal(
  (
    await admin("/api/workspaces", {
      method: "POST",
      body: { name: "Vault", restricted: true },
    })
  ).status,
  201,
);
assert.equal(
  (await lead("/api/stores/Vault")).status,
  403,
  "non-admin forbidden from empty restricted ws",
);
assert.ok(
  !(await lead("/api/workspaces")).data.some((w) => w.name === "Vault"),
);
assert.equal(
  (await admin("/api/stores/Vault")).status,
  200,
  "admin can access empty restricted ws",
);
await admin("/api/workspaces/Vault", { method: "DELETE" });

step(
  "governance: separation of duties, two-person rule, policy limits — enforced by the server",
);
assert.equal(
  (await admin("/api/workspaces", { method: "POST", body: { name: "Gov" } }))
    .status,
  201,
);
const addA2 = await admin("/api/users", {
  method: "POST",
  body: {
    username: "root2",
    role: "Administrator",
    password: PW + "z",
    mustChange: false,
  },
});
const admin2 = client();
assert.equal(
  (
    await admin2("/api/auth/login", {
      method: "POST",
      body: { username: "root2", password: PW + "z" },
    })
  ).status,
  200,
);
const gput = (api, name, data, version) =>
  api("/api/stores/Gov/" + name, { method: "PUT", body: { data, version } });
const gver = async (name) =>
  ((await admin("/api/stores/Gov")).data[name] || { version: 0 }).version;
const gdata = async (name) =>
  ((await admin("/api/stores/Gov")).data[name] || {}).data;
await gput(
  admin,
  "scans",
  {
    v: 2,
    data: [
      {
        key: "crit|kev",
        sev: "critical",
        cves: ["CVE-2021-44228"],
        name: "Log4Shell",
      },
      { key: "low|1", sev: "low", cves: [], name: "Banner disclosure" },
      { key: "vex|1", sev: "high", cves: ["CVE-1"], name: "lib flaw" },
      { key: "vex|2", sev: "high", cves: ["CVE-2"], name: "lib flaw 2" },
    ],
  },
  0,
);
const day = (n) => {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
};
const withKey = (base, k, v) => Object.assign({}, base || {}, { [k]: v });
let rem = {};
const save = async (api, next) => {
  const r = await gput(api, "remediation", next, await gver("remediation"));
  if (r.status === 200) rem = next;
  return r;
};

const lead2 = lead;
const leadAccept = await save(
  lead2,
  withKey(rem, "low|1", {
    state: "accepted",
    until: day(30),
    approvedBy: "lead",
  }),
);
assert.equal(leadAccept.status, 403, "a lead can't accept risk directly");
const forged = await save(
  lead2,
  withKey(rem, "low|1", {
    state: "requested",
    requestedState: "accepted",
    requestedBy: "root",
    until: day(30),
  }),
);
assert.equal(forged.status, 403, "can't file a request in someone else's name");
assert.equal(
  (
    await save(
      lead2,
      withKey(rem, "low|1", {
        state: "requested",
        requestedState: "accepted",
        requestedBy: "lead",
        until: day(30),
      }),
    )
  ).status,
  200,
);
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "low|1", {
        state: "accepted",
        until: day(30),
        requestedBy: "lead",
        approvedBy: "root2",
      }),
    )
  ).status,
  400,
  "approval must be in your own name",
);
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "low|1", {
        state: "accepted",
        until: day(30),
        requestedBy: "lead",
        approvedBy: "root",
      }),
    )
  ).status,
  200,
  "admin approves a lead's request",
);

const selfDirect = await save(
  admin,
  withKey(rem, "crit|kev", {
    state: "accepted",
    until: day(10),
    approvedBy: "root",
  }),
);
assert.equal(
  selfDirect.status,
  403,
  "SoD: an admin can't accept risk without someone else's request",
);
assert.equal(selfDirect.data.code, "governance");
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "crit|kev", {
        state: "requested",
        requestedState: "accepted",
        requestedBy: "root",
        until: day(10),
      }),
    )
  ).status,
  200,
);
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "crit|kev", {
        state: "accepted",
        until: day(10),
        requestedBy: "root",
        approvedBy: "root",
      }),
    )
  ).status,
  403,
  "SoD: nobody approves their own request",
);
assert.equal(
  (
    await save(
      admin2,
      withKey(rem, "crit|kev", {
        state: "accepted",
        until: day(60),
        requestedBy: "root",
        approvedBy: "root2",
      }),
    )
  ).status,
  400,
  "critical exceptions are capped by policy (30 days)",
);
assert.equal(
  (
    await save(
      admin2,
      withKey(rem, "crit|kev", {
        state: "accepted",
        until: day(10),
        requestedBy: "root",
        approvedBy: "root2",
      }),
    )
  ).status,
  200,
  "a second admin approves",
);
assert.equal(
  (
    await save(
      lead2,
      withKey(
        rem,
        "crit|kev",
        Object.assign({}, rem["crit|kev"], { until: day(25) }),
      ),
    )
  ).status,
  403,
  "a lead can't extend an exception",
);
assert.equal(
  (
    await save(
      admin,
      withKey(
        rem,
        "crit|kev",
        Object.assign({}, rem["crit|kev"], {
          until: day(25),
          approvedBy: "root",
        }),
      ),
    )
  ).status,
  403,
  "renewing alone is blocked by SoD",
);

assert.equal(
  (
    await save(
      lead2,
      withKey(
        rem,
        "low|1",
        Object.assign({}, rem["low|1"], {
          cvssVector: "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
        }),
      ),
    )
  ).status,
  403,
  "leads can't re-score",
);
assert.equal(
  (
    await save(
      admin,
      withKey(
        rem,
        "low|1",
        Object.assign({}, rem["low|1"], {
          cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }),
      ),
    )
  ).status,
  200,
);
/* BUG-P05-03: the VEX path needs a stored statement for one of the finding's CVEs */
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "vex|1", { state: "fp", by: "VEX", vexId: "CVE-1|lib" }),
    )
  ).status,
  400,
  "no VEX statement behind it: not a VEX suppression",
);
assert.equal(
  (
    await gput(
      admin,
      "vex",
      [{ cve: "CVE-1", product: "lib", status: "not_affected" }],
      await gver("vex"),
    )
  ).status,
  200,
);
assert.ok(
  [400, 403].includes(
    (
      await save(
        admin,
        withKey(rem, "low|1", Object.assign({}, rem["low|1"], { state: "fp", by: "VEX", vexId: "CVE-1|lib" })),
      )
    ).status,
  ),
  "a statement for another finding's CVE doesn't count",
);
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "vex|1", { state: "fp", by: "VEX", vexId: "CVE-1|lib" }),
    )
  ).status,
  200,
  "admins can apply VEX suppressions",
);
assert.equal(
  (
    await save(
      lead2,
      withKey(rem, "vex|2", { state: "fp", by: "VEX", vexId: "CVE-2|lib" }),
    )
  ).status,
  403,
  "leads only request them",
);

step("two-person rule when separation of duties is off");
assert.equal(
  (await gput(admin, "policy", { sod: false, twoPerson: true }, 0)).status,
  200,
);
const rem2 = Object.assign({}, rem);
delete rem2["low|1"].approvedBy;
rem = await gdata("remediation");
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "low|2", { state: "fp", approvedBy: "root" }),
    )
  ).status,
  403,
  "unknown finding is treated as sensitive",
);
await gput(
  admin,
  "scans",
  {
    v: 2,
    data: [
      { key: "crit|kev", sev: "critical", cves: ["CVE-2021-44228"] },
      { key: "low|1", sev: "low", cves: [] },
      { key: "low|2", sev: "low", cves: [] },
    ],
  },
  await gver("scans"),
);
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "low|2", { state: "fp", approvedBy: "root" }),
    )
  ).status,
  200,
  "low, non-KEV: one admin is enough",
);
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "crit|kev", { state: "fp", approvedBy: "root" }),
    )
  ).status,
  403,
  "critical/KEV needs a second person",
);

step("the two-person rule also counts KEV entries from the synced CISA feed, not only the bundled list");
{
  /* CVE-2022-1388 is in CISA KEV but not in kev-bundled.json; feed it in through a data: URL (no network) */
  const off = {};
  for (const k of ["VL_OFFLINE", "OFFLINE", "AIRGAPPED"]) {
    off[k] = process.env[k];
    delete process.env[k];
  }
  const feed = { catalogVersion: "check", vulnerabilities: [{ cveID: "CVE-2022-1388" }] };
  const synced = await intel.syncKev("data:application/json," + encodeURIComponent(JSON.stringify(feed)));
  for (const k in off) if (off[k] !== undefined) process.env[k] = off[k];
  assert.ok(synced.ok, "test KEV feed loaded");
}
const kevScans = await gput(
  admin,
  "scans",
  {
    v: 2,
    data: (await gdata("scans")).data.concat([
      { key: "high|kevsync", sev: "high", cves: ["CVE-2022-1388"] },
    ]),
  },
  await gver("scans"),
);
assert.equal(kevScans.status, 200, "the finding is known, so a 403 below comes from the KEV rule");
assert.equal(
  (
    await save(
      admin,
      withKey(rem, "high|kevsync", { state: "fp", approvedBy: "root" }),
    )
  ).status,
  403,
  "a KEV entry newer than the bundle needs a second person",
);

step(
  "report approval: admins only, not by the last editor, and edits after approval are refused",
);
const eput = (api, data) => gput(api, "engagement", data, null);
const ever = () => gver("engagement");
await gput(admin, "policy", { sod: true }, await gver("policy"));
assert.equal(
  (
    await gput(
      lead2,
      "engagement",
      { client: "Acme", status: "Approved", approvedBy: "lead" },
      0,
    )
  ).status,
  403,
);
assert.equal(
  (await gput(admin, "engagement", { client: "Acme", status: "In review" }, 0))
    .status,
  200,
);
assert.equal(
  (
    await gput(
      admin,
      "engagement",
      { client: "Acme", status: "Approved", approvedBy: "root" },
      await ever(),
    )
  ).status,
  403,
  "last editor can't approve",
);
assert.equal(
  (
    await gput(
      admin2,
      "engagement",
      { client: "Acme", status: "Approved", approvedBy: "root2" },
      await ever(),
    )
  ).status,
  200,
);
assert.equal(
  (
    await gput(
      admin,
      "engagement",
      { client: "Acme Corp", status: "Approved", approvedBy: "root2" },
      await ever(),
    )
  ).status,
  403,
  "approved report can't be edited silently",
);
assert.equal(
  (
    await gput(
      admin,
      "engagement",
      { client: "Acme Corp", status: "In review" },
      await ever(),
    )
  ).status,
  200,
);
/* N-07: taking an approved report back out of Approved is audited as such */
assert.equal(
  (await admin("/api/audit/Gov")).data.entries.filter((e) => e.action === "REPORT_WITHDRAWN").length >= 1,
  true,
  "REPORT_WITHDRAWN logged",
);
/* editing report content after approval withdraws engagement approval & clears approvedBy */
assert.equal(
  (
    await gput(
      admin2,
      "engagement",
      { client: "Acme Corp", status: "Approved", approvedBy: "root2", approvedAt: "2026-10-21T00:00:00Z" },
      await ever(),
    )
  ).status,
  200,
);
const rptWithdraw = await gput(
  admin,
  "report",
  { summary: "Edited after approval" },
  await gver("report"),
);
assert.equal(rptWithdraw.status, 200);
assert.ok(rptWithdraw.data.engagementVersion != null, "report withdrawal bumps engagementVersion");
const engAfterWithdraw = await gdata("engagement");
assert.equal(engAfterWithdraw.status, "In review");
assert.equal(engAfterWithdraw.approvedBy, "");
assert.equal(engAfterWithdraw.approvedAt, "");
/* BUG-P05-04: whoever last edited the report (not only the engagement) can't approve it */
assert.equal(
  (await gput(admin2, "engagement", { client: "Acme Co", status: "In review" }, await ever()))
    .status,
  200,
);
assert.equal(
  (await gput(admin, "report", { summary: "Root's summary" }, await gver("report"))).status,
  200,
);
assert.equal(
  (
    await gput(
      admin,
      "engagement",
      { client: "Acme Co", status: "Approved", approvedBy: "root" },
      await ever(),
    )
  ).status,
  403,
  "the report's last editor can't approve it",
);
/* BUG-P12-03: a remote logo URL would be fetched by every exported HTML report */
assert.equal(
  (await gput(admin2, "engagement", { client: "Acme Co", status: "In review", logo: "https://tracker.example/p.png" }, await ever()))
    .status,
  400,
);
void eput;
void rem2;

step("disabling a user ends their session at once");
assert.equal(
  (
    await admin("/api/users/" + addLead.data.id, {
      method: "PATCH",
      body: { disabled: true },
    })
  ).status,
  200,
);
assert.equal((await lead("/api/workspaces")).status, 401);
assert.equal(
  (
    await admin("/api/users/" + addA2.data.id, {
      method: "PATCH",
      body: { disabled: true },
    })
  ).status,
  200,
);
assert.equal(
  (
    await admin("/api/users/" + s.data.user.id, {
      method: "PATCH",
      body: { role: "Security Auditor" },
    })
  ).status,
  409,
  "last admin stays admin",
);
assert.equal(
  (await admin("/api/users/" + s.data.user.id, { method: "DELETE" })).status,
  409,
);

step("idle timeout signs people out on the server");
await q("UPDATE vl_sessions SET last_seen = '2000-01-01T00:00:00.000Z'");
const idle = await auditor("/api/workspaces");
assert.equal(idle.status, 401);
assert.equal(idle.data.code, "idle");

step("logout clears the session");
const again = client();
await again("/api/auth/login", {
  method: "POST",
  body: { username: "root", password: PW },
});
assert.equal((await again("/api/workspaces")).status, 200);

step("threat intel: database migration, tables and indexes");
assert.ok((await q("SELECT COUNT(*) AS n FROM vl_cve_cache"))[0].n !== undefined);
assert.ok((await q("SELECT COUNT(*) AS n FROM vl_intel_feeds"))[0].n !== undefined);
assert.ok((await q("SELECT COUNT(*) AS n FROM vl_exploitdb"))[0].n !== undefined);

step("threat intel: CVSS 3.1 base score calculation");
const cvssCritical = calculateCvss3BaseScore(
  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
);
assert.equal(cvssCritical.score, 10.0);
assert.equal(cvssCritical.severity, "CRITICAL");
const cvssHigh = calculateCvss3BaseScore(
  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
);
assert.equal(cvssHigh.score, 9.8);
assert.equal(cvssHigh.severity, "CRITICAL");
const cvssMedium = calculateCvss3BaseScore(
  "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
);
assert.equal(cvssMedium.score, 5.5);
assert.equal(cvssMedium.severity, "MEDIUM");

step("threat intel: RFC 4180 CSV parser handles quotes and commas");
const sampleCsv = `id,file,description,date,author,type,platform,port,date_published,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url
"99999","exploits/test.py","Test Exploit, with comma and ""quotes""",2024-01-01,"Tester",remote,Linux,80,2024-01-01,2024-01-01,2024-01-01,1,"CVE-2024-9999;OSVDB-1234",,,,"","",""`;
const parsedRows = parseCsv(sampleCsv);
assert.equal(parsedRows.length, 2);
assert.equal(parsedRows[1][0], "99999");
assert.equal(parsedRows[1][2], 'Test Exploit, with comma and "quotes"');

step("threat intel: linked records keep each source's own ID and KEV is tri-state");
{
  const { buildLinkedRecords } = await import("./intel.mjs");
  const rows = buildLinkedRecords("CVE-2015-3306", {
    exploits: [{ id: "36803", title: "t", date: "" }],
    references: ["https://www.exploit-db.com/exploits/36803", "https://www.exploit-db.com/exploits/36742"],
    kev: { state: "unknown" },
    epss: { score: null },
    cached: null,
  });
  const edb = rows.filter((r) => r.source === "Exploit-DB").map((r) => r.id).sort();
  assert.deepEqual(edb, ["EDB-36742", "EDB-36803"]);
  assert.equal(rows.find((r) => r.id === "EDB-36742").link, "parsed");
  assert.equal(rows.find((r) => r.source === "CISA KEV").state, "unknown", "unknown is not 'not listed'");
  // the UI loads intel through the bulk route, so it must carry the same fields
  const bulk = await intel.lookupCves(["CVE-2015-3306"]);
  assert.ok(Array.isArray(bulk["CVE-2015-3306"].linked), "bulk lookup returns linked records");
  assert.ok(["listed", "not_listed", "unknown"].includes(bulk["CVE-2015-3306"].kev.state));
}

step("threat intel: status endpoint requires authentication");
const unauth = client();
assert.equal((await unauth("/api/intel/status")).status, 401);

step("threat intel: status endpoint returns feed statistics");
const intelStatus = await again("/api/intel/status");
assert.equal(intelStatus.status, 200);
assert.ok(intelStatus.data.kev.count >= 40, "KEV seeded");
assert.ok(intelStatus.data.exploitdb.count >= 20, "Exploit-DB seeded");
assert.ok(intelStatus.data.cveCache.count >= 0);

step("threat intel: Exploit-DB pre-seeded Metasploitable and critical CVEs");
const ghostcat = await again("/api/intel/cve/CVE-2020-1938");
assert.equal(ghostcat.status, 200);
assert.equal(ghostcat.data.cve, "CVE-2020-1938");
assert.ok(ghostcat.data.exploits.length > 0, "Ghostcat has exploits");
assert.equal(ghostcat.data.exploits[0].id, "48143");
assert.equal(
  ghostcat.data.exploits[0].url,
  "https://www.exploit-db.com/exploits/48143",
);

const poodle = await again("/api/intel/cve/CVE-2014-3566");
assert.equal(poodle.status, 200);
assert.ok(poodle.data.exploits.some((e) => e.id === "35037"));

const log4shell = await again("/api/intel/cve/CVE-2021-44228");
assert.equal(log4shell.status, 200);
assert.equal(log4shell.data.kev.listed, true, "Log4Shell is in KEV");
assert.ok(log4shell.data.exploits.some((e) => e.id === "50592"));

step("threat intel: CVE format validation");
assert.equal((await again("/api/intel/cve/invalid-cve")).status, 400);

step("threat intel: Exploit-DB CSV upload and background sync");
const customCsv = `id,file,description,date,author,type,platform,port,date_published,date_added,date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url
"88888","exploits/custom.py","Custom RCE Exploit",2024-05-01,"SecTeam",remote,Multiple,443,2024-05-01,2024-05-01,2024-05-01,1,"CVE-2024-88888",,,,"","",""`;
const uploadSync = await again("/api/intel/sync", {
  method: "POST",
  body: { feed: "exploitdb", fileContent: customCsv },
});
assert.equal(uploadSync.status, 200);
const customCve = await again("/api/intel/cve/CVE-2024-88888");
assert.equal(customCve.status, 200);
assert.ok(customCve.data.exploits.some((e) => e.id === "88888"));

const bgSync = await again("/api/intel/sync", {
  method: "POST",
  body: { feed: "all" },
});
assert.equal(bgSync.status, 200);
assert.equal(bgSync.data.ok, true);

step("threat intel: batch CVE lookup");
const batch = await again("/api/intel/lookup", {
  method: "POST",
  body: { cves: ["CVE-2020-1938", "CVE-2021-44228", "CVE-2014-3566"] },
});
assert.equal(batch.status, 200);

step("BUG-P12-06: intel lookups have a per-user budget (60 a minute)");
{
  let codes = [];
  for (let i = 0; i < 61; i++) codes.push((await again("/api/intel/lookup", { method: "POST", body: { cves: [] } })).status);
  assert.ok(codes.includes(429), "the budget runs out");
  assert.ok(codes.indexOf(429) >= 58, "but not early: " + codes.indexOf(429));
}
assert.ok(batch.data["CVE-2020-1938"]);
assert.ok(batch.data["CVE-2021-44228"]);
assert.ok(batch.data["CVE-2014-3566"]);
assert.equal(batch.data["CVE-2020-1938"].exploits[0].id, "48143");

step("threat intel: permanent caching in vl_cve_cache");
const cachedRows = await q("SELECT * FROM vl_cve_cache WHERE cve = $1", [
  "CVE-2020-1938",
]);
assert.equal(cachedRows.length, 1);
assert.equal(cachedRows[0].cve, "CVE-2020-1938");
await again("/api/auth/logout", { method: "POST", body: {} });
assert.equal((await again("/api/workspaces")).status, 401);

step("a database error is a 500, not a crash");
await q("DROP TABLE vl_evidence");
const boom = await again("/api/auth/login", {
  method: "POST",
  body: { username: "root", password: PW },
}).then(() => again("/api/evidence/Default"));
assert.equal(boom.status, 500);
assert.equal(
  boom.data.error,
  "Something went wrong on the server.",
  "no internals leak",
);
assert.equal(
  (await fetch(base + "/api/health")).status,
  200,
  "server still up",
);

if (process.env.DATABASE_URL) {
  /* Postgres only (SQLite has no pool): with every pooled connection busy the API answers a retryable 503, then recovers (BUG-P01-01) */
  step("a full connection pool is a 503 'busy', and the server recovers by itself");
  const hold = Array.from({ length: 10 }, () => q("SELECT pg_sleep(7)"));
  await new Promise((r) => setTimeout(r, 300));
  const busy = await fetch(base + "/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", host: "localhost" },
    body: JSON.stringify({ username: "nobody", password: "x" }),
  });
  assert.equal(busy.status, 503);
  assert.equal(busy.headers.get("retry-after"), "2");
  await Promise.all(hold);
  assert.equal((await fetch(base + "/api/health")).status, 200, "pool recovered");
}

console.log("All API checks passed.");
process.exit(0);
