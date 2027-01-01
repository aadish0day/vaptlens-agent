/* node server/check.mjs — API self-check on PostgreSQL. Needs DATABASE_URL pointing at an empty throwaway database
   (`npm test` creates one; the check creates users and workspaces). */
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { requirePg } from "../tests/pg.mjs";

requirePg("server/check.mjs");
/* no Postgres config: the server must refuse to start and must not create a database file */
{
  const { spawnSync } = await import("node:child_process");
  const { readdirSync } = await import("node:fs");
  const cwd = mkdtempSync(join(tmpdir(), "vl-nodb-"));
  const env = Object.assign({}, process.env);
  for (const k of ["DATABASE_URL", "POSTGRES_URL", "POSTGRES_HOST", "DB_PATH", "VL_DEV_SQLITE"]) delete env[k];
  for (const args of [[], ["--dev-sqlite"]]) {
    const r = spawnSync(process.execPath, [new URL("./server.mjs", import.meta.url).pathname, ...args], { cwd, env: Object.assign({}, env, args.length ? { VL_DEV_SQLITE: "1", DB_PATH: "x.db" } : {}), encoding: "utf8", timeout: 15000 });
    assert.equal(r.status, 1, "server without Postgres exits 1, even when SQLite is asked for");
    assert.match(r.stderr, /PostgreSQL is required/);
  }
  assert.deepEqual(readdirSync(cwd), [], "no database file created");
}
process.env.VL_QUIET = "1";
process.env.VL_TEST = "1";
/* no live calls to FIRST/NVD/CISA from the test suite (C-REL-02); a test that needs a feed passes a data: URL */
process.env.VL_OFFLINE = process.env.VL_OFFLINE ?? "1";
/* the derived findings run the engine bundled from src/lib/engine.ts: build it from the sources being checked */
await import("../scripts/bundle-engine.mjs");
const { handler, verifyAuditChain, q, intel, hashPassword, factsFor, findingFacts } = await import("./server.mjs");
const { scanDoc } = await import("./scans.mjs");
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
      /* o.text: the body as text (a streamed backup) */
      data = o.text ? await res.text() : await res.json();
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

step("a JSON body that isn't an object (null, a string, a number, a list) is a 400, not a 500, signed in or not");
{
  const anon = client();
  for (const body of ["null", '"x"', "7", "[]", "true"]) {
    const login = await anon("/api/auth/login", { method: "POST", body });
    assert.equal(login.status, 400, "login " + body + ": " + JSON.stringify(login.data));
    for (const [method, path] of [
      ["PUT", "/api/stores/Default/policy"],
      ["POST", "/api/workspaces"],
      ["POST", "/api/users"],
      ["PUT", "/api/settings"],
      ["POST", "/api/auth/password"],
      ["POST", "/api/workspaces/Default/members"],
    ]) {
      const r = await admin(path, { method, body });
      assert.equal(r.status, 400, method + " " + path + " " + body + ": " + JSON.stringify(r.data));
      assert.match(r.data.error, /JSON object/);
    }
  }
}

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
/* S6: rule-passing but weak passwords are refused when set */
for (const weak of ["aaaaaaaaaaA1", "Abcdefgh1234", "Welcome2026!", "Abc1Abc1Abc1"]) {
  const r = await lead("/api/auth/password", { method: "POST", body: { current: PW + "x", next: weak } });
  assert.equal(r.status, 400, weak + " was accepted");
}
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
step("S6: a weak password set before the rule still signs in (no lockout)");
await q("UPDATE vl_users SET pw_hash = $1 WHERE username = 'lead'", [await hashPassword("aaaaaaaaaaA1")]);
{
  const old = client();
  const r = await old("/api/auth/login", { method: "POST", body: { username: "lead", password: "aaaaaaaaaaA1" } });
  assert.equal(r.status, 200);
  assert.equal(r.data.mustChange, false);
  assert.equal((await old("/api/workspaces")).status, 200);
}
await q("UPDATE vl_users SET pw_hash = $1 WHERE username = 'lead'", [await hashPassword("Remediate-Now-22")]);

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
assert.equal((await put(admin, "scans", { data: [{ n: 1 }] }, 0)).data.version, 1);
assert.equal((await put(admin, "scans", { data: [{ n: 1 }, { n: 2 }] }, 1)).data.version, 2);
const stale = await put(lead, "scans", { data: [{ n: "stale" }] }, 1);
assert.equal(stale.status, 409, "a stale write is refused");
assert.deepEqual(stale.data.data, { data: [{ n: 1 }, { n: 2 }] });
assert.equal(stale.data.version, 2);
assert.equal(
  (await put(lead, "scans", { data: [{ n: 1 }, { n: 2 }, { n: 3 }] }, 2)).data.version,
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
assert.deepEqual(all.scans, { data: { data: [{ n: 1 }, { n: 2 }, { n: 3 }] }, version: 3 });
/* D6: one null finding or scan used to crash the app for everyone; the server refuses it */
assert.equal((await put(admin, "scans", { v: 2, data: [{ n: 1 }, null], batches: [] }, 3)).status, 400);
assert.equal((await put(admin, "scans", { v: 2, data: [], batches: [null] }, 3)).status, 400);
assert.equal((await put(admin, "scans", { v: 2, data: "x", batches: [] }, 3)).status, 400);
assert.equal((await lead("/api/stores/Default")).data.scans.version, 3, "nothing was stored");
/* D1: the client polls versions and fetches one store to merge two people's edits */
const vers = (await lead("/api/store-versions/Default")).data;
assert.deepEqual(vers.scans, { version: 3, by: "lead" });
assert.deepEqual((await auditor("/api/stores/Default/scans")).data, { data: { data: [{ n: 1 }, { n: 2 }, { n: 3 }] }, version: 3, by: "lead" });
assert.deepEqual((await admin("/api/stores/Default/goals")).data, { data: null, version: 0 });
assert.equal((await admin("/api/stores/Default/prefs")).status, 404);
assert.equal((await admin("/api/stores/Default/nonsense")).status, 404);
assert.equal((await admin("/api/store-versions/Nope")).status, 404);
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
/* D1: other people's view settings rows (prefs@id) are never listed by the version poll */
assert.ok(!Object.keys((await lead("/api/store-versions/Default")).data).some((k) => /^prefs/.test(k)));

step("evidence: list keys, versioned writes");
assert.deepEqual((await lead("/api/evidence/Default/a%7C1")).data, {
  data: [],
  version: 0,
});
const samplePng =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

/* LB3: an Nmap finding's key lists every CVE (1,714 characters seen): its evidence reads, saves and survives a restore */
{
  const longKey = "10.41.3.200|53|nmap:vulners " + Array.from({ length: 120 }, (_, i) => "CVE-2020-" + (10000 + i)).join(",");
  assert.ok(longKey.length > 1700);
  const U = "/api/evidence/Default/" + encodeURIComponent(longKey);
  assert.deepEqual((await lead(U)).data, { data: [], version: 0 }, "was 400 Bad evidence key");
  const put = await lead(U, { method: "PUT", body: { data: [{ url: samplePng, name: "proof.png" }], version: 0 } });
  assert.equal(put.status, 200, JSON.stringify(put.data));
  assert.equal((await lead(U)).data.data.length, 1);
  assert.equal((await lead("/api/evidence/Default/" + encodeURIComponent("x".repeat(4097)))).status, 400, "a limit still holds");
  /* a key past what the evidence index can hold (random text doesn't compress) is a clean 400, never a 500 */
  const rnd = Array.from({ length: 2100 }, (_, i) => String.fromCharCode(33 + ((i * 7919) % 90))).join("");
  const big = await lead("/api/evidence/Default/" + encodeURIComponent(rnd), { method: "PUT", body: { data: [{ url: samplePng, name: "p.png" }], version: 0 } });
  assert.equal(big.status, 400, JSON.stringify(big.data));
  /* leave Default as the later steps expect it */
  await q("DELETE FROM vl_evidence WHERE workspace = 'Default' AND key = $1", [longKey]);
  /* a restore keeps it (it was dropped as an invalid key) */
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Long Keys" } })).status, 201);
  const L = "/api/evidence/Long%20Keys/" + encodeURIComponent(longKey);
  assert.equal((await admin(L, { method: "PUT", body: { data: [{ url: samplePng, name: "proof.png" }], version: 0 } })).status, 200);
  const bk = (await admin("/api/workspaces/Long%20Keys/export?format=2")).data;
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Long Keys Copy" } })).status, 201);
  assert.equal((await admin("/api/workspaces/Long%20Keys%20Copy/import", { method: "POST", body: bk })).status, 200);
  assert.equal((await admin("/api/evidence/Long%20Keys%20Copy/" + encodeURIComponent(longKey))).data.data.length, 1, "restored");
  for (const w of ["Long%20Keys", "Long%20Keys%20Copy"]) assert.equal((await admin("/api/workspaces/" + w, { method: "DELETE" })).status, 200);
}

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
const bk = await admin("/api/workspaces/Default/export?format=2");
assert.equal(bk.status, 200);
assert.deepEqual(bk.data.evidence, {
  "a|1": [{ id: "ev1", name: "proof.png", url: samplePng }],
});
assert.equal(bk.data.stores.prefs, undefined, "prefs stay out of backups");
assert.equal((await lead("/api/workspaces/Default/export?format=2")).status, 403);
const rs = await admin("/api/workspaces/Client%20A/import", {
  method: "POST",
  body: bk.data,
});
/* D9: the restore also reports the workspace records it brought (none in this workspace) and the audit history it kept */
assert.equal(rs.data.ok, true);
assert.equal(rs.data.stores, 2);
assert.equal(rs.data.evidence, 1);
assert.deepEqual(Object.values(rs.data.records), [0, 0, 0, 0, 0, 0, 0, 0, 0]);
assert.equal(rs.data.auditArchived.length, 1);
assert.deepEqual((await lead("/api/stores/Client%20A")).data.scans.data, {
  data: [{ n: 1 }, { n: 2 }, { n: 3 }],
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
  const cols = await q("SELECT table_name AS t FROM information_schema.columns WHERE column_name = 'workspace' AND table_name LIKE 'vl\\_%'");
  /* audit history stays on purpose: the live chain and the archived chains of restored backups (D9) */
  const tables = cols.map((r) => r.t).filter((t) => t !== "vl_audit" && t !== "vl_audit_archive");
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

step("D5: only an administrator deletes or rewrites saved findings, scans and notes");
{
  const W = "/api/stores/Lead%20Only/";
  const wput = (api, name, data, version) => api(W + name, { method: "PUT", body: { data, version } });
  const row = (id, extra) => Object.assign({ id, batch: 1, host: "10.0.0.5", key: "10.0.0.5|443|n:" + id, name: "Finding " + id, sev: "critical", cvss: 9.8, cves: [] }, extra || {});
  const scans = (rows, batches) => ({ v: 2, data: rows, batches: batches || [{ id: 1, date: "2026-12-01", label: "Scan 1", partial: true }] });
  const base = [row("a"), row("b")];
  assert.equal((await wput(lead, "scans", scans(base), 0)).status, 200, "a lead imports the first scan");
  const refused = [
    ["severity lowered", scans([row("a", { sev: "info", cvss: 0 }), row("b")])],
    ["a finding removed", scans([row("a")])],
    ["everything wiped", scans([], [])],
    ["a scan removed", scans(base, [])],
    ["a scan's date changed", scans(base, [{ id: 1, date: "2026-12-05", label: "Scan 1", partial: true }])],
    ["partial taken off", scans(base, [{ id: 1, date: "2026-12-01", label: "Scan 1" }])],
  ];
  for (const [why, data] of refused) {
    const r = await wput(lead, "scans", data, 1);
    assert.equal(r.status, 403, "lead refused: " + why);
    assert.match(r.data.error, /Only an administrator/);
  }
  assert.equal((await lead(W.slice(0, -1))).data.scans.version, 1, "nothing was stored");
  /* what the app does for a lead: add a scan, merge, and move findings to another host (aliases, named project) */
  const moved = row("a", { host: "web-1", key: "web-1|443|n:a" });
  const ok = await wput(lead, "scans", scans([moved, row("b"), row("c", { batch: 2 })], [{ id: 1, date: "2026-12-01", label: "Scan 1", partial: true, merged: true }, { id: 2, date: "2026-12-02", label: "Scan 2" }]), 1);
  assert.equal(ok.status, 200);
  const au = (await lead("/api/audit/Lead%20Only")).data.entries.find((e) => e.action === "STORE_UPDATE" && /scans \(v2\)/.test(e.detail));
  assert.match(au.detail, /1 findings added, 1 moved/, "the audit says what changed");
  assert.equal((await wput(admin, "scans", scans([moved]), 2)).status, 200, "an administrator can delete");
  /* notes are history: added and moved, never dropped by a non-admin */
  const n1 = { by: "lead", at: "2026-12-02T10:00:00Z", text: "first" };
  assert.equal((await wput(lead, "remediation", { "web-1|443|n:a": { notes: [n1] } }, 0)).status, 200);
  const n2 = { by: "lead", at: "2026-12-03T10:00:00Z", text: "second" };
  assert.equal((await wput(lead, "remediation", { "web-1|443|n:a": { notes: [n1, n2] } }, 1)).status, 200, "add a note");
  assert.equal((await wput(lead, "remediation", { "web-1|443|n:a": { notes: [n2] } }, 2)).status, 403, "drop a note");
  assert.equal((await wput(lead, "remediation", { "web-1|443|n:a": { notes: [Object.assign({}, n1, { text: "edited" }), n2] } }, 2)).status, 403, "edit a note");
  assert.equal((await wput(lead, "remediation", {}, 2)).status, 403, "wipe all notes");
  assert.equal((await wput(lead, "remediation", { "web-2|443|n:a": { notes: [n1, n2], oldKeys: ["web-1|443|n:a"] } }, 2)).status, 200, "move notes with the finding");
  assert.equal((await wput(admin, "remediation", { "web-2|443|n:a": { notes: [n2] } }, 3)).status, 200, "an administrator can remove a note");
}

step("REG1: a lead adds a scan to a workspace saved before links were stored once (RC6)");
{
  assert.equal((await lead("/api/workspaces", { method: "POST", body: { name: "Packed Links" } })).status, 201);
  const W = "/api/stores/Packed%20Links/scans";
  const put = (api, data, version) => api(W, { method: "PUT", body: { data, version } });
  const row = (id, refs, extra) => Object.assign({ id, batch: 1, host: "10.0.0.7", key: "10.0.0.7|443|n:" + id, name: "F " + id, sev: "high", cves: [], refs }, extra || {});
  const b1 = { id: 1, date: "2026-12-01", label: "Scan 1" }, b2 = { id: 2, date: "2026-12-02", label: "Scan 2" };
  /* saved by the old app: links written in every row */
  assert.equal((await put(lead, { v: 2, batches: [b1], data: [row("a", ["https://a", "https://b"]), row("b", ["https://b"])] }, 0)).status, 200);
  /* the new app sends the same rows packed, plus a new scan */
  const r1 = await put(lead, { v: 2, batches: [b1, b2], links: ["https://a", "https://b", "https://c"], data: [row("a", [0, 1]), row("b", [1]), row("c", [2], { batch: 2 })] }, 1);
  assert.equal(r1.status, 200, "old -> packed by a lead was refused: " + JSON.stringify(r1.data));
  /* packed -> packed with the link table in another order */
  const r2 = await put(lead, { v: 2, batches: [b1, b2], links: ["https://c", "https://b", "https://a", "https://d"], data: [row("a", [2, 1]), row("b", [1]), row("c", [0], { batch: 2 }), row("d", [3], { batch: 2 })] }, 2);
  assert.equal(r2.status, 200, "reordered link table refused: " + JSON.stringify(r2.data));
  /* a lead still can't change a saved finding's links, in either form */
  for (const data of [
    { v: 2, batches: [b1, b2], links: ["https://c", "https://b", "https://a", "https://d"], data: [row("a", [2]), row("b", [1]), row("c", [0], { batch: 2 }), row("d", [3], { batch: 2 })] },
    { v: 2, batches: [b1, b2], links: ["https://c", "https://b", "https://evil", "https://d"], data: [row("a", [2, 1]), row("b", [1]), row("c", [0], { batch: 2 }), row("d", [3], { batch: 2 })] },
    { v: 2, batches: [b1, b2], data: [row("a", ["https://a"]), row("b", ["https://b"]), row("c", ["https://c"], { batch: 2 }), row("d", ["https://d"], { batch: 2 })] },
  ]) {
    const r = await put(lead, data, 3);
    assert.equal(r.status, 403, "a lead changed a saved finding's links");
    assert.match(r.data.error, /1 findings changed/);
  }
  /* a link index outside the table is refused for everyone (a link would be lost) */
  const bad = await put(admin, { v: 2, batches: [b1, b2], links: ["https://a"], data: [row("a", [0, 5])] }, 3);
  assert.equal(bad.status, 400);
  assert.equal((await lead("/api/stores/Packed%20Links")).data.scans.version, 3, "nothing else was stored");
  /* scans saved as null (nothing loaded, or after "Clear all data"), then a lead imports: was a 500 */
  assert.equal((await put(admin, null, 3)).status, 200);
  const r3 = await put(lead, { v: 2, batches: [b1], links: ["https://a"], data: [row("a", [0])] }, 4);
  assert.equal(r3.status, 200, "import after a cleared workspace: " + JSON.stringify(r3.data));
}

step("R-1/N9: scans are stored one part per scan; a workspace saved whole before loads unchanged and converts on its next save");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Parts" } })).status, 201);
  const U = "/api/stores/Parts/";
  const put = (api, name, data, version) => api(U + name, { method: "PUT", body: { data, version } });
  const row = (id, batch, refs, extra) =>
    Object.assign({ id, batch, host: "10.0.0." + batch, key: "10.0.0." + batch + "|443|n:" + id, name: "F " + id, sev: "high", cves: [], refs }, extra || {});
  const b = (id) => ({ id, date: "2026-12-0" + id, label: "Scan " + id });
  /* the app's view of a stored document: rows with their links in place, in order (either form) */
  const logical = (d) => {
    if (d && d.runs && d.parts) {
      const rows = {}, at = {}, data = [];
      for (const [k, p] of Object.entries(d.parts)) rows[k] = logical(p).data;
      for (const [k, n] of d.runs) {
        const i = at[k] || 0;
        data.push(...rows[k].slice(i, i + n));
        at[k] = i + n;
      }
      const o = Object.assign({}, d, { data });
      delete o.runs;
      delete o.parts;
      return o;
    }
    if (!d || !d.links) return d;
    const o = Object.assign({}, d, { data: d.data.map((r) => (Array.isArray(r.refs) ? Object.assign({}, r, { refs: r.refs.map((i) => d.links[i]) }) : r)) });
    delete o.links;
    return o;
  };
  /* exactly what the app stored before R-1: the whole document, links once, in the one vl_stores row; scan 2's rows
     are not all together (an undone delete puts them at the end) */
  const legacy = {
    v: 2, keyV: 2, seq: 3, batches: [b(1), b(2), b(3)],
    data: [
      row("a", 1, [0, 1]), row("b", 1, [1]), row("l", 1, [], { key: "low|p", sev: "low" }), row("c", 2, [2]), row("d", 3, []),
      row("k", 3, [], { key: "crit|p", sev: "critical", cves: ["CVE-2021-44228"] }), row("e", 2, [0]),
    ],
    links: ["https://a", "https://b", "https://c"],
  };
  await q("INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ('Parts', 'scans', $1, 4, $2, 'root')", [JSON.stringify(legacy), new Date().toISOString()]);
  assert.deepEqual((await auditor(U + "scans")).data, { data: legacy, version: 4, by: "root" }, "a document saved whole loads exactly as stored");
  assert.deepEqual((await admin(U + "scans?parts=1")).data.data, legacy, "the app reading parts gets it as stored too");
  assert.deepEqual((await admin("/api/stores/Parts?parts=1")).data.scans, { data: legacy, version: 4 });
  /* governance reads the rows of the old form: a low finding needs one administrator, a KEV one a second person */
  assert.equal((await put(admin, "policy", { sod: false, twoPerson: true }, 0)).status, 200);
  {
    const r = await put(admin, "remediation", { "low|p": { state: "fp", approvedBy: "root" } }, 0);
    assert.equal(r.status, 200, "low finding read from the old form: " + JSON.stringify(r.data));
  }
  assert.equal((await put(admin, "remediation", { "low|p": { state: "fp", approvedBy: "root" }, "crit|p": { state: "fp", approvedBy: "root" } }, 1)).status, 403, "KEV finding read from the old form");
  const oldRuns = [["1", 3], ["2", 1], ["3", 2], ["2", 1]];
  const head = (batches, runs, parts, seq) => ({ v: 2, keyV: 2, seq, batches, runs, parts });
  /* a lead adds scan 4, sending only that part */
  const f = row("f", 4, [0, 1], { key: "low|q", sev: "low" });
  const add = await put(lead, "scans", head([b(1), b(2), b(3), b(4)], oldRuns.concat([["4", 1]]), { 4: { data: [f], links: ["https://a", "https://z"] } }, 4), 4);
  assert.equal(add.status, 200, "a lead's new scan, sent alone: " + JSON.stringify(add.data));
  const stored = JSON.parse((await q("SELECT value FROM vl_stores WHERE workspace = 'Parts' AND name = 'scans'"))[0].value);
  assert.ok(stored.runs && !("data" in stored), "the head no longer holds the rows");
  assert.deepEqual((await q("SELECT part FROM vl_scan_parts WHERE workspace = 'Parts' ORDER BY part")).map((r) => r.part), ["1", "2", "3", "4"]);
  const want = logical(legacy);
  want.seq = 4;
  want.batches = [b(1), b(2), b(3), b(4)];
  want.data = want.data.concat([Object.assign({}, f, { refs: ["https://a", "https://z"] })]);
  assert.deepEqual(logical((await auditor(U + "scans")).data.data), want, "whole form: every row, in order");
  assert.deepEqual(logical((await auditor(U + "scans?parts=1")).data.data), want, "parts form: every row, in order");
  assert.ok(Array.isArray((await auditor(U + "scans")).data.data.links), "an older tab still gets links once");
  /* the server's rules still see every row: a lead can't change or drop saved findings through a part */
  const c2 = { data: [row("c", 2, [0], { name: "renamed" }), row("e", 2, [1])], links: ["https://c", "https://a"] };
  const ch = await put(lead, "scans", head(want.batches, oldRuns.concat([["4", 1]]), { 2: c2 }, 4), 5);
  assert.equal(ch.status, 403);
  assert.match(ch.data.error, /1 findings changed/);
  const drop = await put(lead, "scans", head([b(1), b(2), b(4)], [["1", 3], ["2", 1], ["2", 1], ["4", 1]], {}, 4), 5);
  assert.equal(drop.status, 403);
  assert.match(drop.data.error, /2 findings removed.*1 scans removed/);
  /* a scan the save doesn't send must be what's stored (else the tab is out of step: a 409 with the stored data) */
  const skew = await put(admin, "scans", head(want.batches, [["1", 2], ["2", 1], ["3", 2], ["2", 1], ["4", 1]], {}, 4), 5);
  assert.equal(skew.status, 409);
  assert.deepEqual(logical(skew.data.data), want, "the 409 carries the stored rows");
  const stale = await put(admin, "scans", head(want.batches, oldRuns, {}, 3), 4);
  assert.equal(stale.status, 409);
  assert.deepEqual(logical(stale.data.data), want);
  const stale2 = await put(admin, "scans", logical(legacy), 4);
  assert.equal(stale2.status, 409);
  assert.ok(Array.isArray(stale2.data.data.data), "a whole-document save gets the whole document back");
  assert.equal((await put(admin, "scans", head(want.batches, [["1", 3], ["2", 2], ["3", 2], ["4", 1]], { 2: { data: [row("x", 3, [])] } }, 4), 5)).status, 400, "a row in another scan's part");
  assert.equal((await put(admin, "scans", head(want.batches, [["1", 3], ["2", 2], ["3", 2], ["4", 1]], { 2: { data: [row("c", 2, [])] } }, 4), 5)).status, 400, "fewer rows than the order says");
  /* governance on the new form: the new scan's low finding needs one administrator, the KEV one still two */
  assert.equal((await put(admin, "remediation", { "low|p": { state: "fp", approvedBy: "root" }, "low|q": { state: "fp", approvedBy: "root" } }, 1)).status, 200, "low finding read from a part");
  assert.equal((await put(admin, "remediation", { "low|p": { state: "fp", approvedBy: "root" }, "low|q": { state: "fp", approvedBy: "root" }, "crit|p": { state: "fp", approvedBy: "root" } }, 2)).status, 403, "KEV finding read from a part");
  /* an older tab's whole-document save is still taken */
  const whole = Object.assign({}, want, { batches: want.batches.map((x) => (x.id === 4 ? Object.assign({}, x, { label: "Scan four" }) : x)) });
  assert.equal((await put(admin, "scans", whole, 5)).status, 200);
  assert.deepEqual(logical((await auditor(U + "scans?parts=1")).data.data), whole);
  /* an administrator deletes scan 3: its part goes */
  const del = await put(admin, "scans", head(whole.batches.filter((x) => x.id !== 3), [["1", 3], ["2", 1], ["2", 1], ["4", 1]], {}, 4), 6);
  assert.equal(del.status, 200, JSON.stringify(del.data));
  assert.deepEqual((await q("SELECT part FROM vl_scan_parts WHERE workspace = 'Parts' ORDER BY part")).map((r) => r.part), ["1", "2", "4"]);
  const after = logical((await auditor(U + "scans")).data.data);
  assert.deepEqual(after.data.map((r) => r.id), ["a", "b", "l", "c", "e", "f"]);
  /* backup and restore: the backup has the whole document as before; restoring it gives the same rows, in parts */
  const bk = (await admin("/api/workspaces/Parts/export?format=2")).data;
  assert.ok(Array.isArray(bk.stores.scans.data) && Array.isArray(bk.stores.scans.links), "backup in the form backups have always had");
  assert.deepEqual(logical(bk.stores.scans), after);
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Parts Copy" } })).status, 201);
  assert.equal((await admin("/api/workspaces/Parts%20Copy/import", { method: "POST", body: bk })).status, 200);
  assert.deepEqual(logical((await auditor("/api/stores/Parts%20Copy/scans?parts=1")).data.data), after);
  assert.equal((await q("SELECT count(*)::int n FROM vl_scan_parts WHERE workspace = 'Parts Copy'"))[0].n, 3);
  /* "Clear all data" (null) drops the parts; deleting a workspace drops them too */
  assert.equal((await put(admin, "scans", null, 7)).status, 200);
  assert.equal((await q("SELECT count(*)::int n FROM vl_scan_parts WHERE workspace = 'Parts'"))[0].n, 0);
  assert.equal((await admin("/api/workspaces/Parts%20Copy", { method: "DELETE" })).status, 200);
  assert.equal((await q("SELECT count(*)::int n FROM vl_scan_parts WHERE workspace = 'Parts Copy'"))[0].n, 0);
}

step("R-1/N9: a workspace past 64 MB saves scan by scan, edits, deletes, backs up and restores");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Huge" } })).status, 201);
  const U = "/api/stores/Huge/scans";
  const pad = "x".repeat(1500);
  const rowsOf = (batch) => Array.from({ length: 10000 }, (_, i) => ({ id: batch + "-" + i, batch, host: "h" + (i % 50), key: "h" + (i % 50) + "|" + i, name: "F" + i, sev: "medium", desc: pad }));
  const batches = [];
  let runs = [];
  for (let n = 1; n <= 5; n++) {
    batches.push({ id: n, date: "2026-11-1" + n, label: "Scan " + n });
    runs = runs.concat([[String(n), 10000]]);
    const r = await admin(U, { method: "PUT", body: { data: { v: 2, keyV: 2, seq: n, batches: batches.slice(), runs, parts: { [n]: { data: rowsOf(n) } } }, version: n - 1 } });
    assert.equal(r.status, 200, "scan " + n + ": " + JSON.stringify(r.data).slice(0, 200));
  }
  const text = JSON.stringify((await admin(U)).data);
  assert.ok(text.length > 64 * 1024 * 1024, "the workspace is past 64 MB (" + text.length + " bytes)");
  assert.equal(JSON.parse(text).data.data.length, 50000);
  /* the same document sent whole, as before R-1, is over the limit */
  assert.equal((await admin(U, { method: "PUT", body: { data: JSON.parse(text).data, version: 5 } })).status, 413);
  /* renaming a scan sends no rows; deleting one sends none either */
  const renamed = batches.map((x) => (x.id === 2 ? Object.assign({}, x, { label: "Second" }) : x));
  assert.equal((await admin(U, { method: "PUT", body: { data: { v: 2, keyV: 2, seq: 5, batches: renamed, runs, parts: {} }, version: 5 } })).status, 200);
  const bk = (await admin("/api/workspaces/Huge/export?format=2")).data;
  assert.equal(bk.stores.scans.data.length, 50000);
  assert.equal(bk.stores.scans.batches[1].label, "Second");
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Huge Copy" } })).status, 201);
  const rs = await admin("/api/workspaces/Huge%20Copy/import", { method: "POST", body: bk });
  assert.equal(rs.status, 200, "a backup past 64 MB restores: " + JSON.stringify(rs.data).slice(0, 200));
  assert.equal((await admin("/api/stores/Huge%20Copy/scans")).data.data.data.length, 50000);
  assert.equal((await admin(U, { method: "PUT", body: { data: { v: 2, keyV: 2, seq: 5, batches: renamed.slice(1), runs: runs.slice(1), parts: {} }, version: 6 } })).status, 200);
  assert.equal((await admin(U)).data.data.data.length, 40000);
  for (const w of ["Huge", "Huge%20Copy"]) assert.equal((await admin("/api/workspaces/" + w, { method: "DELETE" })).status, 200);
}

step("scale stage 2: the server works out each finding's current state from the stores after every save");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Derived" } })).status, 201);
  const U = "/api/stores/Derived/";
  const put = (name, data, version) => admin(U + name, { method: "PUT", body: { data, version } });
  const st = async () => (await admin("/api/ws/Derived/derived?wait=1")).data;
  const b = (id, scope) => ({ id, date: "2026-12-0" + id, label: "Scan " + id, tools: "Nessus", scope });
  const row = (id, batch, host, sev) => ({ id, batch, host, key: host + "|443|n:" + id, name: "F " + id, sev, cves: [], tool: "Nessus" });
  /* scan 1 finds two issues on a; scan 2 re-scans a without the first (fixed) and finds one on b */
  assert.equal((await put("scans", { v: 2, keyV: 2, seq: 2, batches: [b(1, ["a"]), b(2, ["a", "b"])], data: [row("x", 1, "a", "high"), row("y", 1, "a", "low"), row("y", 2, "a", "low"), row("z", 2, "b", "medium")] }, 0)).status, 200);
  let s1 = await st();
  assert.ok(s1.built && s1.current && !s1.building, JSON.stringify(s1));
  assert.equal(s1.findings, 3);
  const rows = async () => Object.fromEntries((await q("SELECT key, lifecycle, active, gov_state FROM vl_findings WHERE workspace = 'Derived'")).map((r) => [r.key, r]));
  let r = await rows();
  assert.equal(r["a|443|n:x"].lifecycle, "Fixed");
  assert.equal(r["a|443|n:x"].active, 0);
  assert.equal(r["a|443|n:y"].active, 1);
  assert.equal(r["b|443|n:z"].active, 1);
  /* a decision changes what is open: a false positive leaves the open list; only its finding is redone */
  assert.equal((await put("policy", { sod: false }, 0)).status, 200);
  const before = (await st()).builtAt;
  assert.equal((await put("remediation", { "b|443|n:z": { state: "fp", approvedBy: "root" } }, 0)).status, 200);
  const s2 = await st();
  assert.ok(s2.current, "current after the decision");
  assert.equal(s2.builtAt, before, "a decision redoes its findings, not the whole workspace");
  r = await rows();
  assert.equal(r["b|443|n:z"].active, 0);
  assert.equal(r["b|443|n:z"].gov_state, "fp");
  /* an analyst's vector changes the score; the update equals what a full build gives */
  assert.equal((await put("remediation", { "b|443|n:z": { state: "fp", approvedBy: "root" }, "a|443|n:y": { cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } }, 1)).status, 200);
  await st();
  const one = (await q("SELECT row, risk, sev FROM vl_findings WHERE workspace = 'Derived' AND key = 'a|443|n:y'"))[0];
  assert.equal(JSON.parse(one.row).cvss, 9.8);
  assert.equal(one.sev, "critical");
  assert.equal((await put("assets", {}, 0)).status, 200);
  const s2b = await st();
  assert.notEqual(s2b.builtAt, before, "an asset change rebuilds everything");
  const full = (await q("SELECT row, risk, sev FROM vl_findings WHERE workspace = 'Derived' AND key = 'a|443|n:y'"))[0];
  const canonOf = (v) => JSON.stringify(Object.fromEntries(Object.entries(v).sort()));
  assert.equal(canonOf(JSON.parse(full.row)), canonOf(JSON.parse(one.row)), "decision update = full build");
  assert.equal(full.risk, one.risk);
  /* stage 3: counted, filtered and paged on the server */
  const sm = (await auditor("/api/ws/Derived/summary")).data;
  assert.equal(sm.active, 1, JSON.stringify(sm));
  assert.equal(sm.parked, 1);
  assert.equal(sm.fixed, 1);
  assert.equal(sm.bySev.critical, 1, "the analyst vector made y critical");
  assert.equal(sm.top.length, 1);
  assert.equal(sm.top[0].key, "a|443|n:y");
  assert.equal(typeof sm.threat, "number");
  const all = (await auditor("/api/ws/Derived/findings?state=all&sort=name&limit=2")).data;
  assert.equal(all.total, 3);
  assert.deepEqual(all.rows.map((x) => x.name), ["F x", "F y"]);
  assert.ok(!("desc" in all.rows[0]) && !("refs" in all.rows[0]), "lists carry no long fields");
  const page2 = (await auditor("/api/ws/Derived/findings?state=all&sort=name&limit=2&offset=2")).data;
  assert.deepEqual(page2.rows.map((x) => x.name), ["F z"]);
  assert.equal((await auditor("/api/ws/Derived/findings?state=parked")).data.rows[0].key, "b|443|n:z");
  assert.equal((await auditor("/api/ws/Derived/findings?state=all&q=" + encodeURIComponent("n:y"))).data.total, 1);
  assert.equal((await auditor("/api/ws/Derived/findings?state=all&q=" + encodeURIComponent("%"))).data.total, 0, "% is searched as text");
  assert.equal((await auditor("/api/ws/Derived/findings?state=all&sev=critical,medium")).data.total, 2);
  assert.equal((await auditor("/api/ws/Derived/findings?sev=urgent")).status, 400);
  assert.equal((await auditor("/api/ws/Derived/findings?sort=x;drop")).status, 400);
  assert.equal((await auditor("/api/ws/Derived/findings?state=x")).status, 400);
  const oneF = (await auditor("/api/ws/Derived/findings/" + encodeURIComponent("a|443|n:x"))).data;
  assert.equal(oneF.row.lifecycle, "Fixed");
  assert.deepEqual(oneF.finding.history, [[1, "New"], [2, "Fixed"]]);
  assert.equal((await auditor("/api/ws/Derived/findings/nope")).status, 404);
  assert.equal((await auditor("/api/ws/Derived/derived")).status, 200);
  /* restore rebuilds; deleting the workspace removes its derived rows */
  const bk = (await admin("/api/workspaces/Derived/export?format=2")).data;
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Derived Copy" } })).status, 201);
  assert.equal((await admin("/api/workspaces/Derived%20Copy/import", { method: "POST", body: bk })).status, 200);
  const s3 = (await admin("/api/ws/Derived%20Copy/derived?wait=1")).data;
  assert.ok(s3.current && s3.findings === 3, JSON.stringify(s3));
  for (const w of ["Derived", "Derived%20Copy"]) assert.equal((await admin("/api/workspaces/" + w, { method: "DELETE" })).status, 200);
  assert.equal((await q("SELECT count(*)::int n FROM vl_findings WHERE workspace LIKE 'Derived%'"))[0].n, 0);
  assert.equal((await q("SELECT count(*)::int n FROM vl_derived WHERE workspace LIKE 'Derived%'"))[0].n, 0);
}

step("LB3: a finding key too long for an index entry still builds, lists, opens and takes a decision");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Long Key" } })).status, 201);
  const longKey = "h|1|n:" + Array.from({ length: 5000 }, (_, i) => String.fromCharCode(33 + ((i * 7919) % 90))).join("");
  const U = "/api/stores/Long%20Key/";
  const put = (name, data, version) => admin(U + name, { method: "PUT", body: { data, version } });
  assert.equal((await put("policy", { sod: false }, 0)).status, 200);
  assert.equal((await put("scans", { v: 2, keyV: 2, seq: 1, batches: [{ id: 1, date: "2026-12-01", label: "s", tools: "Nessus", scope: ["h"] }], data: [{ id: "l1", batch: 1, host: "h", key: longKey, name: "Long", sev: "low", cves: [], tool: "Nessus" }] }, 0)).status, 200);
  const st = (await admin("/api/ws/Long%20Key/derived?wait=1")).data;
  assert.ok(st.current && st.findings === 1, JSON.stringify(st));
  assert.equal((await admin("/api/ws/Long%20Key/findings?state=all")).data.total, 1);
  assert.equal((await admin("/api/ws/Long%20Key/findings/" + encodeURIComponent(longKey))).status, 200);
  assert.equal((await put("remediation", { [longKey]: { state: "fp", approvedBy: "root" } }, 0)).status, 200);
  await admin("/api/ws/Long%20Key/derived?wait=1");
  assert.equal((await admin("/api/ws/Long%20Key/findings?state=parked")).data.total, 1, "the decision reached the long key");
  assert.equal((await admin("/api/workspaces/Long%20Key", { method: "DELETE" })).status, 200);
}

step("scale stage 4: an import into a workspace shown from the server goes up in pieces and is saved all or nothing");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Pieces" } })).status, 201);
  const B = "/api/ws/Pieces/uploads";
  const row = (id, host) => ({ id, host, port: "443", name: "F " + id, sev: "high", cves: [], tool: "Nessus", pluginId: "nessus:" + id });
  const bat = (date, file) => ({ label: "Scan " + date, date, tool: "Nessus", file, files: [file], digests: ["d-" + file], scope: ["10.0.0.1"], scopeBy: { nessus: ["10.0.0.1"] } });
  assert.equal((await auditor(B, { method: "POST", body: {} })).status, 403, "an auditor can't import");
  const up = (await lead(B, { method: "POST", body: {} })).data.id;
  const rows = (step, seq, r) => lead(B + "/" + up + "/rows", { method: "POST", body: { step, seq, rows: r } });
  assert.equal((await rows(0, 0, [row("a", "10.0.0.1"), row("b", "app.lan")])).status, 200);
  assert.equal((await rows(0, 1, [row("c", "10.0.0.1")])).status, 200, "a second piece of the same scan");
  assert.equal((await rows(1, 0, [row("d", "10.0.0.1")])).status, 200);
  assert.equal((await rows(1, 1, [null])).status, 400, "broken rows are refused");
  assert.equal((await admin(B + "/" + up + "/rows", { method: "POST", body: { step: 0, seq: 9, rows: [row("x", "h")] } })).status, 404, "someone else's upload");
  const commit = (body) => lead(B + "/" + up + "/commit", { method: "POST", body });
  const steps = [
    { batch: bat("2026-12-01", "a.nessus"), mode: "new", aliases: [["app.lan", "10.0.0.2"]], vex: [] },
    { batch: bat("2026-12-02", "b.nessus"), mode: "new", aliases: [], vex: [{ cve: "CVE-2021-0001", product: "pkg:npm/x@1.0.0", status: "not_affected" }] },
  ];
  assert.equal((await commit({ version: 5, steps })).status, 409, "a stale scans version");
  assert.equal((await commit({ version: 0, steps: [Object.assign({}, steps[0], { batch: Object.assign({}, steps[0].batch, { date: "yesterday" }) })] })).status, 400, "a scan without a date is refused");
  assert.equal((await lead("/api/stores/Pieces/scans")).data.version, 0, "nothing from a refused commit is visible");
  const c = await commit({ version: 0, steps, audit: [{ action: "IMPORT", detail: "4 findings from 2 files" }] });
  assert.equal(c.status, 200, JSON.stringify(c.data));
  assert.equal(c.data.findings, 4);
  assert.deepEqual(c.data.head.runs, [["1", 2], ["1#2", 1], ["2", 1]], "one stored part per piece");
  assert.deepEqual(c.data.head.batches.map((x) => [x.id, x.date, x.tools, x.digests[0], x.importedBy]), [[1, "2026-12-01", "Nessus", "d-a.nessus", "lead"], [2, "2026-12-02", "Nessus", "d-b.nessus", "lead"]]);
  const whole = (await lead("/api/stores/Pieces/scans")).data.data;
  assert.deepEqual(whole.data.map((x) => [x.batch, x.host, x.id.length > 0, !!x.key]), [[1, "10.0.0.1", true, true], [1, "10.0.0.2", true, true], [1, "10.0.0.1", true, true], [2, "10.0.0.1", true, true]], "rows in order; the file's alias applied");
  assert.deepEqual((await lead("/api/stores/Pieces/aliases")).data.data, { "app.lan": "10.0.0.2" });
  assert.equal((await lead("/api/stores/Pieces/vex")).data.data.length, 1, "VEX statements saved");
  const aud = (await admin("/api/audit/Pieces")).data.entries.map((e) => e.action);
  assert.ok(aud.includes("STORE_UPDATE") && aud.includes("IMPORT"), JSON.stringify(aud));
  assert.equal((await lead(B + "/" + up + "/commit", { method: "POST", body: { version: c.data.versions.scans, steps } })).status, 404, "an upload commits once");
  const st = (await admin("/api/ws/Pieces/derived?wait=1")).data;
  assert.ok(st.current && st.rawRows === 4, JSON.stringify(st));
  /* a later rename in server mode keeps every piece of a scan (the head's runs, filtered by scan id) */
  const head = c.data.head;
  const ren = await admin("/api/stores/Pieces/scans", { method: "PUT", body: { data: { v: 2, keyV: 2, seq: head.seq, batches: head.batches.map((x) => (x.id === 1 ? Object.assign({}, x, { label: "renamed" }) : x)), runs: head.runs, parts: {} }, version: c.data.versions.scans } });
  assert.equal(ren.status, 200, JSON.stringify(ren.data));
  assert.equal((await lead("/api/stores/Pieces/scans")).data.data.data.length, 4);
  /* scale design stage 6: the backup streams (format 3: a header line, one line per scan part and evidence set, an
     end line) and restores exactly; a cut-short or damaged file restores nothing */
  const eK = whole.data[0].key;
  assert.equal((await lead("/api/evidence/Pieces/" + encodeURIComponent(eK), { method: "PUT", body: { data: [{ url: samplePng, name: "p.png" }], version: 0 } })).status, 200);
  const txt = (await admin("/api/workspaces/Pieces/export", { text: true })).data;
  const L = txt.trim().split("\n").map((x) => JSON.parse(x));
  assert.equal(L[0].format, 3);
  assert.equal(L[0].evidence, undefined, "evidence isn't in the header");
  assert.deepEqual(L[0].stores.scans.runs, head.runs, "the head as stored");
  assert.deepEqual(L.filter((x) => x.part).map((x) => x.part).sort(), ["1", "1#2", "2"]);
  const { sha256: endSha, ...endRest } = L[L.length - 1];
  assert.deepEqual(endRest, { end: true, parts: 3, evidence: 1 });
  assert.match(endSha, /^[0-9a-f]{64}$/, "S3: the end line carries a SHA-256 of the lines before it");
  const parts = async (w) => (await q("SELECT part, value FROM vl_scan_parts WHERE workspace = $1 ORDER BY part", [w])).map((r) => [r.part, JSON.parse(r.value)]);
  const mk = async (w) => assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: w } })).status, 201);
  const restore = (w, body) => admin("/api/workspaces/" + encodeURIComponent(w) + "/import", { method: "POST", body });
  await mk("Pieces Copy");
  const rc = await restore("Pieces Copy", txt);
  assert.equal(rc.status, 200, JSON.stringify(rc.data));
  assert.deepEqual(await parts("Pieces Copy"), await parts("Pieces"), "every part as it was");
  assert.deepEqual((await admin("/api/stores/Pieces%20Copy/scans")).data.data.data, (await admin("/api/stores/Pieces/scans")).data.data.data);
  assert.equal((await admin("/api/evidence/Pieces%20Copy/" + encodeURIComponent(eK))).data.data.length, 1, "evidence restored");
  /* damaged files: no end line, a broken line, a row in another scan's part, an order that doesn't match the parts */
  const back = (ls) => ls.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join("\n") + "\n";
  /* a backup from before S3 (no checksum), so each damage below meets its own check */
  const old = (ls) => ls.map((x) => (x && x.end ? { end: true, parts: x.parts, evidence: x.evidence } : x));
  await mk("Pieces Bad");
  const pi = L.findIndex((x) => x.part === "2");
  const wrongPart = L.map((x, i) => (i === pi ? { part: "1", value: x.value } : x));
  const badRuns = L.map((x, i) => (i ? x : Object.assign({}, x, { stores: Object.assign({}, x.stores, { scans: Object.assign({}, x.stores.scans, { runs: [["1", 3], ["1#2", 1], ["2", 1]] }) }) })));
  for (const [what, body] of [
    ["cut short", back(L.slice(0, -1))],
    ["broken line", back(old(L.slice(0, 2).concat(['{"part":"2","value":'], L.slice(3))))],
    ["row in another part", back(old(wrongPart))],
    ["order and parts disagree", back(old(badRuns))],
    ["edited by hand (S3)", back(L.map((x, i) => (i === pi ? JSON.parse(JSON.stringify(x).replace(/"sev":"[a-z]+"/, '"sev":"info"')) : x)))],
    ["checksum removed from the header's side (S3)", back(L.map((x, i) => (i ? x : Object.assign({}, x, { exportedAt: "2020-01-01T00:00:00.000Z" }))))],
  ]) {
    const r = await restore("Pieces Bad", body);
    assert.equal(r.status, 400, what + ": " + JSON.stringify(r.data));
  }
  assert.match((await restore("Pieces Bad", back(L.map((x, i) => (i === pi ? JSON.parse(JSON.stringify(x).replace(/"sev":"[a-z]+"/, '"sev":"info"')) : x))))).data.error, /checksum/);
  assert.equal((await admin("/api/stores/Pieces%20Bad/scans")).data.version, 0, "nothing restored from a damaged file");
  /* the same file saved with CRLF line ends is the same backup */
  assert.equal((await restore("Pieces Bad", txt.replace(/\n/g, "\r\n"))).status, 200, "CRLF");
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_uploads WHERE workspace = 'Pieces Bad'"))[0].n, 0, "nothing left staged");
  /* a backup holding less: 409 with the staged file, confirmed without sending it again; the safety copy streams too
     and puts everything back */
  const less = L.filter((x) => x.part !== "2").map((x, i) =>
    i ? (x.end ? { end: true, parts: 2, evidence: 1 } : x) : Object.assign({}, x, { stores: Object.assign({}, x.stores, { scans: Object.assign({}, x.stores.scans, { runs: [["1", 2], ["1#2", 1]] }) }) }),
  );
  const r1 = await restore("Pieces Copy", back(less));
  assert.equal(r1.status, 409, JSON.stringify(r1.data));
  assert.equal(r1.data.code, "restore_shrinks");
  assert.ok(r1.data.staged);
  assert.equal((await lead("/api/workspaces/Pieces%20Copy/import", { method: "POST", body: { staged: r1.data.staged, allowShrink: true } })).status, 403);
  const r2 = await restore("Pieces Copy", { staged: r1.data.staged, allowShrink: true });
  assert.equal(r2.status, 200, JSON.stringify(r2.data));
  assert.equal((await admin("/api/stores/Pieces%20Copy/scans")).data.data.data.length, 3);
  assert.equal((await restore("Pieces Copy", { staged: r1.data.staged, allowShrink: true })).status, 404, "a staged file restores once");
  const sc3 = (await admin("/api/workspaces/Pieces%20Copy/safety/" + r2.data.safetyId, { text: true })).data;
  assert.equal(JSON.parse(sc3.split("\n")[0]).format, 3);
  assert.equal((await restore("Pieces Copy", sc3)).status, 200);
  assert.deepEqual(await parts("Pieces Copy"), await parts("Pieces"), "the safety copy put every part back");
  /* the older one-document form still restores */
  const f2 = (await admin("/api/workspaces/Pieces/export?format=2")).data;
  assert.equal(f2.format, 2);
  await mk("Pieces Old");
  assert.equal((await restore("Pieces Old", f2)).status, 200);
  assert.deepEqual((await admin("/api/stores/Pieces%20Old/scans")).data.data.data, (await admin("/api/stores/Pieces/scans")).data.data.data);
  for (const w of ["Pieces Copy", "Pieces Bad", "Pieces Old"]) assert.equal((await admin("/api/workspaces/" + encodeURIComponent(w), { method: "DELETE" })).status, 200);
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_restore_safety_parts"))[0].n, 0, "safety copies' rows go with the workspace");
  /* a host alias a file teaches moves the stored rows too (server/fold.mjs, after a safety copy) and the scan's scope
     names the new host: one finding, open, first seen on the older scan, never a false Fixed under the old name */
  const one = async (r, b, al) => {
    const u = (await lead(B, { method: "POST", body: {} })).data.id;
    assert.equal((await lead(B + "/" + u + "/rows", { method: "POST", body: { step: 0, seq: 0, rows: [r] } })).status, 200);
    const v = (await lead("/api/stores/Pieces/scans")).data.version;
    const cm = await lead(B + "/" + u + "/commit", { method: "POST", body: { version: v, steps: [{ batch: b, mode: "new", aliases: al, vex: [] }] } });
    assert.equal(cm.status, 200, JSON.stringify(cm.data));
    return cm.data;
  };
  const webBat = (date) => Object.assign(bat(date, "w-" + date + ".nessus"), { scope: ["web.lan"], scopeBy: { nessus: ["web.lan"] } });
  await one(row("w", "web.lan"), webBat("2026-12-03"), []);
  const c2 = await one(row("w", "web.lan"), webBat("2026-12-04"), [["web.lan", "10.0.0.9"]]);
  assert.deepEqual(c2.head.batches[c2.head.batches.length - 1].scope, ["10.0.0.9"], "the scope names the host the rows were filed under");
  assert.deepEqual(c2.head.batches[c2.head.batches.length - 1].scopeBy, { nessus: ["10.0.0.9"] });
  await admin("/api/ws/Pieces/derived?wait=1");
  const act = await q("SELECT host, active, first_seen FROM vl_findings WHERE workspace = 'Pieces' AND host IN ('web.lan', '10.0.0.9') ORDER BY host");
  assert.deepEqual(act.map((r) => [r.host, +r.active, r.first_seen]), [["10.0.0.9", 1, "2026-12-03"]], "the stored finding moved to the new name, open, with its history");
  assert.equal(c2.moved.findings, 1);
  assert.equal((await admin("/api/workspaces/Pieces/safety")).data[0].reason, "before moving findings to new host names");
  /* a decision saved while the build is older than the stored scans reads their parts one at a time, only the keys
     it decides, and gets the same facts as from the whole document */
  await q("DELETE FROM vl_derived WHERE workspace = 'Pieces'");
  const all = findingFacts(await scanDoc(q, "Pieces"));
  const some = [...all.keys()].slice(0, 3).concat(["no-such-key"]);
  const got = await factsFor(q, "Pieces", some);
  assert.deepEqual([...got.entries()].sort(), [...all.entries()].filter(([k]) => some.includes(k)).sort());
  assert.equal((await admin("/api/workspaces/Pieces", { method: "DELETE" })).status, 200);
}

step("PERF1: an import's stores and audit entries are saved in one transaction, all or nothing");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Together" } })).status, 201);
  const T = "/api/stores/Together";
  const together = (api, stores, audit) => api(T, { method: "PUT", body: { stores, audit } });
  const auditN = async () => (await admin("/api/audit/Together?limit=1")).data.total;
  const kG = "acme/app||grype:GO-2026-0001:golang.org/x/crypto",
    kN = "10.0.0.7|443|nessus:1";
  const rowG = { id: "g", batch: 1, host: "acme/app", key: kG, name: "golang.org/x/crypto GO-2026-0001", pluginId: "grype:GO-2026-0001:golang.org/x/crypto", tool: "Grype", sev: "high", cves: [] };
  const rowN = { id: "n", batch: 1, host: "10.0.0.7", key: kN, name: "Old TLS", pluginId: "nessus:1", tool: "Nessus", sev: "medium", cves: [] };
  const scans1 = { v: 2, keyV: 2, seq: 1, batches: [{ id: 1, date: "2026-12-01", label: "Scan 2026-12-01" }], data: [rowG, rowN] };
  const nStart = await auditN();
  const stmt = { cve: "GO-2026-0001", product: "pkg:golang/golang.org/x/crypto", status: "not_affected", justification: "vulnerable_code_not_in_execute_path", at: "2026-12-01T00:00:00.000Z" };
  /* a VEX statement that names the scanner's rule ID (no CVE on the finding) covers it, as the client matches it (N17);
     the statement is saved in the same request, before the governance that relies on it */
  const ok = await together(
    admin,
    {
      scans: { data: scans1, version: 0 },
      vex: { data: [stmt], version: 0 },
      remediation: { data: { [kG]: { state: "fp", by: "VEX", vexId: stmt.cve + "|" + stmt.product, reason: "VEX not_affected" } }, version: 0 },
    },
    [{ action: "IMPORT", detail: "2 findings from a.json as Scan 2026-12-01" }, { action: "VEX", detail: "1 statements stored" }],
  );
  assert.equal(ok.status, 200, "one-request import refused: " + JSON.stringify(ok.data));
  assert.deepEqual(ok.data.versions, { scans: 1, vex: 1, remediation: 1 });
  assert.deepEqual(ok.data.entries.map((e) => e.action), ["IMPORT", "VEX"]);
  const saved = (await admin(T)).data;
  assert.equal(saved.remediation.data[kG].state, "fp");
  const n0 = await auditN();
  assert.equal(n0 - nStart, 6, "three store updates, the server's FP-VEX decision entry, two client entries");
  /* someone saved vex since (version 1): 409 for the whole request, naming the store; the scans part isn't kept */
  const scans2 = Object.assign({}, scans1, { seq: 2, batches: scans1.batches.concat([{ id: 2, date: "2026-12-02", label: "Scan 2" }]), data: scans1.data.concat([Object.assign({}, rowN, { id: "n2", batch: 2 })]) });
  const stale = await together(admin, { scans: { data: scans2, version: 1 }, vex: { data: [stmt, stmt], version: 0 } }, [{ action: "IMPORT", detail: "x" }]);
  assert.equal(stale.status, 409);
  assert.equal(stale.data.store, "vex");
  assert.equal((await admin(T)).data.scans.version, 1, "a refused import keeps nothing");
  assert.equal(await auditN(), n0, "no audit entry for an import that wasn't saved");
  /* a later store's check refuses (a lead can't dismiss a finding herself): the scans saved before it roll back */
  const leadTry = await together(lead, { scans: { data: scans2, version: 1 }, remediation: { data: { [kG]: saved.remediation.data[kG], [kN]: { state: "fp", approvedBy: "lead", reason: "x" } }, version: 1 } }, []);
  assert.equal(leadTry.status, 403);
  assert.equal(leadTry.data.store, "remediation");
  assert.equal((await admin(T)).data.scans.version, 1, "scans rolled back with the refused governance");
  /* the server's own audit actions can't come in this way either; nothing is saved */
  const forged = await together(admin, { scans: { data: scans2, version: 1 } }, [{ action: "STORE_UPDATE", detail: "fake" }]);
  assert.equal(forged.status, 403);
  assert.equal((await admin(T)).data.scans.version, 1);
  assert.equal((await auditor(T, { method: "PUT", body: { stores: { scans: { data: scans2, version: 1 } } } })).status, 403, "auditors can't import");
  assert.equal((await together(admin, { prefs: { data: {}, version: 0 } })).status, 404, "prefs are saved on their own route");
  assert.equal((await together(admin, {})).status, 400);
  /* and the same import by a lead, against current versions, goes through */
  const fine = await together(lead, { scans: { data: scans2, version: 1 } }, [{ action: "IMPORT", detail: "1 findings from b.nessus as Scan 2" }]);
  assert.equal(fine.status, 200, JSON.stringify(fine.data));
  assert.equal(fine.data.versions.scans, 2);
  assert.equal(await auditN(), n0 + 2);
  /* an approved report goes back to review with the import, in the same transaction, for a lead too */
  for (const [api, who] of [[admin, "admin"], [lead, "lead"]]) {
    const W2 = "Together " + who;
    assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: W2 } })).status, 201);
    const U = "/api/stores/" + encodeURIComponent(W2);
    /* approved by an admin who didn't edit it: the engagement is written by another admin first */
    assert.equal((await lead(U + "/engagement", { method: "PUT", body: { data: { status: "In review", client: "Acme" }, version: 0 } })).status, 200);
    const ap = await admin(U + "/engagement", { method: "PUT", body: { data: { status: "Approved", client: "Acme", approvedBy: "root", approvedAt: "2026-12-01" }, version: 1 } });
    assert.equal(ap.status, 200, JSON.stringify(ap.data));
    const back = { status: "In review", client: "Acme", approvedBy: "", approvedAt: "" };
    /* refused part (stale scans): the report stays approved */
    const bad = await api(U, { method: "PUT", body: { stores: { scans: { data: scans1, version: 5 }, engagement: { data: back, version: 2 } }, audit: [{ action: "REPORT", detail: "Approved report back to review" }] } });
    assert.equal(bad.status, 409, who);
    assert.equal((await api(U)).data.engagement.data.status, "Approved", who + ": nothing kept");
    const r = await api(U, { method: "PUT", body: { stores: { scans: { data: scans1, version: 0 }, engagement: { data: back, version: 2 } }, audit: [{ action: "IMPORT", detail: "2 findings" }, { action: "REPORT", detail: "Approved report back to review" }] } });
    assert.equal(r.status, 200, who + ": " + JSON.stringify(r.data));
    assert.deepEqual(r.data.versions, { scans: 1, engagement: 3 });
    const got = (await api(U)).data;
    assert.equal(got.engagement.data.status, "In review");
    const acts = (await admin("/api/audit/" + encodeURIComponent(W2) + "?limit=20")).data.entries.map((e) => e.action);
    assert.ok(acts.includes("REPORT_WITHDRAWN") && acts.includes("REPORT"), who + ": withdrawal logged: " + acts);
  }
}

step("S1/S2: decision entries are written by the server from what changed; the browser can't write them");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Decisions" } })).status, 201);
  const D = "/api/stores/Decisions", A = "/api/audit/Decisions";
  for (const action of ["ACCEPT-APPROVE", "FP-APPROVE", "POLICY", "UNDO", "PATCH", "REVOKE"])
    for (const api of [lead, admin])
      assert.equal((await api(A, { method: "POST", body: { action, detail: "Approved by the CISO", ref: "h|1" } })).status, 403, action + " posted from the browser");
  assert.equal((await lead(A, { method: "POST", body: { action: "NOTE", detail: "a note" } })).status, 201, "other entries still go through");
  const key = "10.1.1.1|443|nessus:77";
  const scans = { v: 2, keyV: 2, seq: 1, batches: [{ id: 1, date: "2026-12-01", label: "Scan 1" }], data: [{ id: "x", batch: 1, host: "10.1.1.1", key, name: "Expired TLS certificate", sev: "medium", cves: [] }] };
  assert.equal((await admin(D + "/scans", { method: "PUT", body: { data: scans, version: 0 } })).status, 200);
  const last = async (n) => (await admin(A + "?limit=" + n)).data.entries;
  /* a lead asks; an administrator approves; a status change; each names the finding and the change */
  assert.equal((await lead(D + "/remediation", { method: "PUT", body: { data: { [key]: { state: "requested", requestedState: "fp", requestedBy: "lead", reason: "Internal test host" } }, version: 0 } })).status, 200);
  let e = (await last(2)).find((x) => x.action === "FP-REQUEST");
  assert.ok(e, "the request is logged by the server");
  assert.equal(e.user, "lead");
  assert.match(e.detail, /Expired TLS certificate on 10\.1\.1\.1/);
  assert.match(e.detail, /state — → requested/);
  assert.equal(e.ref, key);
  const approve = await admin(D + "/remediation", { method: "PUT", body: { data: { [key]: { state: "fp", requestedState: "fp", requestedBy: "lead", reason: "Internal test host", approvedBy: "root" } }, version: 1 } });
  assert.equal(approve.status, 200, JSON.stringify(approve.data));
  e = (await last(2)).find((x) => x.action === "FP-APPROVE");
  assert.ok(e && /state requested → fp/.test(e.detail) && /approvedBy — → root/.test(e.detail), "approval logged with the change");
  assert.equal((await lead(D + "/remediation", { method: "PUT", body: { data: { [key]: { state: "fp", requestedState: "fp", requestedBy: "lead", reason: "Internal test host", approvedBy: "root", status: "In Progress" } }, version: 2 } })).status, 200);
  e = (await last(2)).find((x) => x.action === "PATCH");
  assert.ok(e && /status — → In Progress/.test(e.detail) && e.user === "lead", "a status change is logged by the server");
  /* S3: made-up statuses and "fixed" without Remediated are refused; marking remediated is logged with who */
  const g = { state: "fp", requestedState: "fp", requestedBy: "lead", reason: "Internal test host", approvedBy: "root", status: "In Progress" };
  for (const bad of [{ status: "closed" }, { status: "resolved" }, { status: "fixed" }, { fixed: true }, { fixed: "yes", status: "Remediated" }]) {
    const r = await lead(D + "/remediation", { method: "PUT", body: { data: { [key]: Object.assign({}, g, bad) }, version: 3 } });
    assert.equal(r.status, 400, "accepted " + JSON.stringify(bad));
  }
  assert.equal((await lead(D + "/remediation", { method: "PUT", body: { data: { [key]: Object.assign({}, g, { status: "Remediated", fixed: true, fixedAt: "2026-12-30T00:00:00Z" }) }, version: 3 } })).status, 200);
  e = (await last(2)).find((x) => x.action === "PATCH");
  assert.ok(e && e.user === "lead" && /fixed — → true/.test(e.detail) && /status In Progress → Remediated/.test(e.detail), "who marked it remediated is logged");
  /* the policy's entry says what changed */
  assert.equal((await admin(D + "/policy", { method: "PUT", body: { data: { sod: false }, version: 0 } })).status, 200);
  e = (await last(2)).find((x) => x.action === "POLICY");
  assert.ok(e && /sod — → false/.test(e.detail), "policy change logged");
  const v = await admin(A + "/verify");
  assert.equal(v.data.ok, true, "the chain verifies");
}

step("D8: a restored backup keeps who may open the workspace");
{
  const mk = (name, restricted) => admin("/api/workspaces", { method: "POST", body: restricted ? { name, restricted: true } : { name } });
  assert.equal((await mk("Private Src", true)).status, 201);
  assert.equal((await admin("/api/workspaces/Private%20Src/members", { method: "POST", body: { username: "lead" } })).status, 201);
  assert.equal((await admin("/api/stores/Private%20Src/goals", { method: "PUT", body: { data: [{ g: 1 }], version: 0 } })).status, 200);
  const bk = (await admin("/api/workspaces/Private%20Src/export?format=2")).data;
  assert.equal(bk.access.restricted, true);
  assert.ok(bk.access.members.includes("lead"));
  assert.equal((await auditor("/api/stores/Private%20Src")).status, 403);
  /* into a new, open workspace: closed again, with its members back */
  assert.equal((await mk("Restored Copy")).status, 201);
  assert.equal((await auditor("/api/stores/Restored%20Copy")).status, 200, "open before the restore");
  const r1 = await admin("/api/workspaces/Restored%20Copy/import", { method: "POST", body: bk });
  assert.equal(r1.status, 200);
  assert.equal((await auditor("/api/stores/Restored%20Copy")).status, 403, "an outsider is kept out");
  assert.deepEqual((await lead("/api/stores/Restored%20Copy")).data.goals.data, [{ g: 1 }], "a member gets in");
  /* an older backup with no member list: administrators only, and the response says so */
  assert.equal((await mk("Old Copy")).status, 201);
  const old = Object.assign({}, bk);
  delete old.access;
  const r2 = await admin("/api/workspaces/Old%20Copy/import", { method: "POST", body: old });
  assert.match(r2.data.accessNote, /open only to administrators/);
  assert.equal((await auditor("/api/stores/Old%20Copy")).status, 403);
  assert.equal((await lead("/api/stores/Old%20Copy")).status, 403);
  assert.equal((await admin("/api/stores/Old%20Copy")).status, 200);
  /* a member without an account here is named; a restore never opens a closed workspace */
  const ghost = Object.assign({}, bk, { access: { restricted: false, members: ["ghost-user"] } });
  const r3 = await admin("/api/workspaces/Old%20Copy/import", { method: "POST", body: ghost });
  assert.match(r3.data.accessNote, /ghost-user/);
  assert.equal((await auditor("/api/stores/Old%20Copy")).status, 403, "still closed");
  const au = (await admin("/api/audit/Restored%20Copy")).data.entries.find((e) => e.action === "RESTORE");
  assert.match(au.detail, /members restored/);
}

step("D9: a workspace backup carries triage, approvals, tickets, re-tests, scan records and the audit history");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Src9" } })).status, 201);
  assert.equal(
    (await admin("/api/scans", { method: "POST", body: { workspace: "Src9", scanner: "Nessus", findings: [{ title: "Weak TLS\u0000", host: "HOST-0009", severity: "high", cvss: 7.5 }, { title: "Old SSH", host: "HOST-0009", severity: "medium", cvss: 5 }] } })).status,
    201,
  );
  const scanId = (await q("SELECT id FROM vl_scans WHERE workspace = 'Src9'"))[0].id;
  const t = "2026-12-01T00:00:00.000Z";
  await q("INSERT INTO vl_triage_runs (id, workspace, scan_id, user_id, status, strategy, finding_count, completed_count, needs_review_count, started_at, completed_at) VALUES ('run9', 'Src9', $1, 'u', 'completed', 'full', 2, 2, 0, $2, $2)", [scanId, t]);
  await q("INSERT INTO vl_triage_results (id, run_id, finding_id, workspace, risk_score, priority_tier, ssvc_decision, justification, enrichment_json, remediation_json, created_at) VALUES ('res9', 'run9', 'HOST-0009|443|tls', 'Src9', 80, 'P1', 'Act', 'exposed', '{}', '{}', $1)", [t]);
  await q("INSERT INTO vl_agent_runs (id, run_id, finding_id, workspace, agent, provider, model, input_hash, output_json, created_at) VALUES ('ag9', 'run9', 'HOST-0009|443|tls', 'Src9', 'triage', 'local', 'rules', 'h', '{}', $1)", [t]);
  const ap = (id, status) => q("INSERT INTO vl_approvals (id, workspace, finding_id, triage_run_id, title, severity, asset_ref, ai_reasoning, approver_email, requested_by, status, approve_token_hash, reject_token_hash, token_expires_at, created_at) VALUES ($1, 'Src9', 'HOST-0009|443|tls', 'run9', 'Weak TLS', 'high', 'HOST-0009', 'r', 'mgr@example.com', 'root', $2, 'livehashA', 'livehashR', '2099-01-01T00:00:00.000Z', $3)", [id, status, t]);
  await ap("apP9", "pending");
  await ap("apA9", "approved");
  await q("INSERT INTO vl_tickets (id, workspace, approval_id, finding_id, external_ref, title, body_markdown, created_at) VALUES ('tk9', 'Src9', 'apA9', 'HOST-0009|443|tls', 'VL-9', 'Weak TLS', 'fix it', $1)", [t]);
  await q("INSERT INTO vl_retests (id, workspace, approval_id, finding_id, asset_ref, title, due_at, status, created_at) VALUES ('rt9', 'Src9', 'apA9', 'HOST-0009|443|tls', 'HOST-0009', 'Weak TLS', '2026-01-01T00:00:00.000Z', 'scheduled', $1)", [t]);
  await q("INSERT INTO vl_workflow_executions (id, workspace, workflow_name, approval_id, direction, status, payload_json, created_at) VALUES ('wf9', 'Src9', 'A', 'apA9', 'out', 'ok', '{}', $1)", [t]);
  const count = async (ws) => {
    const o = {};
    for (const tn of ["vl_scans", "vl_redacted_findings", "vl_triage_runs", "vl_triage_results", "vl_agent_runs", "vl_approvals", "vl_tickets", "vl_retests", "vl_workflow_executions"])
      o[tn] = +(await q(`SELECT count(*) AS n FROM ${tn} WHERE workspace = $1`, [ws]))[0].n;
    return o;
  };
  const srcBefore = await count("Src9");
  const srcSum = async () => (await q("SELECT md5(string_agg(id || status, ',' ORDER BY id)) AS h FROM vl_approvals WHERE workspace = 'Src9'"))[0].h;
  const srcHash = await srcSum();
  const bk = (await admin("/api/workspaces/Src9/export?format=2")).data;
  assert.equal(bk.tables.vl_approvals.length, 2);
  assert.ok(!("approve_token_hash" in bk.tables.vl_approvals[0]), "approval link hashes stay out of the file");
  assert.ok(bk.audit.entries.length >= 2, "the audit chain is in the backup");
  /* the same backup into two workspaces: new ids, no collision, the source untouched */
  for (const ws of ["Copy One", "Copy Two"]) {
    assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: ws } })).status, 201);
    const r = await admin("/api/workspaces/" + encodeURIComponent(ws) + "/import", { method: "POST", body: bk });
    assert.equal(r.status, 200, ws + ": " + JSON.stringify(r.data));
    assert.deepEqual(await count(ws), srcBefore, ws + " has every record");
  }
  assert.deepEqual(await count("Src9"), srcBefore);
  assert.equal(await srcSum(), srcHash, "the source's approvals are untouched");
  const c1 = (await q("SELECT id, status, approve_token_hash, token_expires_at FROM vl_approvals WHERE workspace = 'Copy One' ORDER BY status"));
  assert.ok(c1.every((a) => !["apP9", "apA9"].includes(a.id)), "new ids");
  assert.deepEqual(c1.map((a) => a.status), ["approved", "expired"], "a pending approval comes back expired, to be re-sent");
  assert.ok(c1.every((a) => a.approve_token_hash !== "livehashA" && a.token_expires_at < "2000"), "old mailed links don't work");
  assert.equal((await q("SELECT status FROM vl_retests WHERE workspace = 'Copy One'"))[0].status, "due", "a past-due re-test waits instead of mailing");
  /* references follow the new ids */
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_tickets t JOIN vl_approvals a ON a.id = t.approval_id AND a.workspace = 'Copy Two' WHERE t.workspace = 'Copy Two'"))[0].n, 1);
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_triage_results r JOIN vl_triage_runs u ON u.id = r.run_id AND u.workspace = 'Copy Two' WHERE r.workspace = 'Copy Two'"))[0].n, 1);
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_triage_runs u JOIN vl_scans s ON s.id = u.scan_id WHERE u.workspace = 'Copy Two' AND s.workspace = 'Copy Two'"))[0].n, 1);
  assert.equal((await q("SELECT title FROM vl_redacted_findings WHERE workspace = 'Copy One' AND title LIKE 'Weak%'"))[0].title.includes("\u0000"), false, "no NUL byte reaches Postgres");
  /* the backup's audit chain: verified, kept as history, carried by the next backup */
  const arc = (await admin("/api/audit/Copy%20One/archive")).data;
  assert.equal(arc.length, 1);
  assert.equal(arc[0].source_workspace, "Src9");
  assert.equal(arc[0].verified, true);
  assert.equal(arc[0].entries.length, bk.audit.entries.length);
  const restoreEntry = (await admin("/api/audit/Copy%20One")).data.entries.find((e) => e.action === "RESTORE");
  assert.match(restoreEntry.detail, /audit history of Src9: \d+ entries, chain verified, head [0-9a-f]{12}/);
  assert.equal((await admin("/api/audit/Copy%20One/verify")).data.ok, true, "the live chain is intact");
  assert.equal((await auditor("/api/audit/Copy%20One/archive")).status, 200, "readable like the audit log");
  const bk2 = (await admin("/api/workspaces/Copy%20One/export?format=2")).data;
  assert.equal(bk2.auditArchives.length, 1, "the archive travels with the next backup");
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Copy Three" } })).status, 201);
  await admin("/api/workspaces/Copy%20Three/import", { method: "POST", body: bk2 });
  const arc3 = (await admin("/api/audit/Copy%20Three/archive")).data;
  assert.deepEqual(arc3.map((a) => [a.source_workspace, a.verified]).sort(), [["Copy One", true], ["Src9", true]]);
  /* a changed entry is caught and said so */
  const bad = JSON.parse(JSON.stringify(bk));
  bad.audit.entries[0].detail = "rewritten";
  const r4 = await admin("/api/workspaces/Copy%20Two/import", { method: "POST", body: bad });
  assert.equal(r4.data.auditArchived[0].verified, false);
  /* an older backup without these sections keeps what the workspace has */
  const oldBk = Object.assign({}, bk);
  delete oldBk.tables;
  delete oldBk.audit;
  delete oldBk.auditArchives;
  const r5 = await admin("/api/workspaces/Copy%20One/import", { method: "POST", body: oldBk });
  assert.equal(r5.data.recordsKept, true);
  assert.deepEqual(await count("Copy One"), srcBefore, "nothing lost");
}

step("D10: an empty or cut-down backup doesn't wipe a workspace; a safety copy is kept");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Ten" } })).status, 201);
  const putTen = (name, data, version) => admin("/api/stores/Ten/" + name, { method: "PUT", body: { data, version } });
  const rows = Array.from({ length: 6 }, (_, i) => ({ id: "u1-" + i, host: "h" + i, key: "k" + i }));
  assert.equal((await putTen("scans", { v: 2, data: rows, batches: [{ id: "b1", date: "2026-12-01", label: "Scan 1" }] }, 0)).status, 200);
  assert.equal((await putTen("remediation", { k1: { notes: [{ text: "keep me", at: "2026-12-01T00:00:00Z" }] }, k2: { state: "open" } }, 0)).status, 200);
  const state = async () => (await q("SELECT name, version, md5(value) AS h FROM vl_stores WHERE workspace = 'Ten' ORDER BY name")).map((r) => r.name + r.version + r.h).join();
  const before = await state();
  const empty = { app: "VAPTLens", format: 2, workspace: "Ten", stores: {}, evidence: {} };
  const r1 = await admin("/api/workspaces/Ten/import", { method: "POST", body: empty });
  assert.equal(r1.status, 409, "an empty backup is not restored silently");
  assert.equal(r1.data.code, "restore_shrinks");
  assert.equal(r1.data.current.findings, 6);
  assert.equal(r1.data.backup.findings, 0);
  assert.equal(await state(), before, "nothing changed");
  /* a cut-down one too */
  const cut = { app: "VAPTLens", format: 2, stores: { scans: { v: 2, data: rows.slice(0, 2), batches: [] }, remediation: { k1: { notes: [{ text: "keep me", at: "2026-12-01T00:00:00Z" }] }, k2: { state: "open" } } }, evidence: {} };
  const r2 = await admin("/api/workspaces/Ten/import", { method: "POST", body: cut });
  assert.equal(r2.status, 409);
  assert.match(r2.data.error, /findings 2 instead of 6/);
  /* a broken one is refused before anything */
  const broken = { app: "VAPTLens", format: 2, stores: { scans: { data: [null, ...rows], batches: [{ id: "b1" }] } }, evidence: {}, allowShrink: true };
  assert.equal((await admin("/api/workspaces/Ten/import", { method: "POST", body: broken })).status, 400);
  assert.equal(await state(), before);
  /* the user saw the numbers and confirms: restored, with a safety copy */
  const r3 = await admin("/api/workspaces/Ten/import", { method: "POST", body: Object.assign({}, cut, { allowShrink: true }) });
  assert.equal(r3.status, 200);
  assert.ok(r3.data.safetyId);
  const list = (await admin("/api/workspaces/Ten/safety")).data;
  assert.equal(list.length, 1);
  assert.equal(list[0].counts.findings, 6);
  assert.equal((await lead("/api/workspaces/Ten/safety")).status, 403, "only administrators");
  assert.equal((await auditor("/api/workspaces/Ten/safety/" + r3.data.safetyId)).status, 403);
  const rest = (await admin("/api/audit/Ten")).data.entries.find((e) => e.action === "RESTORE");
  assert.match(rest.detail, /Confirmed although it holds less: findings 2 instead of 6/);
  assert.ok(rest.detail.includes(r3.data.safetyId));
  /* undo: the safety copy restores what was there */
  const copy = (await admin("/api/workspaces/Ten/safety/" + r3.data.safetyId, { text: true })).data;
  const r4 = await admin("/api/workspaces/Ten/import", { method: "POST", body: copy });
  assert.equal(r4.status, 200, "a bigger backup needs no confirmation: " + JSON.stringify(r4.data));
  const sc = (await admin("/api/stores/Ten/scans")).data.data;
  assert.equal(sc.data.length, 6);
  assert.equal(JSON.parse((await q("SELECT value FROM vl_stores WHERE workspace = 'Ten' AND name = 'remediation'"))[0].value).k1.notes[0].text, "keep me");
  /* newest 5 kept */
  for (let i = 0; i < 5; i++) assert.equal((await admin("/api/workspaces/Ten/import", { method: "POST", body: copy })).status, 200);
  assert.equal((await admin("/api/workspaces/Ten/safety")).data.length, 5);
  /* an empty workspace takes any backup without a copy */
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Ten Empty" } })).status, 201);
  const r5 = await admin("/api/workspaces/Ten%20Empty/import", { method: "POST", body: empty });
  assert.equal(r5.status, 200);
  assert.equal(r5.data.safetyId, undefined);
  /* safety copies go with the workspace */
  assert.equal((await admin("/api/workspaces/Ten", { method: "DELETE" })).status, 200);
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_restore_safety WHERE workspace = 'Ten'"))[0].n, 0);
}

step("store shapes: a list field that isn't a list is refused on every write path; one stored before never blocks a save");
{
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Shape" } })).status, 201);
  const S = "/api/stores/Shape/";
  const putS = (api, name, data, version) => api(S + name, { method: "PUT", body: { data, version } });
  const bad = { k1: { status: "To Do", notes: "keep me" } };
  const one = await putS(lead, "remediation", bad, 0);
  assert.equal(one.status, 400, "single save");
  assert.match(one.data.error, /Finding k1: notes has to be a list of notes/);
  const many = await lead("/api/stores/Shape", { method: "PUT", body: { stores: { remediation: { data: bad, version: 0 } } } });
  assert.equal(many.status, 400, "save together");
  assert.equal(many.data.store, "remediation");
  for (const [n, v, re] of [
    ["remediation", { k1: { tags: "web" } }, /k1: tags has to be a list of texts/],
    ["remediation", { k1: { notes: [{ t: "no text" }] } }, /notes has to be a list of notes/],
    ["remediation", { k1: { pauses: ["x"] } }, /pauses has to be a list of objects/],
    ["remediation", { k1: "x" }, /Finding k1 has to be an object/],
    ["assets", { h1: { tags: [1] } }, /Host h1: tags/],
    ["campaigns", [{ name: "c" }], /Entry 1 of campaigns: keys/],
    ["vex", [null], /Entry 1 of vex has to be an object/],
    ["goals", { g: 1 }, /goals store has to be a list/],
    ["aliases", ["a"], /aliases store has to be an object/],
  ]) {
    const r = await putS(admin, n, v, 0);
    assert.equal(r.status, 400, n + " " + JSON.stringify(v));
    assert.match(r.data.error, re);
  }
  const rr = await admin("/api/workspaces/Shape/import", { method: "POST", body: { app: "VAPTLens", format: 2, stores: { remediation: bad }, evidence: {} } });
  assert.equal(rr.status, 400, "restore");
  assert.match(rr.data.error, /backup's remediation store .*nothing was restored.*Finding k1: notes/);
  assert.equal(+(await q("SELECT count(*) AS n FROM vl_stores WHERE workspace = 'Shape'"))[0].n, 0, "nothing was stored");
  /* stored before this check (a decided finding with notes as text, goals and vex not lists): the app reads them, an
     unrelated change still saves, the value stays as it is, and the decision is not re-checked or logged again */
  const { cleanStore } = await import("./shapes.mjs");
  const k1 = Object.assign({ state: "fp", by: "root", approvedBy: "root" }, bad.k1);
  const k3 = { notes: [{ text: "no time" }] };
  const at = new Date().toISOString();
  for (const [n, v] of [["remediation", { k1, k2: { status: "To Do" }, k3 }], ["goals", { g: 1 }], ["vex", { cve: "CVE-1" }]])
    await q("INSERT INTO vl_stores (workspace, name, value, version, updated_at, updated_by) VALUES ('Shape', $1, $2, 1, $3, 'root')", [n, JSON.stringify(v), at]);
  assert.deepEqual(cleanStore("goals", { g: 1 }), [{ g: 1 }], "a list store kept as one entry");
  assert.deepEqual(cleanStore("vex", [null]), [{ value: null }]);
  assert.deepEqual(cleanStore("campaigns", [{ name: "c" }]), [{ name: "c", keys: [] }]);
  assert.equal((await putS(lead, "goals", [{ g: 1 }, { g: 2 }], 1)).status, 200, "goals as the app reads them, plus one");
  const other = await putS(lead, "remediation", { k1, k2: { status: "In Progress" }, k3 }, 1);
  assert.equal(other.status, 200, "unrelated change: " + JSON.stringify(other.data));
  assert.equal((await lead(S + "remediation")).data.data.k1.notes, "keep me", "kept as stored");
  /* VAPTLens's own backup of it restores (stores written as the app reads them), into another workspace and back over it */
  assert.equal((await admin("/api/workspaces", { method: "POST", body: { name: "Shape Copy" } })).status, 201);
  const bk = (await admin("/api/workspaces/Shape/export", { text: true })).data;
  const rc = await admin("/api/workspaces/Shape%20Copy/import", { method: "POST", body: bk });
  assert.equal(rc.status, 200, "own backup restores: " + JSON.stringify(rc.data));
  assert.deepEqual((await admin("/api/stores/Shape%20Copy/remediation")).data.data.k1.notes, [{ text: "keep me", at: "", role: "" }], "note kept");
  assert.equal((await admin("/api/workspaces/Shape%20Copy", { method: "DELETE" })).status, 200);
  const k1App = Object.assign({}, k1, { notes: [{ text: "keep me", at: "", role: "" }] });
  const k3App = { notes: [{ role: "", text: "no time", at: "" }] };
  /* what the app sends after reading it (cleanStore) saves, also for a lead, with no audit entry for k1 or k3 */
  const seqBefore = (await admin("/api/audit/Shape")).data.entries.length;
  const back = await putS(lead, "remediation", { k1: k1App, k2: { status: "In Progress" }, k3: k3App }, 2);
  assert.equal(back.status, 200, "repaired by the next save: " + JSON.stringify(back.data));
  const fresh = (await admin("/api/audit/Shape")).data.entries.slice(seqBefore);
  assert.ok(!fresh.some((e) => /k1|k3/.test(JSON.stringify(e.ref || ""))), "no audit entry for a repaired value: " + JSON.stringify(fresh));
  const got = (await lead(S + "remediation")).data.data;
  assert.deepEqual(got.k1.notes, [{ text: "keep me", at: "", role: "" }]);
  assert.deepEqual(got.k3.notes, [{ role: "", text: "no time", at: "" }], "a note given a time is not a lost note");
  /* a new note without a time is refused, an old one kept as it was is not */
  assert.equal((await putS(lead, "remediation", { k1: Object.assign({}, k1App, { notes: k1App.notes.concat([{ text: "new" }]) }), k2: { status: "In Progress" }, k3: k3App }, 3)).status, 400);
  assert.equal((await admin("/api/workspaces/Shape", { method: "DELETE" })).status, 200);
}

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

{
  /* with every pooled connection busy the API answers a retryable 503, then recovers (BUG-P01-01) */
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
