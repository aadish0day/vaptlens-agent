// VAPTLens in-page API role matrix (P00b H3 / P03). NOT YET RUN: the first run is the P00 pilot; fix probes in place.
// Usage on a signed-in role origin (or anon.localhost signed out):
//   await __qaMatrix("<prefix>-ws-main")                    -> {role, total, fails, rows:[{route, method, status, expected, pass, error}]}
//   await __qaMatrix("<prefix>-ws-main", {nonMember:true})  -> run as EVIL (a Lead who is not a member of that workspace)
// Expected statuses come from server.mjs (checked 2026-12-18; 40 distinct `/api/` paths in server.mjs, the P00 coverage greps check them).
// SAFE PROBES ONLY: reads, or writes whose body/ids fail validation BEFORE any change (each checked in the code).
// "skip" = this role would really change something (sync, escalation): test that by hand in P03/P07, never here.
// E rows expect 403. On a workspace created through the UI they get 200 instead: that is C-WS-07, log it.
(() => {
  // A = Administrator, L = Remediation Lead, U = Security Auditor, T = temporary-password user (must_change),
  // X = anonymous, E = Lead who is not a member of the target workspace. "2xx" = any 200-299.
  const ok = "2xx", NONE = "qa-none-000000000000";
  const P = (method, path, exp, body) => ({ method, path, exp, body });
  const all = (s) => ({ A: s, L: s, U: s, T: s, X: s, E: s });
  const probes = (raw) => {
    const ws = encodeURIComponent(raw);
    return [
      // auth (auth:false routes skip the session check, so T and X get the same answer)
      P("GET", "/api/auth/state", all(ok)),
      P("POST", "/api/auth/setup", all(409), {}),                                                       // server.mjs:1376 setup done -> 409 first
      // users (admin only; ids that don't exist -> 404 before any change)
      P("GET", "/api/users/directory", { A: ok, L: ok, U: ok, T: 403, X: 401, E: ok }),
      P("GET", "/api/users", { A: ok, L: 403, U: 403, T: 403, X: 401, E: 403 }),
      P("POST", "/api/users", { A: 400, L: 403, U: 403, T: 403, X: 401, E: 403 }, {}),                   // empty username -> 400
      P("PATCH", `/api/users/${NONE}`, { A: 404, L: 403, U: 403, T: 403, X: 401, E: 403 }, {}),          // server.mjs:1633 (PATCH /api/users/:id)
      P("DELETE", `/api/users/${NONE}`, { A: 404, L: 403, U: 403, T: 403, X: 401, E: 403 }),             // server.mjs:1706 (DELETE /api/users/:id)
      P("GET", "/api/settings", { A: ok, L: ok, U: ok, T: 403, X: 401, E: ok }),
      P("PUT", "/api/settings", { A: 400, L: 403, U: 403, T: 403, X: 401, E: 403 }, { idleMinutes: 1 }), // 5-720 -> 400
      // workspaces
      P("GET", "/api/workspaces", { A: ok, L: ok, U: ok, T: 403, X: 401, E: ok }),
      P("POST", "/api/workspaces", { A: 400, L: 400, U: 403, T: 403, X: 401, E: 400 }, { name: ".." }),  // isValidName rejects ".."
      P("GET", `/api/workspaces/${ws}/members`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("POST", `/api/workspaces/${ws}/members`, { A: 404, L: 403, U: 403, T: 403, X: 401, E: 403 }, { userId: NONE }), // No such user
      P("DELETE", `/api/workspaces/${ws}`, { A: "skip", L: 403, U: 403, T: 403, X: 401, E: 403 }),
      P("GET", `/api/workspaces/${ws}/export`, { A: ok, L: 403, U: 403, T: 403, X: 401, E: 403 }),
      P("POST", `/api/workspaces/${ws}/import`, { A: 400, L: 403, U: 403, T: 403, X: 401, E: 403 }, { format: 1 }), // not format 2 -> 400 before writes
      // stores (order: unknown store 404 -> role 403 -> workspace 403 -> version 400)
      P("GET", `/api/stores/${ws}`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("PUT", `/api/stores/${ws}/nope`, { A: 404, L: 404, U: 404, T: 403, X: 401, E: 404 }, { data: null, version: 0 }),
      P("PUT", `/api/stores/${ws}/policy`, { A: 400, L: 403, U: 403, T: 403, X: 401, E: 403 }, { data: null, version: -1 }), // parseVersion -> 400
      P("PUT", `/api/stores/${ws}/scans`, { A: 400, L: 400, U: 403, T: 403, X: 401, E: 403 }, { data: null, version: -1 }),
      // evidence
      P("GET", `/api/evidence/${ws}`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("GET", `/api/evidence/${ws}/qa-probe`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("PUT", `/api/evidence/${ws}/qa-probe`, { A: 400, L: 400, U: 403, T: 403, X: 401, E: 403 }, { data: "x" }), // "Evidence is a list."
      // audit (POST validates the action before the role rule, so U also gets 400)
      P("GET", `/api/audit/${ws}?limit=1`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("GET", `/api/audit/${ws}/verify`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("POST", `/api/audit/${ws}`, { A: 400, L: 400, U: 400, T: 403, X: 401, E: 403 }, { action: "" }),
      P("GET", "/api/audit/_system?limit=1", { A: ok, L: 403, U: 403, T: 403, X: 401, E: 403 }),
      // intel
      P("GET", "/api/intel/status", { A: ok, L: ok, U: ok, T: 403, X: 401, E: ok }),
      P("POST", "/api/intel/sync", { A: "skip", L: 403, U: 403, T: 403, X: 401, E: 403 }, {}),       // admin: audit entry + real sync
      P("GET", "/api/intel/cve/CVE-2021-44228?refresh=1", { A: "skip", L: "skip", U: 403, T: 403, X: 401, E: "skip" }), // branch change: AUD refresh -> 403; A/L would drop the cache
      P("GET", "/api/intel/cve/CVE-1", { A: 400, L: 400, U: 400, T: 403, X: 401, E: 400 }),
      P("POST", "/api/intel/lookup", { A: 400, L: 400, U: 400, T: 403, X: 401, E: 400 }, { cves: Array(201).fill("CVE-2021-44228") }),
      // scans, findings, triage
      P("POST", "/api/scans", { A: 400, L: 400, U: 403, T: 403, X: 401, E: 403 }, { workspace: raw, findings: [] }),
      P("GET", `/api/scans?workspace=${ws}`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("GET", `/api/findings?workspace=${ws}&limit=1`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("POST", "/api/triage/run", { A: 400, L: 400, U: 403, T: 403, X: 401, E: 403 }, { workspace: raw }),
      P("GET", `/api/triage?workspace=${ws}`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("GET", `/api/triage/finding?workspace=${ws}&title=qa&asset=qa`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }), // server.mjs:2888, registered before /:runId; requireWorkspace -> E 403 (added by run-3 pilot)
      P("GET", `/api/triage/${NONE}`, { A: 404, L: 404, U: 404, T: 403, X: 401, E: 404 }),
      P("POST", "/api/triage/evaluate-prompts", { A: 400, L: 400, U: 403, T: 403, X: 401, E: 400 }, { dataset: [] }),
      // assistant
      P("GET", "/api/assistant/status", { A: ok, L: ok, U: ok, T: 403, X: 401, E: ok }),
      P("POST", "/api/assistant/ask", { A: 400, L: 400, U: 400, T: 403, X: 401, E: 400 }, { messages: [] }),
      // approvals & workflows
      P("POST", "/api/approvals/request", { A: 400, L: 400, U: 403, T: 403, X: 401, E: 403 }, { workspace: raw, title: "" }),
      P("GET", `/api/approvals?workspace=${ws}`, { A: ok, L: ok, U: ok, T: 403, X: 401, E: 403 }),
      P("GET", "/api/approvals/decide?token=x", all(400)),
      P("POST", "/api/approvals/webhook", all(401), {}),
      P("POST", "/api/approvals/escalate", { A: "skip", L: "skip", U: 403, T: 403, X: 401, E: 403 }, { workspace: raw }),
      P("POST", "/api/retests/check", { A: "skip", L: "skip", U: 403, T: 403, X: 401, E: 403 }, { workspace: raw }),
      // dispatcher
      P("GET", "/api/health", all(ok)),
      P("POST", "/api/health", all(405), {}),
      P("GET", "/api/nope", all(404)),
    ];
  };
  const roleKey = (s) => {
    if (!s || !s.user) return "X";
    if (s.mustChange) return "T";
    return { Administrator: "A", "Remediation Lead": "L", "Security Auditor": "U" }[s.user.role] || "?";
  };
  const match = (status, exp) => (exp === ok ? status >= 200 && status < 300 : status === exp);
  window.__qaMatrix = async (ws, opts = {}) => {
    const state = await fetch("/api/auth/state", { credentials: "same-origin" }).then((r) => r.json()).catch(() => null);
    let role = opts.role || roleKey(state);
    if (opts.nonMember && role === "L") role = "E";
    if (role === "?") console.warn("__qaMatrix: unknown role; pass {role:'A'|'L'|'U'|'T'|'X'}");
    const rows = [];
    for (const p of probes(ws)) {
      const expected = p.exp[role];
      if (expected === "skip") { rows.push({ route: p.path, method: p.method, role, status: "-", expected, pass: null, error: "skipped (would change state)" }); continue; }
      // the webhook answers 401 for a bad secret, and any 401 on a request carrying vl_sid clears the cookie (server.mjs:3899):
      // send it without cookies or every role running the matrix gets signed out (run-3 R3-004)
      const init = { method: p.method, credentials: /\/api\/approvals\/webhook/.test(p.path) ? "omit" : "same-origin", headers: {} };
      if (p.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(p.body); }
      let status, error = "";
      try { const r = await fetch(p.path, init); status = r.status; const j = await r.json().catch(() => null); error = (j && j.error) || ""; }
      catch (e) { status = "ERR"; error = String(e); }
      rows.push({ route: p.path, method: p.method, role, status, expected, pass: expected === undefined ? null : match(status, expected), error: String(error).slice(0, 120) });
    }
    return { role, ws, total: rows.length, fails: rows.filter((r) => r.pass === false).length, rows };
  };
  return "matrix ready";
})();
