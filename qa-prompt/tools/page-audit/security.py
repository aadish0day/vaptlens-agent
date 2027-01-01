#!/usr/bin/env python3
"""Requests a browser won't send, against the throwaway stack (after seed.mjs): host names, cross-site, content type,
headers, cookie, workspace isolation, roles, odd input, the open webhooks. usage: python3 -I security.py <runDir>"""
import sys, json, time, http.client, urllib.parse

run = sys.argv[1]
PW = open(run + "/state/pw").read()
HOST, PORT = "127.0.0.1", 5188
counts = {}


def rep(cid, ok, evidence, gap=False):
    status = "PASS" if ok else ("GAP" if gap else "FAIL")
    counts[status] = counts.get(status, 0) + 1
    print(f"| {cid} | {status} | {' '.join(str(evidence).split())[:240]} |", flush=True)


def req(method, path, body=None, cookie=None, headers=None, ctype="application/json"):
    c = http.client.HTTPConnection(HOST, PORT, timeout=30)
    h = {"Host": f"localhost:{PORT}"}
    if cookie:
        h["Cookie"] = cookie
    data = body if isinstance(body, (bytes, str)) or body is None else json.dumps(body)
    if data is not None and ctype:
        h["Content-Type"] = ctype
    h.update(headers or {})
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    out = r.read(20000).decode("utf-8", "replace")
    return r.status, {k.lower(): v for k, v in r.getheaders()}, out


def login(user):
    s, h, body = req("POST", "/api/auth/login", {"username": user, "password": PW})
    assert s == 200, (user, s, body[:100])
    return h["set-cookie"].split(";")[0], h["set-cookie"]


admin, admin_raw = login("au_admin")
lead, _ = login("au_lead")
aud, _ = login("au_auditor")

s, _, b = req("GET", "/api/auth/state", headers={"Host": "evil.example"})
rep("C-SEC-01 unknown host name", s == 421, f"Host: evil.example → {s}")
for name, hd in [("Sec-Fetch-Site", {"Sec-Fetch-Site": "cross-site"}), ("Origin", {"Origin": "http://evil.example"}), ("same-site", {"Sec-Fetch-Site": "same-site"})]:
    s, _, b = req("POST", "/api/workspaces", {"name": "csrf"}, admin, hd)
    rep("C-SEC-02 cross-site " + name, s == 403, f"signed-in POST from another site → {s} {b[:80]}")
s, _, b = req("POST", "/api/workspaces", '{"name":"csrf2"}', admin, ctype="text/plain")
rep("C-SEC-03 form content type", s == 415, f"text/plain POST → {s}")
s, h, _ = req("OPTIONS", "/api/stores/main", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "PUT"})
rep("C-SEC-04 no CORS", "access-control-allow-origin" not in h, f"OPTIONS → {s}, allow-origin: {h.get('access-control-allow-origin')}")

s, h, _ = req("GET", "/app/")
csp = h.get("content-security-policy", "")
rep("C-SEC-05 CSP", "connect-src 'self'" in csp and "'unsafe-inline'" not in (csp.split("script-src")[-1].split(";")[0] if "script-src" in csp else ""), csp[:200] or "no CSP")
missing = [n for n, ok in [("nosniff", h.get("x-content-type-options") == "nosniff"), ("framing", "frame-ancestors" in csp or "x-frame-options" in h), ("referrer-policy", "referrer-policy" in h)] if not ok]
rep("C-SEC-06 headers", not missing, f"missing on /app/: {missing or 'none'}; Server: {h.get('server')}")
rep("C-SEC-07 server version", not any(ch.isdigit() for ch in h.get("server", "")), f"Server header: {h.get('server')}", gap=True)
s, h, _ = req("GET", "/api/stores/main", cookie=admin)
rep("C-SEC-08 API not cached", "no-store" in h.get("cache-control", ""), f"Cache-Control: {h.get('cache-control')}")
rep("C-SEC-09 cookie", all(x in admin_raw for x in ("HttpOnly", "SameSite=Strict", "Path=/")), admin_raw.split("=", 1)[0] + "; " + "; ".join(admin_raw.split("; ")[1:]))
s, h, _ = req("GET", "/api/auth/state", headers={"X-Forwarded-Proto": "https"})
for p in ["/app/..%2f..%2f..%2fetc%2fpasswd", "/assets/../../etc/passwd", "/.env", "/server/server.mjs", "/.git/config"]:
    s, _, b = req("GET", p)
    rep("C-SEC-10 file " + p, "root:" not in b and "POSTGRES" not in b and "createServer" not in b and "[core]" not in b, f"{s}")

# workspace isolation: restrict one to the auditor; the lead is not a member
ws = "iso" + str(int(time.time()) % 100000)
req("POST", "/api/workspaces", {"name": ws}, admin)
s, _, b = req("POST", f"/api/workspaces/{ws}/members", {"username": "au_auditor"}, admin)
rep("C-SEC-11 add member", s < 300, f"{s} {b[:80]}")
reads = [f"/api/stores/{ws}", f"/api/stores/{ws}/scans", f"/api/store-versions/{ws}", f"/api/ws/{ws}/summary", f"/api/ws/{ws}/findings", f"/api/ws/{ws}/derived",
         f"/api/ws/{ws}/screen/assets", f"/api/ws/{ws}/export/ledger", f"/api/audit/{ws}", f"/api/audit/{ws}/verify", f"/api/evidence/{ws}", f"/api/workspaces/{ws}/members"]
open_ = [f"{p} → {s}" for p in reads for s in [req("GET", p, cookie=lead)[0]] if s not in (403, 404)]
rep("C-SEC-12 non-member reads", not open_, f"{len(reads)} reads by a lead who is not a member; answered: {open_ or 'none'}")
writes = [("PUT", f"/api/stores/{ws}/assets", {"data": {}, "version": 0}), ("PUT", f"/api/stores/{ws}", {"stores": {"assets": {"data": {}, "version": 0}}}),
          ("POST", f"/api/ws/{ws}/uploads", {}), ("POST", f"/api/ws/{ws}/aliases", {"from": "a", "to": "b"}), ("POST", "/api/scans", {"ws": ws, "workspace": ws})]
open_ = [f"{m} {p} → {s}" for m, p, body in writes for s in [req(m, p, body, lead)[0]] if s not in (400, 403, 404)]
rep("C-SEC-13 non-member writes", not open_, f"{len(writes)} writes; accepted: {open_ or 'none'}")
s, _, b = req("GET", "/api/workspaces", cookie=lead)
rep("C-SEC-14 hidden from list", ws not in b, f"the lead's workspace list {'names' if ws in b else 'does not name'} {ws}")
s, _, _ = req("GET", f"/api/stores/{ws}", cookie=aud)
rep("C-SEC-15 member can read", s == 200, f"the member → {s}")

for name, m, p in [("backup", "GET", "/api/workspaces/main/export"), ("restore", "POST", "/api/workspaces/main/import"), ("safety copies", "GET", "/api/workspaces/main/safety")]:
    a, b_ = req(m, p, {} if m == "POST" else None, lead)[0], req(m, p, {} if m == "POST" else None, aud)[0]
    rep("C-SEC-16 admin only " + name, a == 403 and b_ == 403, f"lead → {a}, auditor → {b_}")

odd = []
for q in ["q=' OR 1=1 --", "sort=sev;DROP TABLE vl_users", "limit=-1", "limit=1e9", "offset=NaN", "sev=%00", "q=" + "x" * 5000, "host=../../etc", "limit[]=1"]:
    k, v = q.split("=", 1)
    s = req("GET", f"/api/ws/main/findings?{urllib.parse.quote(k)}={urllib.parse.quote(v, safe='%')}", cookie=admin)[0]
    if s >= 500:
        odd.append(f"{q[:30]} → {s}")
rep("C-SEC-17 odd query values", not odd, f"9 odd values; server errors: {odd or 'none'}")
bad = []
for body in ['{"data":', "[]", "null", '{"data":{},"version":"x"}', '{"__proto__":{"a":1},"data":{},"version":0}', "[" * 20000]:
    s = req("PUT", "/api/stores/empty/assets", body, admin)[0]
    if s >= 500:
        bad.append(f"{body[:20]} → {s}")
rep("C-SEC-18 broken bodies", not bad, f"6 broken bodies; server errors: {bad or 'none'}")
for p in ["/api/stores/..%2F..%2Fmain/assets", "/api/stores/main/__proto__", "/api/stores/main/constructor", "/api/ws/main/findings/%27%3B", "/api/nope", "/api/audit/nope"]:
    s = req("GET", p, cookie=admin)[0]
    rep("C-SEC-19 " + p[4:34], s < 500 and s != 200, f"{s}")
s = req("PUT", "/api/stores/empty/library", b'{"data":"' + b"x" * (60 * 1024 * 1024) + b'","version":0}', admin)[0] if False else None
for p in ["/api/approvals/webhook", "/api/approvals/escalate", "/api/retests/check", "/api/approvals/decide"]:
    s, _, b = req("POST", p, {"id": "x", "token": "x", "decision": "approve", "ws": "main"})
    rep("C-SEC-20 no secret " + p.split("/")[-1], s in (400, 401, 403, 404, 503), f"{s} {b[:90]}")
s = req("POST", "/api/auth/setup", {"username": "intruder", "name": "x", "password": "Zz9!zzzzzzzzzzzz"})[0]
rep("C-SEC-21 setup closed", s in (403, 409), f"second first-run setup → {s}")
s, _, _ = req("POST", "/api/auth/logout", {}, lead)
a = req("GET", "/api/stores/main", cookie=lead)[0]
rep("C-SEC-22 cookie after sign-out", a == 401, f"old cookie after sign-out → {a}")
print("== security", json.dumps(counts))
