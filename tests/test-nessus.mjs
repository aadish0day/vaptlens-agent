/* Nessus pull (server/nessus.mjs + /api/ws/:ws/nessus) against a fake scanner with its own self-signed certificate:
   the certificate is pinned (nothing, keys included, is sent to another one), only finished scans of the configured
   workspace that no batch lists are offered, and an export comes back as Nessus sent it. */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import https from "node:https";
import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { requirePg } from "./pg.mjs";

requirePg("test-nessus");
process.env.VL_OFFLINE = "1";
process.env.VL_QUIET = "1";

const dir = mkdtempSync(join(tmpdir(), "vl-nessus-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=nessus", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { stdio: "ignore" });
const cert = readFileSync(join(dir, "c.pem")),
  key = readFileSync(join(dir, "k.pem"));
rmSync(dir, { recursive: true, force: true });

const XML = '<?xml version="1.0"?><NessusClientData_v2><Report name="Lab é"/></NessusClientData_v2>';
const seenKeys = [];
let polls = 0;
const fake = https.createServer({ cert, key }, (req, res) => {
  seenKeys.push(req.headers["x-apikeys"]);
  const send = (b) => res.end(typeof b === "string" ? b : JSON.stringify(b));
  if (req.url === "/scans")
    return send({
      scans: [
        { id: 5, name: "done", status: "completed", last_modification_date: 100 },
        { id: 6, name: "still going", status: "running", last_modification_date: 101 },
        { id: 7, name: "older, imported by hand in Nessus", status: "imported", last_modification_date: 90 },
      ],
    });
  if (req.method === "POST" && req.url === "/scans/5/export") return send({ file: 42 });
  if (req.url === "/scans/5/export/42/status") return send({ status: ++polls < 2 ? "loading" : "ready" });
  if (req.url === "/scans/5/export/42/download") return send(XML);
  res.statusCode = 404;
  send({});
});
await new Promise((r) => fake.listen(0, "127.0.0.1", r));
const pin = new X509Certificate(cert).fingerprint256;
Object.assign(process.env, {
  NESSUS_URL: "https://127.0.0.1:" + fake.address().port + "/",
  NESSUS_ACCESS_KEY: "a1",
  NESSUS_SECRET_KEY: "s1",
  NESSUS_CERT_SHA256: pin,
  NESSUS_WORKSPACE: "lab",
});

const { handler } = await import("../server/server.mjs");
const srv = createServer(handler);
await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + srv.address().port;
let cookie = "";
async function api(path, o = {}) {
  const res = await fetch(base + path, { method: o.method || "GET", headers: Object.assign({ "Content-Type": "application/json" }, cookie ? { Cookie: cookie } : {}), body: o.body === undefined ? undefined : JSON.stringify(o.body) });
  const m = /vl_sid=([^;]*)/.exec(res.headers.get("set-cookie") || "");
  if (m) cookie = "vl_sid=" + m[1];
  return { status: res.status, data: await res.json().catch(() => null) };
}
let passed = 0;
const ok = (name) => (passed++, console.log("  ✓ " + name));

assert.equal((await api("/api/auth/setup", { method: "POST", body: { username: "root", password: "Correct-Horse-9-Battery" } })).status < 300, true);
for (const name of ["lab", "other"]) assert.ok((await api("/api/workspaces", { method: "POST", body: { name } })).status < 300);

let r = await api("/api/ws/lab/nessus");
assert.deepEqual(r.data.scans.map((s) => s.file), ["nessus-5-100.nessus", "nessus-7-90.nessus"]);
assert.equal(seenKeys.at(-1), "accessKey=a1; secretKey=s1");
ok("finished scans are offered, a running one is not");

assert.deepEqual((await api("/api/ws/other/nessus")).data.scans, []);
assert.equal((await api("/api/ws/other/nessus/5")).status, 404);
ok("another workspace gets nothing");

const { exportScan, config } = await import("../server/nessus.mjs");
assert.equal(await exportScan(config(), 5, 10), XML);
polls = 0;
r = await api("/api/ws/lab/nessus/5");
assert.equal(r.status, 200);
assert.equal(r.data.text, XML);
ok("an export waits until it's ready and comes back as sent");

const scans = { v: 2, keyV: 2, seq: 1, batches: [{ id: 1, label: "Lab", date: "2026-01-01", tools: "Nessus", file: "nessus-5-100.nessus", files: ["nessus-5-100.nessus (Lab)"] }], data: [] };
r = await api("/api/stores/lab/scans", { method: "PUT", body: { data: scans, version: 0 } });
assert.equal(r.status, 200, JSON.stringify(r.data));
assert.deepEqual((await api("/api/ws/lab/nessus")).data.scans.map((s) => s.id), [7]);
ok("a scan a batch already lists is not offered again");

const sent = seenKeys.length;
process.env.NESSUS_CERT_SHA256 = "00".repeat(32);
r = await api("/api/ws/lab/nessus");
assert.deepEqual(r.data.scans, []);
assert.ok(r.data.error.includes(pin), r.data.error);
assert.equal(seenKeys.length, sent, "nothing reaches a scanner whose certificate isn't pinned");
ok("a certificate that isn't pinned gets no request, and the error names it");

delete process.env.NESSUS_URL;
assert.deepEqual((await api("/api/ws/lab/nessus")).data, { scans: [] });
ok("not set up: nothing");

console.log("nessus: " + passed + " passed");
process.exit(0);
