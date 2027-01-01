/* Finished scans from the owner's Nessus (NESSUS_* in .env). Read-only: lists scans and exports them as .nessus.
   Nessus's certificate is self-signed, so it is pinned by its SHA-256 instead of checked against a CA: nothing is sent,
   keys included, until the certificate matches. */
import https from "node:https";

const MAX_BYTES = 200 * 1024 * 1024;
const hex = (s) => String(s || "").replace(/[^0-9a-f]/gi, "").toUpperCase();

/* null = not set up */
export function config(e = process.env) {
  if (!e.NESSUS_URL || !e.NESSUS_ACCESS_KEY || !e.NESSUS_SECRET_KEY || !e.NESSUS_WORKSPACE) return null;
  return {
    url: e.NESSUS_URL.replace(/\/+$/, ""),
    keys: "accessKey=" + e.NESSUS_ACCESS_KEY + "; secretKey=" + e.NESSUS_SECRET_KEY,
    pin: hex(e.NESSUS_CERT_SHA256),
    workspace: e.NESSUS_WORKSPACE,
  };
}

function call(c, method, path, body) {
  return new Promise((ok, bad) => {
    const data = body ? JSON.stringify(body) : "";
    const req = https.request(c.url + path, {
      method,
      agent: false,
      rejectUnauthorized: false,
      timeout: 60000,
      headers: { "X-ApiKeys": c.keys, "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) },
    });
    req.on("error", bad);
    req.on("timeout", () => req.destroy(new Error("Nessus didn't answer within 60 s")));
    req.on("socket", (s) =>
      s.once("secureConnect", () => {
        const fp = s.getPeerCertificate().fingerprint256;
        if (hex(fp) !== c.pin)
          return req.destroy(new Error("Nessus's certificate isn't the pinned one. If this is your scanner, set NESSUS_CERT_SHA256=" + fp));
        req.end(data);
      }),
    );
    req.on("response", (res) => {
      const chunks = [];
      let size = 0;
      res.on("error", bad);
      res.on("data", (d) => {
        size += d.length;
        if (size > MAX_BYTES) return req.destroy(new Error("The Nessus answer is over 200 MB"));
        chunks.push(d);
      });
      res.on("end", () => {
        if (res.statusCode !== 200) return bad(new Error("Nessus answered " + res.statusCode + " to " + method + " " + path));
        ok(Buffer.concat(chunks).toString("utf8"));
      });
    });
  });
}
const json = async (c, method, path, body) => JSON.parse(await call(c, method, path, body));

/* the name a downloaded scan is imported under: a scan of the workspace that lists it means "already imported" */
export const fileName = (s) => "nessus-" + s.id + "-" + s.modified + ".nessus";

export async function finishedScans(c) {
  const r = await json(c, "GET", "/scans");
  return (r.scans || [])
    .filter((s) => s.status === "completed" || s.status === "imported")
    .map((s) => ({ id: s.id, name: s.name, modified: s.last_modification_date }));
}

export async function exportScan(c, id, wait = 2000) {
  const { file } = await json(c, "POST", "/scans/" + id + "/export", { format: "nessus" });
  const base = "/scans/" + id + "/export/" + encodeURIComponent(file);
  for (let i = 0; i < 150; i++) {
    if ((await json(c, "GET", base + "/status")).status === "ready") return call(c, "GET", base + "/download");
    await new Promise((ok) => setTimeout(ok, wait));
  }
  throw new Error("Nessus didn't finish preparing the export");
}
