/* Scale design stage 2: keeps each workspace's derived findings (vl_findings, vl_derived) in step with its stores.
   One build at a time for the whole server (memory stays bounded), each in a worker thread; a change while a build
   runs queues one more build of that workspace. Derived rows are only ever rebuilt from the stores, never edited, so a
   failed or interrupted build loses nothing: the previous build stays until a new one commits. */
import { fork } from "node:child_process";
import os from "node:os";
import { statSync } from "node:fs";

/* queue of workspaces; keys.get(ws) = only these findings' decisions changed (null: build everything) */
const queue = [],
  queued = new Set(),
  keysOf = new Map();
let running = null,
  worker = null,
  deps = null;
const listeners = new Set();

/* the same connection settings the API uses (server.mjs), from the environment the worker shares */
function pgConfig() {
  const url = process.env.DATABASE_URL || process.env.POSTGRES_URL || "";
  return url
    ? { connectionString: url }
    : {
        host: process.env.POSTGRES_HOST,
        port: process.env.POSTGRES_PORT ? Number(process.env.POSTGRES_PORT) : 5432,
        user: process.env.POSTGRES_USER || process.env.PGUSER,
        password: process.env.POSTGRES_PASSWORD || process.env.PGPASSWORD,
        database: process.env.POSTGRES_DB || process.env.PGDATABASE,
      };
}
/* lookupCves(cves) -> { CVE: { epss, kev, exploits, vector, cvss } } (intel.mjs), log(obj) */
export function initDerive(d) {
  deps = d;
  /* the worker runs the engine bundled from src/lib/engine.ts: say so once, plainly, when it's missing or older */
  const mt = (u) => {
    try {
      return statSync(new URL(u, import.meta.url)).mtimeMs;
    } catch (e) {
      return null;
    }
  };
  const b = mt("./engine.bundle.mjs"),
    src = Math.max(mt("../src/lib/engine.ts") || 0, mt("../src/app/appUtils.ts") || 0, mt("../src/lib/data.ts") || 0);
  if (b == null) d.log({ level: "error", msg: "server/engine.bundle.mjs is missing: findings can't be worked out on the server. Run npm run build:engine (npm run build and the Docker image do it)." });
  else if (src && src > b) d.log({ level: "error", msg: "server/engine.bundle.mjs is older than src/lib/engine.ts: run npm run build:engine, or the server works findings out with the old engine." });
}
/* intel answers in the form App keeps them (applyIntel), from what the server holds now (no network) */
async function intelFor(ws, cves) {
  const out = { epss: {}, kev: {}, nvd: {}, edb: {} },
    missing = [];
  for (let i = 0; i < cves.length; i += 500) {
    let res = {};
    try {
      res = (await deps.lookupCves(cves.slice(i, i + 500), { cachedOnly: true })) || {};
    } catch (e) {
      deps.log({ level: "warn", msg: "derive: intel lookup failed", err: e.message });
    }
    for (const c of Object.keys(res)) {
      if (res[c].uncached) missing.push(c);
      const e = res[c].epss,
        k = res[c].kev;
      if (e && typeof e.score === "number") out.epss[c] = [e.score, e.percentile];
      const nx = (res[c].exploits || []).length;
      if (nx) out.edb[c] = nx;
      if (res[c].vector) out.nvd[c] = { vector: res[c].vector, cvss: res[c].cvss };
      if (k && k.listed) out.kev[c] = { due: k.due, added: k.added, ransom: k.ransom };
    }
  }
  if (missing.length) warmIntel(ws, missing);
  return out;
}
/* CVEs the server holds nothing for yet: fetched in the background (the same lookups the browser made, at its pace: 50
   at a time, one request at once), then the workspace is built once more if anything arrived. Never in a build's way */
const warming = new Map(),
  /* each CVE is fetched once per server run: one FIRST has no score for stays unscored, without a rebuild loop */
  tried = new Set();
function warmIntel(ws, cves) {
  if (process.env.VL_OFFLINE === "1" || warming.has(ws)) return;
  cves = cves.filter((c) => !tried.has(c));
  if (!cves.length) return;
  for (const c of cves) tried.add(c);
  warming.set(ws, true);
  (async () => {
    let got = 0;
    for (let i = 0; i < cves.length; i += 50) {
      try {
        const res = (await deps.lookupCves(cves.slice(i, i + 50))) || {};
        for (const c in res) if (!res[c].uncached) got++;
      } catch (e) {}
      await new Promise((ok) => setTimeout(ok, 1000));
    }
    warming.delete(ws);
    deps.log({ level: "info", msg: "derive: intel fetched", workspace: ws, asked: cves.length, got });
    if (got) scheduleDerive(ws);
  })();
}
function next() {
  if (running || !queue.length) return;
  const ws = queue.shift();
  queued.delete(ws);
  const keys = keysOf.get(ws) || null;
  keysOf.delete(ws);
  running = ws;
  const t0 = Date.now();
  /* a child process, not a thread: the memory a build used is the system's again when it ends (a thread's stayed in
     the API process, 1.3 GB after a 100k-finding build) */
  const w = (worker = fork(new URL("./derive-worker.mjs", import.meta.url), [], {
    /* a build that runs out of memory fails alone; the API keeps serving the last complete build */
    /* a quarter of the machine by default (2 GB on 8 GB), so a runaway build can't take the API down with it */
    execArgv: ["--max-old-space-size=" + (+process.env.VL_DERIVE_MAX_MB || Math.max(512, Math.round(os.totalmem() / 1048576 / 4)))],
    serialization: "advanced",
  }));
  let settled = false;
  const finish = (result, error) => {
    if (settled) return;
    settled = true;
    running = null;
    worker = null;
    if (error && w.stopped) deps.log({ level: "info", msg: "derive stopped (workspace deleted or replaced)", workspace: ws });
    else if (error) deps.log({ level: "error", msg: "derive failed", workspace: ws, err: String(error).slice(0, 500) });
    else deps.log({ level: "info", msg: "derived", workspace: ws, ms: Date.now() - t0, ...result });
    /* a decisions-only update that couldn't go on top of the current build: build everything */
    if (result && result.skipped) scheduleDerive(ws);
    for (const fn of listeners) fn(ws, result, error);
    next();
  };
  w.send({ ws, pgConfig: pgConfig(), keys: keys ? [...keys] : null });
  w.on("message", async (m) => {
    if (m.type === "intel") w.send({ intel: await intelFor(ws, m.cves) });
    else if (m.type === "done") finish(m.result, null);
    else if (m.type === "error") finish(null, m.error);
  });
  w.on("error", (e) => finish(null, e.message));
  w.on("exit", (code, sig) => finish(null, code ? "worker exited with code " + code : sig ? "worker stopped (" + sig + ")" : "worker exited before finishing"));
}
/* build (again) once whatever runs now is done; keys: only those findings' decisions changed (a full build already
   queued covers them) */
export function scheduleDerive(ws, keys) {
  if (!deps) return;
  if (queued.has(ws)) {
    const cur = keysOf.get(ws);
    if (!keys) keysOf.delete(ws);
    else if (cur) for (const k of keys) cur.add(k);
    return;
  }
  if (keys && !keys.length) return;
  queued.add(ws);
  if (keys) keysOf.set(ws, new Set(keys));
  queue.push(ws);
  next();
}
/* resolves when the workspace's queued/running builds are done (tests, the stale-read wait) */
export function deriveIdle(ws) {
  if (running !== ws && !queued.has(ws)) return Promise.resolve();
  return new Promise((ok) => {
    const fn = (w) => {
      if (w === ws && running !== ws && !queued.has(ws)) {
        listeners.delete(fn);
        ok();
      }
    };
    listeners.add(fn);
  });
}
export const deriveState = () => ({ running, queued: [...queue] });
/* the workspace is being deleted or replaced: drop its queued builds and stop the running one (its transaction rolls
   back; the derived rows are rebuilt from the stores whenever needed) */
export async function cancelDerive(ws) {
  if (queued.has(ws)) {
    queued.delete(ws);
    keysOf.delete(ws);
    queue.splice(queue.indexOf(ws), 1);
  }
  if (running === ws && worker) {
    const w = worker;
    w.stopped = true;
    const gone = new Promise((ok) => w.once("exit", ok));
    w.kill();
    await gone.catch(() => {});
  }
}
