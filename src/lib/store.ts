/* ---------- VAPTLens storage client ----------
   The server (server/server.mjs) is the source of truth: every store, evidence list and audit entry lives in its
   database, behind a per-user session cookie and role checks. This module keeps an in-memory copy of the current
   workspace, saves each store with an optimistic version (a stale write gets 409 instead of overwriting someone
   else's change), retries while the server is unreachable, and reports every outcome through P.on(). Nothing is
   kept in localStorage except UI conveniences (current workspace, theme, last username, cached public KEV feed). */

import { cleanStore } from "../../server/shapes.mjs";
import { nextTask } from "./tasks";

/* the stores the app loads and saves; the server accepts only these */
export var STORE_NAMES = [
  "scans",
  "remediation",
  "engagement",
  "assets",
  "library",
  "report",
  "campaigns",
  "rules",
  "goals",
  "vex",
  "aliases",
  "prefs",
  "policy",
];

export var AUDIT_CAP = 2000;

/* ---------- HTTP ---------- */
export type ApiError = Error & { status: number; code?: string; data?: any };

function turn(): Promise<void> {
  return new Promise(function (ok) {
    nextTask(ok);
  });
}
export function api(
  path: string,
  opts: { method?: string; body?: any; timeout?: number; raw?: Blob } = {},
): Promise<any> {
  var ctl = new AbortController();
  var timer = setTimeout(function () {
    ctl.abort();
  }, opts.timeout || 20000);
  return fetch(path, {
    method: opts.method || "GET",
    headers:
      opts.body !== undefined || opts.raw !== undefined
        ? { "Content-Type": "application/json" }
        : undefined,
    /* raw: a file sent as it is, never read into the page (a backup being restored) */
    body: opts.raw !== undefined ? opts.raw : opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    credentials: "same-origin",
    cache: "no-store",
    signal: ctl.signal,
  }).then(
    function (res) {
      clearTimeout(timer);
      return res
        .text()
        .catch(function () {
          return "";
        })
        .then(function (text) {
          var data = null,
            unreadable = false;
          if (text)
            try {
              data = JSON.parse(text);
            } catch (e) {
              unreadable = true;
            }
          /* a 200 we can't read is not an empty answer: treating it as one shows an empty workspace and saves
             defaults over it (BUG-P09-01) */
          if (res.ok && unreadable) {
            var bad = new Error(
              "The server sent an answer VAPTLens couldn't read. Nothing was changed; try again.",
            ) as ApiError;
            bad.status = 502;
            throw bad;
          }
          if (res.ok) return data;
          var err = new Error(
            (data && data.error) ||
              (res.status === 413
                ? "That's too large to send to the server."
                : res.status >= 502 && res.status <= 504
                  ? "The VAPTLens server isn't answering right now (" + res.status + "). Try again in a moment."
                  : "Request failed (" + res.status + ")"),
          ) as ApiError;
          err.status = res.status;
          if (data) {
            err.code = data.code;
            err.data = data;
          }
          if (res.status === 401)
            emit({
              type: "auth",
              message: (data && data.code === "idle" && data.error) || "",
            });
          throw err;
        });
    },
    function (e) {
      clearTimeout(timer);
      var err = new Error(
        e && e.name === "AbortError"
          ? "The server took too long to answer."
          : "Can't reach the VAPTLens server.",
      ) as ApiError;
      err.status = 0;
      throw err;
    },
  );
}

const enc = encodeURIComponent;

/* ---------- three-way merge (D1) ----------
   base = the copy both sides started from, ours = this tab's value, theirs = what someone else saved meanwhile.
   Objects merge key by key, arrays element by element (by "id" when elements have one, else by value), so two people
   changing different findings, notes or fields both keep their change. When both changed the same value, ours wins
   (it is the newer action) and the count is reported; something one side deleted while the other changed it is kept. */
function same(a: any, b: any) {
  return a === b || JSON.stringify(a) === JSON.stringify(b);
}
function isObj(x: any) {
  return !!x && typeof x === "object" && !Array.isArray(x);
}
export function merge3(base: any, ours: any, theirs: any): { value: any; conflicts: number } {
  var n = { c: 0 };
  function elKey(x: any) {
    return isObj(x) && x.id != null ? "id:" + x.id : "v:" + JSON.stringify(x);
  }
  function m(b: any, o: any, t: any): any {
    if (same(o, b)) return t;
    if (same(t, b) || same(o, t)) return o;
    if (Array.isArray(o) && Array.isArray(t)) {
      /* ponytail: elements are keyed by id or by value, so two identical id-less elements count once */
      var B: Record<string, any> = Object.create(null),
        O: Record<string, any> = Object.create(null),
        seen: Record<string, number> = Object.create(null),
        out: any[] = [];
      (Array.isArray(b) ? b : []).forEach(function (x) {
        B[elKey(x)] = x;
      });
      o.forEach(function (x) {
        O[elKey(x)] = x;
      });
      t.forEach(function (x) {
        var k = elKey(x);
        if (seen[k]) return;
        seen[k] = 1;
        if (k in O) out.push(m(B[k], O[k], x));
        else if (!(k in B)) out.push(x);
        else if (!same(B[k], x)) {
          n.c++;
          out.push(x);
        }
      });
      o.forEach(function (x) {
        var k = elKey(x);
        if (seen[k]) return;
        seen[k] = 1;
        if (!(k in B)) out.push(x);
        else if (!same(B[k], x)) {
          n.c++;
          out.push(x);
        }
      });
      return out;
    }
    if (isObj(o) && isObj(t)) {
      var bb = isObj(b) ? b : {},
        res: Record<string, any> = {};
      Object.keys(Object.assign({}, bb, o, t)).forEach(function (k) {
        var inB = k in bb,
          inO = k in o,
          inT = k in t;
        if (inO && inT) res[k] = m(inB ? bb[k] : undefined, o[k], t[k]);
        else if (inO || inT) {
          var v = inO ? o[k] : t[k];
          if (!inB) res[k] = v;
          else if (!same(bb[k], v)) {
            n.c++;
            res[k] = v;
          }
        }
      });
      return res;
    }
    n.c++;
    return o;
  }
  return { value: m(base, ours, theirs), conflicts: n.c };
}

/* ---------- events: save status, conflicts, refusals, lost session ---------- */
export type StoreEvent =
  | { type: "status"; state: "saved" | "saving" | "offline" | "busy"; answered?: boolean }
  | { type: "conflict"; store: string; by?: string }
  /* someone else saved this store: data is the value to show now (their change merged with ours) */
  | { type: "merged"; store: string; data: any; by?: string; conflicts: number }
  | { type: "refused"; store: string; message: string }
  | { type: "auth"; message: string };
var listeners: ((e: StoreEvent) => void)[] = [];
function emit(e: StoreEvent) {
  listeners.slice().forEach(function (fn) {
    try {
      fn(e);
    } catch (x) {}
  });
}

/* ---------- workspace cache ---------- */
type Entry = { data: any; version: number; json: string; parts?: Record<string, string> | null };
var cache: Record<string, Entry> = {};
var evCache: Record<string, Entry> = {};
var cacheWs = "";

/* the scans document is sent and stored with each reference link once (`links`) and rows' `refs` as indexes into
   it: one big Trivy scan lists 213,760 distinct links 1.9 million times (45 of its 81 MB), over the server's 64 MB.
   Only the network form is packed; the cache, merges and the app see plain rows. A document without `links` (saved
   before) loads unchanged */
function packRows(rows: any[]): any {
  var at: Record<string, number> = Object.create(null),
    links: string[] = [];
  var data = rows.map(function (r: any) {
    if (!r || !Array.isArray(r.refs) || !r.refs.length) return r;
    return Object.assign({}, r, {
      refs: r.refs.map(function (u: any) {
        u = String(u);
        if (!(u in at)) {
          at[u] = links.length;
          links.push(u);
        }
        return at[u];
      }),
    });
  });
  return links.length ? { data: data, links: links } : { data: data };
}
export function packScans(d: any): any {
  if (!d || !Array.isArray(d.data)) return d;
  var p = packRows(d.data);
  return p.links ? Object.assign({}, d, p) : d;
}
/* R-1/N9: the server keeps one part per scan. A save sends the head, the rows' order as runs ([[scan, rows], …]) and
   only the parts that differ from the stored copy (`base`: each part's rows as JSON, kept in the cache), so no
   request carries the whole workspace. Returns what to send and the new copy's parts */
export function scanPartKey(r: any): string {
  return r && r.batch != null ? String(r.batch) : "";
}
export function scansWire(d: any, base?: Record<string, string> | null | false): { wire: any; parts: Record<string, string> | null } {
  if (!d || typeof d !== "object" || !Array.isArray(d.data)) return { wire: d, parts: null };
  var groups: Record<string, any[]> = Object.create(null),
    keys: string[] = [],
    runs: any[] = [];
  d.data.forEach(function (r: any) {
    var k = scanPartKey(r);
    if (!groups[k]) {
      groups[k] = [];
      keys.push(k);
    }
    groups[k].push(r);
    var last = runs[runs.length - 1];
    if (last && last[0] === k) last[1]++;
    else runs.push([k, 1]);
  });
  var json: Record<string, string> = Object.create(null),
    parts: Record<string, any> = Object.create(null);
  keys.forEach(function (k) {
    json[k] = textKey(JSON.stringify(groups[k]));
    /* base false: only the parts' JSON (for the cache) */
    if (base !== false && (!base || base[k] !== json[k])) parts[k] = packRows(groups[k]);
  });
  var wire = Object.assign({}, d);
  delete wire.data;
  delete wire.links;
  wire.runs = runs;
  wire.parts = parts;
  return { wire: wire, parts: json };
}
/* scale design stage 5: past this many stored findings a workspace is shown from the server (it counts, filters and
   pages them); the browser keeps only the scans head (scan list, row order). localStorage vaptlens.bigRows overrides */
export function bigRows(): number {
  try {
    var v = +(localStorage.getItem("vaptlens.bigRows") || "");
    if (v > 0) return v;
  } catch (e) {}
  return 50000;
}
/* the scans store in server mode: the head as stored; App gets the scan list and no rows */
function bigScansDoc(head: any): any {
  return { v: head.v, keyV: head.keyV, seq: head.seq, batches: head.batches || [], data: [] };
}
/* the stored copy's parts, to size an import's request before sending it */
export function scansBase(): Record<string, string> | null {
  return cache.scans ? cache.scans.parts || null : null;
}
function unpackRows(p: any): any[] {
  var links = p && Array.isArray(p.links) ? p.links : null;
  var rows = (p && p.data) || [];
  return !links
    ? rows
    : rows.map(function (r: any) {
        if (!r || !Array.isArray(r.refs)) return r;
        return Object.assign({}, r, {
          refs: r.refs.map(function (i: any) {
            return typeof i === "number" ? links[i] : i;
          }),
        });
      });
}
export function unpackScans(d: any): any {
  /* the server's parts form: rows back in their order, each part's links in place */
  if (d && typeof d === "object" && Array.isArray(d.runs) && d.parts && !("data" in d)) {
    var rows: Record<string, any[]> = Object.create(null),
      at: Record<string, number> = Object.create(null),
      data: any[] = [];
    Object.keys(d.parts).forEach(function (k) {
      rows[k] = unpackRows(d.parts[k]);
    });
    d.runs.forEach(function (x: any) {
      var src = rows[x[0]] || [],
        i = at[x[0]] || 0;
      for (var j = i; j < i + x[1] && j < src.length; j++) data.push(src[j]);
      at[x[0]] = i + x[1];
    });
    var o = Object.assign({}, d);
    delete o.runs;
    delete o.parts;
    o.data = data;
    return o;
  }
  if (!d || !Array.isArray(d.links) || !Array.isArray(d.data)) return d;
  var links = d.links,
    out = Object.assign({}, d, {
      data: d.data.map(function (r: any) {
        if (!r || !Array.isArray(r.refs)) return r;
        return Object.assign({}, r, {
          refs: r.refs.map(function (i: any) {
            return typeof i === "number" ? links[i] : i;
          }),
        });
      }),
    });
  delete out.links;
  return out;
}
/* every store as the app reads it: a value stored before the server checked shapes (notes: "keep me") is read as a
   list holding it, so the workspace opens and nothing is lost (server/shapes.mjs) */
function unpackData(name: string, d: any): any {
  return name === "scans" ? unpackScans(d) : cleanStore(name, d);
}
/* LAG2: what the cache keeps to tell a changed store from an unchanged one. A text past 64 KB is kept as its length
   and a 64-bit hash, not the text: the cache held the scans store as JSON twice (the whole document and each scan's
   part), ~88M characters at 21k rows, ~200M at 50k. Every use compares two texts for equality, so comparing keys is
   the same test (a false "unchanged" needs a 64-bit collision between two versions of one store) */
export function textKey(s: string): string {
  if (typeof s !== "string" || s.length <= 65536) return s;
  var a = 2166136261,
    b = 5381;
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    a = Math.imul(a ^ c, 16777619);
    b = (Math.imul(b, 33) + c) | 0;
  }
  return "\u0000#" + s.length + ":" + (a >>> 0).toString(36) + ":" + (b >>> 0).toString(36);
}
function entryOf(data: any, version: number, name?: string, json?: string, parts?: Record<string, string> | null): Entry {
  return {
    data: data,
    version: version,
    json: textKey(json !== undefined ? json : JSON.stringify(data === undefined ? null : data)),
    /* the scans store: each part's rows as stored, so the next save sends only the parts that changed */
    parts: name === "scans" ? (parts !== undefined ? parts : scansWire(data, false).parts) : null,
  };
}

/* ---------- persistence API the app uses ---------- */
export var P: any = {
  _chain: {} as Record<string, Promise<any>>,
  _pending: {} as Record<string, any>,
  _blocked: {} as Record<string, string>,
  _merges: {} as Record<string, number>,
  _together: 0,
  _retry: null as any,
  _delay: 2000,
  readOnly: false,
  isAdmin: false,
  /* scale design stage 5: { head, rows } when this workspace is shown from the server (no rows in the browser) */
  big: null as any,
  /* finding keys with evidence (loadAll, setEvidence) */
  evKeys: {} as Record<string, number>,

  /* scale design stage 4: an import into a workspace shown from the server. steps as the upload dialog builds them;
     each scan's rows go up in pieces of about 8 MB, then one commit saves them all or nothing (the server checks the
     scans version this page loaded). Resolves { ok, entries, findings } or { ok: false, status, message } */
  bigImport: function (steps: any[], audit: any[]): Promise<any> {
    var ws = cacheWs,
      ver = cache.scans ? cache.scans.version : 0,
      id = "";
    P._together = (P._together || 0) + 1;
    emit({ type: "status", state: "saving" });
    var base = "/api/ws/" + enc(ws) + "/uploads";
    var send = api(base, { method: "POST", body: {} }).then(function (r: any) {
      id = r.id;
      var chain: Promise<any> = Promise.resolve();
      steps.forEach(function (st, i) {
        var piece: any[] = [],
          size = 0,
          seq = 0;
        function flush() {
          if (!piece.length) return;
          var rows = piece,
            n = seq++;
          piece = [];
          size = 0;
          chain = chain.then(function () {
            return api(base + "/" + enc(id) + "/rows", { method: "POST", body: { step: i, seq: n, rows: rows }, timeout: 120000 });
          });
        }
        (st.rows || []).forEach(function (row: any) {
          piece.push(row);
          size += JSON.stringify(row).length;
          if (size > 8 * 1024 * 1024) flush();
        });
        flush();
      });
      return chain.then(function () {
        return api(base + "/" + enc(id) + "/commit", {
          method: "POST",
          timeout: 600000,
          body: {
            version: ver,
            audit: audit || [],
            steps: steps.map(function (st) {
              return { batch: st.batch, mode: st.mode, vex: st.vex || [], aliases: st.aliases || [] };
            }),
          },
        });
      });
    });
    return send
      .then(
        function (r: any) {
          if (ws === cacheWs) {
            P.big = { head: r.head, rows: (P.big ? P.big.rows : 0) + (r.findings || 0) };
            cache.scans = entryOf(bigScansDoc(r.head), r.versions.scans, "scans");
            if (r.moved) evCache = {};
          }
          return { ok: true, entries: r.entries || [], findings: r.findings, head: r.head, versions: r.versions, moved: r.moved, vex: r.vex, notMerged: r.notMerged || [] };
        },
        function (e: ApiError) {
          return { ok: false, status: e.status, message: e.message };
        },
      )
      .then(function (res: any) {
        P._together = Math.max(0, P._together - 1);
        if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
        /* decisions, aliases, VEX… the server changed in the same commit (poll waits while a save is out) */
        return res.ok ? P.poll().then(function () { return res; }) : res;
      });
  },

  /* the session ended without a 401 reaching us (e.g. the activity ping saw no user): back to sign-in */
  authLost: function (message?: string) {
    emit({ type: "auth", message: message || "" });
  },

  on: function (fn: (e: StoreEvent) => void) {
    listeners.push(fn);
    return function () {
      listeners = listeners.filter(function (x) {
        return x !== fn;
      });
    };
  },

  /* resolves once every queued save has been attempted */
  idle: function () {
    return Promise.all(
      Object.keys(P._chain).map(function (n) {
        return P._chain[n];
      }),
    );
  },

  hasUnsaved: function () {
    return Object.keys(P._pending).length > 0 || P._together > 0;
  },

  /* load the whole workspace; rejects (never falls back to "empty") if the server can't answer */
  loadAll: function () {
    var ws = WS.current();
    return Promise.all([
      api("/api/stores/" + enc(ws) + "?parts=1&maxRows=" + bigRows()),
      api("/api/audit/" + enc(ws) + "?limit=" + AUDIT_CAP),
      /* which findings have evidence: the engine never folds one of them into another scanner's copy (ownRecord) */
      api("/api/evidence/" + enc(ws)),
    ]).then(function (r) {
      var remote = r[0] || {},
        out: Record<string, any> = {};
      /* edits that never reached the server (signed out mid-save, offline) survive a reload of the same
         workspace: re-sent if nobody saved that store since, otherwise reported as a conflict */
      var keep = ws === cacheWs ? P._pending : {},
        baseVer: Record<string, number> = {},
        baseData: Record<string, any> = {};
      Object.keys(keep).forEach(function (n) {
        baseVer[n] = cache[n] ? cache[n].version : 0;
        baseData[n] = cache[n] ? cache[n].data : null;
      });
      cache = {};
      evCache = {};
      P.evKeys = {};
      (r[2] || []).forEach(function (k) {
        P.evKeys[k] = 1;
      });
      cacheWs = ws;
      P._blocked = {};
      P._merges = {};
      P._pending = {};
      P._chain = {};
      var resend: string[] = [];
      var sx = remote.scans;
      P.big = sx && sx.data && sx.data.big ? { head: sx.data, rows: sx.data.rows || 0 } : null;
      STORE_NAMES.forEach(function (n) {
        var x = remote[n];
        if (n === "scans" && P.big) {
          /* server mode: the cache holds the scan list as App sees it; saves send the head only (_flush) */
          cache[n] = entryOf(bigScansDoc(P.big.head), x.version, n);
          out[n] = cache[n].data;
          return;
        }
        cache[n] = entryOf(x ? unpackData(n, x.data) : null, x ? x.version : 0, n);
        out[n] = cache[n].data;
        if (!(n in keep)) return;
        /* someone saved that store since: merge (D1) */
        var v = cache[n].version === baseVer[n] ? keep[n] : merge3(baseData[n], keep[n], cache[n].data).value;
        P._pending[n] = v;
        out[n] = v;
        resend.push(n);
      });
      resend.forEach(function (n) {
        P._enqueue(n);
      });
      out.audit = r[1].entries;
      out.auditTotal = r[1].total;
      return out;
    });
  },

  load: function (name: string) {
    return Promise.resolve(cache[name] ? cache[name].data : null);
  },

  /* save the latest value of a store. Identical values are skipped, so re-saving what was just loaded is free. */
  save: function (name: string, obj: any) {
    if (STORE_NAMES.indexOf(name) < 0) return Promise.resolve(false);
    /* read-only roles only keep their own view settings; the server would refuse anything else anyway */
    if (P.readOnly && name !== "prefs") return Promise.resolve(false);
    /* policy is administrators-only on the server; others never try */
    if (name === "policy" && !P.isAdmin) return Promise.resolve(false);
    if (cacheWs !== WS.current()) return Promise.resolve(false);
    P._pending[name] = obj === undefined ? null : obj;
    return P._enqueue(name);
  },

  /* read-modify-write on the latest value (including one still waiting to be saved) */
  update: function (name: string, fn: (cur: any) => any) {
    var cur =
      name in P._pending
        ? P._pending[name]
        : cache[name]
          ? cache[name].data
          : null;
    return P.save(name, fn(cur));
  },

  _enqueue: function (name: string) {
    var prev = P._chain[name] || Promise.resolve();
    /* the server accepts a VEX false positive only when the vex store already holds the statement, and a scanner's
       own false positive only when the saved scans mark it: remediation waits for both. Read inside the callback, so
       saves queued later in the same render (App saves scans after remediation) are waited for too */
    if (name === "remediation")
      prev = prev.then(function () {
        return Promise.all([P._chain.vex, P._chain.scans]);
      });
    /* PERF4: the scans store's check (its whole JSON, to find it unchanged after an import) in a task of its own, not
       in the render that queued it */
    if (name === "scans") prev = prev.then(turn);
    var run = prev.then(function () {
      return P._flush(name);
    });
    P._chain[name] = run.catch(function () {});
    return run;
  },

  _flush: function (name: string): Promise<boolean> {
    if (!(name in P._pending)) return Promise.resolve(true);
    if (P._blocked[name]) {
      delete P._pending[name];
      return Promise.resolve(false);
    }
    var obj = P._pending[name],
      cur = cache[name] || entryOf(null, 0),
      json = JSON.stringify(obj);
    if (textKey(json) === cur.json) {
      delete P._pending[name];
      return Promise.resolve(true);
    }
    var ws = cacheWs,
      sw = name === "scans" && !P.big ? scansWire(obj, cur.parts) : null;
    /* server mode: no rows here, so a scans save is the scan list only (rename, delete, clear): the same rows in the
       same order for the scans kept; one that would add or change rows is refused (imports go to the server) */
    if (name === "scans" && P.big) {
      if (obj && Array.isArray(obj.data) && obj.data.length) {
        delete P._pending[name];
        emit({ type: "refused", store: name, message: "This workspace is shown from the server; its findings can't be changed from this page." });
        return Promise.resolve(false);
      }
      var keep: Record<string, number> = {};
      ((obj && obj.batches) || []).forEach(function (b: any) {
        keep[String(b.id)] = 1;
      });
      sw = {
        wire:
          obj == null
            ? null
            : {
                v: obj.v,
                keyV: obj.keyV,
                seq: obj.seq,
                batches: obj.batches || [],
                /* a scan imported in pieces is stored as parts "<id>", "<id>#2"…: kept or dropped together */
                runs: (P.big.head.runs || []).filter(function (r: any) {
                  return keep[String(r[0]).split("#")[0]];
                }),
                parts: {},
              },
        parts: null,
      };
    }
    emit({ type: "status", state: "saving" });
    return api("/api/stores/" + enc(ws) + "/" + enc(name), {
      method: "PUT",
      body: { data: sw ? sw.wire : obj, version: cur.version },
      timeout: 60000,
    }).then(
      function (r) {
        if (ws !== cacheWs) {
          delete P._pending[name];
          return false;
        }
        cache[name] = entryOf(obj, r.version, name, json, sw ? sw.parts : undefined);
        if (name === "scans" && P.big && sw && sw.wire) P.big.head = Object.assign({}, P.big.head, { batches: sw.wire.batches, runs: sw.wire.runs, seq: sw.wire.seq });
        if (P._pending[name] === obj) delete P._pending[name];
        P._merges[name] = 0;
        P._delay = 2000;
        if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
        return true;
      },
      function (e: ApiError) {
        if (e.status === 409 && name === "scans" && P.big) {
          /* someone else changed the scans: the page reloads them (no rows to merge here) */
          P._blocked[name] = "conflict";
          delete P._pending[name];
          emit({ type: "conflict", store: name, by: e.data && e.data.by });
          if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
          return false;
        }
        if (e.status === 409) {
          if (e.data && e.data.data !== undefined) e.data.data = unpackData(name, e.data.data);
          /* our own earlier attempt landed (the reply was lost or timed out): the stored value is exactly what we
             sent, so it's saved, not someone else's change (BUG-P04-13) */
          if (e.data && e.data.data !== undefined && ws === cacheWs && JSON.stringify(e.data.data) === json) {
            cache[name] = entryOf(obj, e.data.version, name, json, sw ? sw.parts : undefined);
            if (P._pending[name] === obj) delete P._pending[name];
            if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
            return true;
          }
          /* someone else saved first: merge their change with ours and send the result against their version,
             instead of dropping this and every later edit (D1). prefs is one person's own slice: last write wins */
          if (
            e.data &&
            e.data.data !== undefined &&
            ws === cacheWs &&
            (P._merges[name] || 0) < 5
          ) {
            P._merges[name] = (P._merges[name] || 0) + 1;
            var latest = name in P._pending ? P._pending[name] : obj,
              theirs = cleanStore(name, e.data.data),
              mg = merge3(cur.data, latest, theirs);
            cache[name] = entryOf(theirs, +e.data.version || 0, name);
            P._pending[name] = mg.value;
            emit({ type: "merged", store: name, data: mg.value, by: e.data.by, conflicts: mg.conflicts });
            return P._flush(name);
          }
          P._blocked[name] = "conflict";
          delete P._pending[name];
          emit({ type: "conflict", store: name, by: e.data && e.data.by });
          /* nothing is being saved for it any more: don't leave the header on SAVING… (BUG-P04-14) */
          if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
          return false;
        }
        /* any other "no" from the server (400, 403, 404, 413, 415, 421 wrong host, 423 locked…) won't change on a
           retry; only 408 and 429 (and 5xx / no answer, below) are worth sending again (BUG-P13-03) */
        if (e.status >= 400 && e.status < 500 && e.status !== 401 && e.status !== 408 && e.status !== 429) {
          /* the server said no (role, separation of duties, size…): what's on screen no longer matches what's
             stored, so stop writing this store until the user reloads instead of re-sending it with every edit */
          P._blocked[name] = "refused";
          delete P._pending[name];
          emit({ type: "refused", store: name, message: e.message });
          if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
          return false;
        }
        if (e.status === 401) return false;
        /* network or server trouble: keep the value and retry with backoff. 429/408 mean the server is up
           but asked us to slow down: say that, not "unreachable" (C-SYNC-04) */
        /* answered: the VAPTLens server itself replied (with an error); a proxy's 5xx or no reply at all means it isn't
           there. Lets the screen say "server error" rather than "unreachable" (LB19) */
        emit({ type: "status", state: e.status === 429 || e.status === 408 || e.status === 503 ? "busy" : "offline", answered: !!(e && e.data) });
        P._scheduleRetry();
        return false;
      },
    );
  },

  /* several stores and the audit entries describing the change, in one request the server saves in one transaction:
     all of it or none (PERF1, an import). Waits for saves already queued for those stores, and later ones wait for
     it. Resolves { ok, entries } or { ok: false, status, store, message }: on failure nothing was saved and the
     values are not kept; on success they're the saved copies, so the app's own save effects find nothing to send. */
  /* an import is being prepared from what's on screen: no merging others' saves in meanwhile (that change would be
     written over), and the versions it started from, for saveTogether; release() when done */
  hold: function (): Record<string, number> {
    P._together++;
    var vs: Record<string, number> = {};
    Object.keys(cache).forEach(function (n) {
      vs[n] = cache[n].version;
    });
    return vs;
  },
  /* the store versions now, and later: the first of the given stores that changed since then to something other
     than the value given for it (expect[n]() = that store's value as the app saves it), or null. An import's state is
     taken at the click; a poll or a merged conflict landing before hold() would otherwise be written over. */
  versions: function (): Record<string, number> {
    var vs: Record<string, number> = {};
    Object.keys(cache).forEach(function (n) {
      vs[n] = cache[n].version;
    });
    return vs;
  },
  movedSince: function (v0: Record<string, number>, expect: Record<string, () => any>): string | null {
    for (var n in expect) {
      var cur = cache[n] ? cache[n].version : 0;
      if (cur === (v0[n] || 0)) continue;
      var e = expect[n]();
      if (cache[n].json !== textKey(JSON.stringify(e === undefined ? null : e))) return n;
    }
    return null;
  },
  release: function () {
    P._together = Math.max(0, P._together - 1);
    if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
  },
  /* prep (an import, PERF4): the scans wire importPayload already built, { scans: { base, value, sw } }, used when the
     stored copy is still the one it was built against */
  saveTogether: function (values: Record<string, any>, audit: any[], base?: Record<string, number>, prep?: any): Promise<any> {
    var ws = cacheWs;
    if (ws !== WS.current()) return Promise.resolve({ ok: false, status: 0, message: "The workspace changed. Nothing was saved." });
    var names = Object.keys(values).filter(function (n) {
      return STORE_NAMES.indexOf(n) >= 0 && n !== "prefs";
    });
    if (P.big && names.indexOf("scans") >= 0)
      return Promise.resolve({ ok: false, status: 0, store: "scans", message: "This workspace is shown from the server: importing into it from this page isn't available yet. Nothing was saved." });
    var bad = names.filter(function (n) {
      return P._blocked[n];
    });
    if (bad.length)
      return Promise.resolve({
        ok: false,
        status: 409,
        store: bad[0],
        message: "Saving " + bad[0] + " was stopped earlier (changed elsewhere or refused). Reload the page, then try again. Nothing was saved.",
      });
    var jsons: Record<string, string> = {},
      partsOf: Record<string, any> = {};
    names.forEach(function (n) {
      jsons[n] = JSON.stringify(values[n] === undefined ? null : values[n]);
    });
    P._together = (P._together || 0) + 1;
    emit({ type: "status", state: "saving" });
    var prev = Promise.all(
      names.map(function (n) {
        return P._chain[n] || Promise.resolve();
      }),
    );
    function body() {
      var stores: Record<string, any> = {};
      names.forEach(function (n) {
        var cur = cache[n] || entryOf(null, 0);
        /* against the version the change was made from: someone else's save since then is a 409, not overwritten */
        if (textKey(jsons[n]) === cur.json) return;
        var pw = prep && prep[n],
          sw = n !== "scans" ? null : pw && pw.value === values[n] && (pw.base || null) === (cur.parts || null) ? pw.sw : scansWire(values[n], cur.parts);
        if (sw) partsOf[n] = sw.parts;
        stores[n] = { data: sw ? sw.wire : values[n], version: base && n in base ? base[n] : cur.version };
      });
      return stores;
    }
    function done(versions: Record<string, number>) {
      Object.keys(versions).forEach(function (n) {
        if (!(n in jsons)) return;
        cache[n] = entryOf(values[n], versions[n], n, jsons[n], partsOf[n]);
        /* a value queued before or during this request is older than what was just saved */
        delete P._pending[n];
      });
    }
    /* the request timed out or the connection dropped: it may still have been saved. Saved exactly as sent → saved */
    function landed(stores: Record<string, any>) {
      return api("/api/stores/" + enc(ws) + "?parts=1").then(function (remote) {
        var vs: Record<string, number> = {};
        var all = Object.keys(stores).every(function (n) {
          var x = remote && remote[n];
          if (!x) return false;
          vs[n] = +x.version;
          return JSON.stringify(unpackData(n, x.data)) === jsons[n];
        });
        return all ? vs : null;
      });
    }
    /* the stores' JSON, the request's and sending it are each a task of their own: on a large import each takes a
       while, and together they stopped the page for seconds (PERF4) */
    var run = prev.then(turn).then(function (): any {
      if (ws !== cacheWs) return { ok: false, status: 0, message: "The workspace changed. Nothing was saved." };
      var stores = body();
      if (!Object.keys(stores).length && !(audit && audit.length)) return { ok: true, entries: [] };
      var req = JSON.stringify({ stores: stores, audit: audit || [] });
      return turn()
        .then(function () {
          return api("/api/stores/" + enc(ws), {
            method: "PUT",
            raw: new Blob([req], { type: "application/json" }),
            timeout: 180000,
          });
        })
        .then(
          function (r) {
            if (ws === cacheWs) done(r.versions || {});
            return { ok: true, entries: r.entries || [] };
          },
          function (e: ApiError) {
            var answered = e.status >= 400 && e.status < 500 && e.status !== 408 && e.status !== 429;
            var fail = {
              ok: false,
              status: e.status,
              store: e.data && e.data.store,
              message: e.message,
            };
            if (answered || !Object.keys(stores).length) return fail;
            return landed(stores).then(
              function (vs) {
                if (!vs || ws !== cacheWs) return fail;
                done(vs);
                /* saved, but the audit entries the server wrote aren't known here: they show on the next audit load */
                return { ok: true, entries: [] };
              },
              function () {
                return fail;
              },
            );
          },
        );
    });
    var settled = run.then(
      function (r) {
        P._together--;
        if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
        return r;
      },
      function (e) {
        P._together--;
        if (!P.hasUnsaved()) emit({ type: "status", state: "saved" });
        return { ok: false, status: 0, message: (e && e.message) || "Couldn't save." };
      },
    );
    names.forEach(function (n) {
      P._chain[n] = settled;
    });
    return settled;
  },

  /* someone else's saves: fetch only the stores whose version moved and that this tab isn't saving, and show them
     (D1: the screen used to stay stale until a reload) */
  poll: function () {
    var ws = cacheWs;
    /* not while a combined save is out: its own new versions would come back as "someone else's change" */
    if (!ws || ws !== WS.current() || P._together > 0) return Promise.resolve();
    return api("/api/store-versions/" + enc(ws))
      .then(function (vs) {
        return Promise.all(
          Object.keys(vs || {})
            .filter(function (n) {
              return (
                n !== "prefs" &&
                !!cache[n] &&
                vs[n].version > cache[n].version &&
                !(n in P._pending) &&
                !P._blocked[n]
              );
            })
            .map(function (n) {
              return api("/api/stores/" + enc(ws) + "/" + enc(n) + "?parts=1&maxRows=" + bigRows()).then(function (r) {
                if (ws !== cacheWs || n in P._pending || !(r.version > cache[n].version)) return;
                /* server mode: someone else's scans change arrives as the head; a workspace that grew past the size
                   while open keeps its rows until the page reloads */
                if (n === "scans" && r.data && r.data.big && !P.big) return;
                if (n === "scans" && P.big) {
                  if (!(r.data && r.data.big)) return;
                  P.big = { head: r.data, rows: r.data.rows || 0 };
                }
                var rd = n === "scans" && P.big ? bigScansDoc(r.data) : unpackData(n, r.data);
                cache[n] = entryOf(rd, r.version, n);
                emit({ type: "merged", store: n, data: rd, by: r.by, conflicts: 0 });
              });
            }),
        );
      })
      .catch(function () {});
  },

  _scheduleRetry: function () {
    if (P._retry) return;
    P._retry = setTimeout(function () {
      P._retry = null;
      P._delay = Math.min(P._delay * 2, 60000);
      Object.keys(P._pending).forEach(function (n) {
        P._enqueue(n);
      });
    }, P._delay);
  },

  /* evidence images per finding key */
  evidence: function (key: string): Promise<any[]> {
    if (evCache[key]) return Promise.resolve(evCache[key].data);
    var ws = WS.current();
    return api("/api/evidence/" + enc(ws) + "/" + enc(key)).then(function (r) {
      evCache[key] = entryOf(r.data || [], r.version || 0);
      return evCache[key].data;
    });
  },

  /* rejects on failure (conflict included) so the caller can tell the user; never writes over a list it didn't load */
  setEvidence: function (key: string, list: any[]): Promise<boolean> {
    var ws = WS.current(),
      cur = evCache[key];
    if (!cur)
      return Promise.reject(
        new Error("Evidence wasn't loaded; reopen the finding and try again."),
      );
    return api("/api/evidence/" + enc(ws) + "/" + enc(key), {
      method: "PUT",
      body: { data: list || [], version: cur.version },
      timeout: 60000,
    }).then(
      function (r) {
        evCache[key] = entryOf(list || [], r.version);
        if (list && list.length) P.evKeys[key] = 1;
        else delete P.evKeys[key];
        return true;
      },
      function (e: ApiError) {
        if (e.status === 409) {
          evCache[key] = entryOf(e.data.data || [], e.data.version);
          throw new Error(
            "Someone else changed this evidence. It has been reloaded; add yours again.",
          );
        }
        throw e;
      },
    );
  },

  evidenceKeys: function (): Promise<string[]> {
    return api("/api/evidence/" + enc(WS.current()));
  },
};

/* ---------- named workspaces (one per client/engagement) ---------- */
export var WS = {
  current: function () {
    try {
      return localStorage.getItem("vaptlens.ws.current") || "Default";
    } catch (e) {
      return "Default";
    }
  },
  setCurrent: function (name: string) {
    try {
      localStorage.setItem("vaptlens.ws.current", name);
    } catch (e) {}
  },
  list: function (): Promise<
    { name: string; createdAt: string; createdBy: string; restricted?: boolean }[]
  > {
    return api("/api/workspaces");
  },
  create: function (name: string) {
    return api("/api/workspaces", { method: "POST", body: { name: name } });
  },
  /* wait for pending saves of the current workspace, then load the other one */
  switchTo: function (name: string) {
    return P.idle().then(function () {
      if (P.hasUnsaved())
        throw new Error(
          "Some changes haven't reached the server yet. Try again once it's back.",
        );
      WS.setCurrent(name);
      return P.loadAll();
    });
  },
  remove: function (name: string) {
    return api("/api/workspaces/" + enc(name), { method: "DELETE" });
  },
  members: function (ws?: string): Promise<
    {
      userId: string;
      username: string;
      name: string;
      role: string;
      addedAt: string;
      addedBy: string;
    }[]
  > {
    return api("/api/workspaces/" + enc(ws || WS.current()) + "/members");
  },
  addMember: function (
    ws: string,
    user: { userId?: string; username?: string },
  ) {
    return api("/api/workspaces/" + enc(ws) + "/members", {
      method: "POST",
      body: user,
    });
  },
  openToAll: function (ws: string) {
    return api("/api/workspaces/" + enc(ws) + "/open", { method: "POST", body: {} });
  },
  removeMember: function (ws: string, userIdOrName: string) {
    return api("/api/workspaces/" + enc(ws) + "/members/" + enc(userIdOrName), {
      method: "DELETE",
    });
  },
};

/* ---------- audit log: appended and hash-chained by the server, stamped with the signed-in user ---------- */
export var AUDIT = {
  append: function (action: string, detail: string, ref?: any, ws?: string) {
    var body: any = { action: action, detail: detail };
    if (ref) body.ref = ref;
    return api("/api/audit/" + enc(ws || WS.current()), {
      method: "POST",
      body: body,
    });
  },
  /* audit chains that came with restored backups, kept as read-only history (D9) */
  archive: function (ws?: string): Promise<any[]> {
    return api("/api/audit/" + enc(ws || WS.current()) + "/archive");
  },
  verify: function (
    ws?: string,
  ): Promise<{ ok: boolean; n?: number; at?: number; reason?: string }> {
    return api("/api/audit/" + enc(ws || WS.current()) + "/verify");
  },
  list: function (ws?: string, limit?: number) {
    return api(
      "/api/audit/" +
        enc(ws || WS.current()) +
        "?limit=" +
        (limit || AUDIT_CAP),
    );
  },
};

/* ---------- local vulnerability intelligence pipeline ---------- */
export type CveExploit = {
  id: string;
  cve?: string;
  title?: string;
  type?: string;
  platform?: string;
  date?: string;
  author?: string;
  url?: string;
};

export type LinkedRecord = {
  source: string;
  id: string;
  url: string;
  link: "explicit" | "parsed" | "inferred";
  via: string;
  verify: boolean;
  checked?: string | null;
  state?: "listed" | "not_listed" | "unknown";
  note?: string;
  date?: string;
};

export type CveIntel = {
  cve: string;
  description?: string;
  cvss?: number;
  vector?: string;
  version?: string;
  severity?: string;
  cwes?: string[];
  references?: string[];
  kev?: {
    listed: boolean;
    state?: "listed" | "not_listed" | "unknown";
    checked?: string | null;
    due?: string;
    added?: string;
    ransom?: boolean;
  };
  epss?: {
    score?: number;
    percentile?: number;
  };
  exploits?: CveExploit[];
  linked?: LinkedRecord[];
  offline?: boolean;
  sources?: Record<string, { name: string; url?: string; [key: string]: any }>;
  source?: string;
};

export type IntelFeedStatus = {
  count?: number;
  updated_at?: string;
  version?: string;
  status?: string;
  url?: string;
  [key: string]: any;
};

export type IntelStatus = {
  kev?: IntelFeedStatus;
  epss?: IntelFeedStatus;
  exploitdb?: IntelFeedStatus;
  nvd?: IntelFeedStatus;
  mitre?: IntelFeedStatus;
  osv?: IntelFeedStatus;
  cveCache?: { count: number };
  [key: string]: any;
};

/* scale design stages 3/5: the findings as the server counts, filters and pages them (the open list, decisions applied) */
export var FINDINGS = {
  /* built: whether the server has worked them out; current: from what's stored now; building: a build is running */
  status: function (wait?: boolean) {
    return api("/api/ws/" + enc(WS.current()) + "/derived" + (wait ? "?wait=1" : ""), { timeout: 600000 });
  },
  summary: function () {
    return api("/api/ws/" + enc(WS.current()) + "/summary");
  },
  /* one page of every stored row (screen/rows), after the last page's "next" */
  rows: function (after: string) {
    return api("/api/ws/" + enc(WS.current()) + "/screen/rows?after=" + enc(after || ""), { timeout: 600000 });
  },
  /* params: state (active|parked|fixed|all), sev ("critical,high"), host, tool, q, kev, breached, sort, offset, limit */
  list: function (params: Record<string, any>) {
    var sp = new URLSearchParams();
    Object.keys(params || {}).forEach(function (k) {
      if (params[k] != null && params[k] !== "") sp.set(k, String(params[k]));
    });
    return api("/api/ws/" + enc(WS.current()) + "/findings?" + sp.toString());
  },
  one: function (key: string) {
    return api("/api/ws/" + enc(WS.current()) + "/findings/" + enc(key));
  },
  /* server mode: a host alias set by hand; the server moves the stored findings, decisions and evidence (fold.mjs).
     The other stores it changed come in through P.poll(); screenshots are read again */
  alias: function (pairs: string[][]) {
    return api("/api/ws/" + enc(WS.current()) + "/aliases", { method: "POST", body: { pairs: pairs }, timeout: 600000 }).then(function (r: any) {
      if (r.head && P.big) {
        P.big = { head: r.head, rows: P.big.rows };
        cache.scans = entryOf(bigScansDoc(r.head), r.versions.scans, "scans");
      }
      if (r.moved) evCache = {};
      return P.poll().then(function () {
        return r;
      });
    });
  },
  /* server mode's evidence pack: the digest goes up, a one-time id comes back for the download link */
  evidencePack: function (digest: string) {
    return api("/api/ws/" + enc(WS.current()) + "/export/evidence", { method: "POST", body: { digest: digest } });
  },
  /* what a screen counts (assets, sla, report), worked out on the server */
  screen: function (kind: string, params?: Record<string, string>) {
    var qs = params ? new URLSearchParams(params).toString() : "";
    return api("/api/ws/" + enc(WS.current()) + "/screen/" + enc(kind) + (qs ? "?" + qs : ""), { timeout: 120000 });
  },
};
export var INTEL = {
  status: function (): Promise<IntelStatus> {
    return api("/api/intel/status");
  },
  sync: function (feed?: string): Promise<{ ok: boolean; message?: string }> {
    return api("/api/intel/sync", {
      method: "POST",
      body: feed ? { feed: feed } : {},
    });
  },
  cve: function (cve: string, refresh?: boolean): Promise<CveIntel> {
    return api("/api/intel/cve/" + enc(cve) + (refresh ? "?refresh=1" : ""));
  },
  /* the server takes 200 CVEs a request; a package finding can carry more */
  lookup: function (cves: string[]): Promise<Record<string, CveIntel>> {
    var all: Record<string, CveIntel> = {};
    function from(i: number): Promise<Record<string, CveIntel>> {
      return api("/api/intel/lookup", { method: "POST", body: { cves: cves.slice(i, i + 200) }, timeout: 60000 }).then(function (r) {
        Object.assign(all, r);
        return i + 200 < cves.length ? from(i + 200) : all;
      });
    }
    return from(0);
  },
};

/* ---------- module 1: redacted scan upload & listing ---------- */
export type RedactedScanUpload = {
  workspace?: string;
  scanner: string;
  label?: string;
  scanDate?: string;
  duplicateCount?: number;
  redactionStats?: Record<string, any>;
  findings: any[];
};

export var SCANS = {
  upload: function (
    payload: RedactedScanUpload,
  ): Promise<{ ok: boolean; scanId: string; findingCount: number }> {
    return api("/api/scans", {
      method: "POST",
      body: Object.assign({ workspace: WS.current() }, payload),
      timeout: 60000,
    });
  },
  list: function (ws?: string): Promise<any[]> {
    return api("/api/scans?workspace=" + enc(ws || WS.current()));
  },
  findings: function (params?: {
    workspace?: string;
    scanId?: string;
    severity?: string;
    asset?: string;
    cve?: string;
    limit?: number;
  }): Promise<any[]> {
    var q = ["workspace=" + enc((params && params.workspace) || WS.current())];
    if (params && params.scanId) q.push("scanId=" + enc(params.scanId));
    if (params && params.severity) q.push("severity=" + enc(params.severity));
    if (params && params.asset) q.push("asset=" + enc(params.asset));
    if (params && params.cve) q.push("cve=" + enc(params.cve));
    if (params && params.limit) q.push("limit=" + enc(String(params.limit)));
    return api("/api/findings?" + q.join("&"));
  },
};

/* ---------- module 2: multi-agent AI triage engine ---------- */
export type AgentTrace = {
  id?: string;
  findingId?: string;
  finding_id?: string;
  agent: string;
  provider: string;
  model: string;
  inputHash?: string;
  input_hash?: string;
  output: any;
  passed: boolean;
  attempt: number;
  latencyMs?: number;
  latency_ms?: number;
  created_at?: string;
};

export type TriageResult = {
  id?: string;
  findingId?: string;
  finding_id?: string;
  risk_score: number;
  priority_tier: string;
  ssvc_decision: string;
  justification: string;
  enrichment: any;
  remediation: any;
  verified: boolean;
  needs_review: boolean;
  retries: number;
};

export type TriageRunResponse = {
  ok?: boolean;
  runId?: string;
  run?: any;
  status?: string;
  findingCount?: number;
  completedCount?: number;
  needsReviewCount?: number;
  results: TriageResult[];
  traces: AgentTrace[];
};

export var TRIAGE = {
  run: function (payload: {
    workspace?: string;
    scanId?: string;
    findings?: any[];
    threshold?: number;
    maxRetries?: number;
    strategy?: string;
    assetContext?: { exposure?: string; sensitivity?: string };
    async?: boolean;
  }): Promise<TriageRunResponse> {
    return api("/api/triage/run", {
      method: "POST",
      body: Object.assign({ workspace: WS.current() }, payload),
      timeout: 120000,
    });
  },
  list: function (ws?: string): Promise<any[]> {
    return api("/api/triage?workspace=" + enc(ws || WS.current()));
  },
  get: function (runId: string): Promise<TriageRunResponse> {
    return api("/api/triage/" + enc(runId));
  },
  /* latest saved result for one finding, matched on its redacted title, host alias and port */
  forFinding: function (q: { title: string; asset: string; port?: any }, ws?: string): Promise<TriageRunResponse> {
    return api(
      "/api/triage/finding?workspace=" + enc(ws || WS.current()) +
        "&title=" + enc(q.title) + "&asset=" + enc(q.asset) +
        (q.port != null && q.port !== "" ? "&port=" + enc(String(q.port)) : ""),
    );
  },
  evaluatePrompts: function (payload: {
    dataset: any[];
    strategies?: string[];
  }): Promise<{ ok: boolean; report: any[] }> {
    return api("/api/triage/evaluate-prompts", {
      method: "POST",
      body: payload,
      timeout: 120000,
    });
  },
};

/* ---------- module 3: n8n approval workflow automation ---------- */
export type ApprovalStateResponse = {
  approvals: any[];
  tickets: any[];
  retests: any[];
  executions: any[];
};

export var APPROVALS = {
  list: function (ws?: string): Promise<ApprovalStateResponse> {
    return api("/api/approvals?workspace=" + enc(ws || WS.current()));
  },
  request: function (payload: {
    workspace?: string;
    findingId?: string;
    triageRunId?: string;
    title: string;
    severity?: string;
    riskScore?: number;
    ssvcDecision?: string;
    assetRef?: string;
    aiReasoning?: string;
    approverEmail: string;
    secondaryApproverEmail?: string;
    ttlHours?: number;
  }): Promise<{
    ok: boolean;
    approvalId: string;
    status: string;
    dispatchStatus: string;
  }> {
    return api("/api/approvals/request", {
      method: "POST",
      body: Object.assign({ workspace: WS.current() }, payload),
    });
  },
  resend: function (id: string): Promise<{ ok: boolean; dispatchStatus: string; expiresAt: string }> {
    return api("/api/approvals/" + encodeURIComponent(id) + "/resend", {
      method: "POST",
      body: {},
    });
  },
  cancel: function (id: string, reason?: string): Promise<{ ok: boolean; status: string }> {
    return api("/api/approvals/" + encodeURIComponent(id) + "/cancel", {
      method: "POST",
      body: { reason: reason || "" },
    });
  },
  escalate: function (payload?: {
    workspace?: string;
    reminderHours?: number;
    slaHours?: number;
    force?: boolean;
  }): Promise<any> {
    return api("/api/approvals/escalate", {
      method: "POST",
      body: Object.assign({ workspace: WS.current() }, payload || {}),
    });
  },
  checkRetests: function (payload?: {
    workspace?: string;
    scanId?: string;
    forceDue?: boolean;
  }): Promise<any> {
    return api("/api/retests/check", {
      method: "POST",
      body: Object.assign({ workspace: WS.current() }, payload || {}),
    });
  },
};

/* ---------- full backup / restore of the current workspace (administrators; includes every evidence image) ----------
   Scale design stage 6: a backup is streamed by the server (format 3, one line per scan part) and kept as a file
   (Blob, which the browser can hold on disk), never parsed or rebuilt in the page; a restore sends the chosen file as
   it is. A download that stops early has no end line and is refused here, before it can be kept as a backup */
function downloadBackup(path: string): Promise<Blob> {
  return fetch(path, { credentials: "same-origin", cache: "no-store" }).then(
    function (res) {
      if (!res.ok)
        return res.text().then(function (t) {
          var d = null;
          try {
            d = JSON.parse(t);
          } catch (e) {}
          var err = new Error((d && d.error) || "Request failed (" + res.status + ")") as ApiError;
          err.status = res.status;
          if (res.status === 401) emit({ type: "auth", message: "" });
          throw err;
        });
      var lines = /ndjson/i.test(res.headers.get("content-type") || "");
      return res.blob().then(function (b) {
        if (!lines) return b;
        return b
          .slice(Math.max(0, b.size - 256))
          .text()
          .then(function (tail) {
            if (!/"end":true/.test(tail)) throw new Error("The backup download stopped before the end. Nothing was saved; try again.");
            return b;
          });
      });
    },
    function () {
      throw new Error("The backup download stopped before the end. Nothing was saved; try again.");
    },
  );
}
export function exportWorkspace(): Promise<Blob> {
  return P.idle().then(function () {
    return downloadBackup("/api/workspaces/" + enc(WS.current()) + "/export");
  });
}

/* safety copies the server took before restores (D10): each one is a backup file, restored the normal way */
export function listSafetyCopies(): Promise<any[]> {
  return api("/api/workspaces/" + enc(WS.current()) + "/safety");
}
export function safetyCopy(id: string): Promise<Blob> {
  return downloadBackup("/api/workspaces/" + enc(WS.current()) + "/safety/" + enc(id));
}

/* what a chosen file says about itself, from its first 64 KB (the file isn't read whole) */
export function backupInfo(file: Blob): Promise<{ at: string | null; format: number }> {
  return file
    .slice(0, 65536)
    .text()
    .then(function (t) {
      if (!/"app"\s*:\s*"VAPTLens"/.test(t)) throw new Error("This isn't a VAPTLens backup file.");
      var f = /"format"\s*:\s*(\d+)/.exec(t),
        at = /"exportedAt"\s*:\s*"([^"]*)"/.exec(t);
      if (!f || (f[1] !== "2" && f[1] !== "3"))
        throw new Error("This backup is from the old browser-only version and can't be restored on the server.");
      return { at: at ? at[1] : null, format: +f[1] };
    });
}

/* the file is sent as it is. staged: the id from a 409 restore_shrinks answer, when the user has seen that the backup
   holds less than the workspace and restores it anyway (D10); the file isn't sent again */
export function importWorkspace(file: Blob, staged?: string) {
  var path = "/api/workspaces/" + enc(WS.current()) + "/import";
  if (staged) return api(path, { method: "POST", body: { staged: staged, allowShrink: true }, timeout: 3600000 });
  return api(path, { method: "POST", raw: file, timeout: 3600000 });
}

/* ---------- small key/value cache in this browser for public data only (e.g. the KEV feed) ---------- */
export var IDB = {
  get: function (k: string) {
    try {
      var raw = localStorage.getItem("vaptlens.kv." + k);
      return Promise.resolve(raw ? JSON.parse(raw) : undefined);
    } catch (e) {
      return Promise.resolve(undefined);
    }
  },
  set: function (k: string, v: any) {
    try {
      localStorage.setItem("vaptlens.kv." + k, JSON.stringify(v));
      return Promise.resolve(true);
    } catch (e) {
      return Promise.resolve(false);
    }
  },
};

/* read a File as text, un-gzipping .gz with the browser's DecompressionStream */
export function readFileText(f: File): Promise<string> {
  if (/\.gz$/i.test(f.name) && (window as any).DecompressionStream)
    return new Response(
      f.stream().pipeThrough(new (window as any).DecompressionStream("gzip")),
    ).text();
  return new Promise(function (res, rej) {
    var r = new FileReader();
    r.onload = function () {
      res(r.result as string);
    };
    r.onerror = function () {
      rej(new Error("the file couldn't be read"));
    };
    r.readAsText(f);
  });
}

/* downscale an image file to ≤ 1600px JPEG data URL */
export function imageToDataUrl(file: File): Promise<string> {
  return new Promise(function (res, rej) {
    var fr = new FileReader();
    fr.onerror = function () {
      rej(new Error("couldn't read the image"));
    };
    fr.onload = function () {
      var img = new Image();
      img.onerror = function () {
        rej(new Error("that file isn't an image"));
      };
      img.onload = function () {
        var s = Math.min(1, 1600 / Math.max(img.width, img.height)),
          c = document.createElement("canvas");
        c.width = Math.round(img.width * s);
        c.height = Math.round(img.height * s);
        c.getContext("2d")?.drawImage(img, 0, 0, c.width, c.height);
        res(c.toDataURL("image/jpeg", 0.85));
      };
      img.src = fr.result as string;
    };
    fr.readAsDataURL(file);
  });
}
