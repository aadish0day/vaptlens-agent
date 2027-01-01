/* An upload, as one change (PERF1): every scan date of it is folded, oldest first, over a copy of the workspace state,
   exactly as importing the dates one upload at a time would (merge or new scan, aliases, moved findings, VEX, scanner
   false positives, rules, audit entries), then App saves the result in one request and shows it in one update.
   The old path imported one date per render: the whole engine ran once per date and React kept earlier results
   alive in queued updates, so 134 dates took the tab past 4 GB and a crash left whatever dates had been saved.
   Pure: no React, no server. The engine runs in lite mode between dates (latest-scan rows + first rows only). */
import { activeOf, auditParts, engineEnvOf, mergeGovKeys, overSaveLimit, slimRows, vexPatchGov, vexCounts } from "@/app/appUtils";
export { vexPatchGov, vexCounts };
import { scansBase, scansWire } from "@/lib/store";
import { nextTask } from "@/lib/tasks";
import { libraryMatch } from "@/app/lib/export";
import { uniq } from "@/app/lib/common";
import { aliasRows, applyRules, applyVex, assetOf, canonHost, fingerprint, mergeVex, migrateKeys, engineHosts, runEngine, runEngineAsync, scanFpStatements, sourcesOf,
  aliasText,
} from "@/lib/engine";

/* the workspace state an import reads and writes */
export type ImportState = {
  raw: any[];
  batches: any[];
  seq: number;
  aliases: Record<string, string>;
  vexList: any[];
  gov: Record<string, any>;
  campaigns: any[];
  assets: Record<string, any>;
  engagement: any;
  ticketSeq: number;
};
/* one scan date of the upload, as the dialog built it */
export type ImportStep = { batch: any; rows: any[]; mode: string; vex?: any[]; aliases?: any[] };
export type ImportEnv = {
  isAdmin: boolean;
  username: string;
  library: any[];
  rules: any[];
  engine: any /* intel, sla, slaFor: runEngine's env without governance */;
  now: () => string;
  stamp?: () => string;
};
export type Toast = { title: string; message?: string; tone?: string; keep?: boolean };
export type ImportResult = {
  st: ImportState;
  logs: { action: string; detail: string; ref?: any }[];
  toasts: Toast[];
  moves: Record<string, string>[] /* finding keys that moved, in order: their evidence follows after the save */;
  imported: number;
  scans: number;
  vexOnly: boolean;
};

/* R1: the scan a file was already imported in, or null. By content: its digest is on a scan. For scans imported
   before digests only (no digests on them): a scan of the same date lists the same file name and holds every finding
   the file reports. A scan with digests is matched by content alone, so a same-day re-scan under the same name that
   found less (it proves fixes, D7) is never taken for a copy. raw null (no rows in the page): digests only.
   cache: an object kept while batches and rows don't change */
export function duplicateOf(f, batches, raw, cache) {
  cache = cache || {};
  if (!cache.dig) {
    cache.dig = {};
    cache.keys = {};
    (batches || []).forEach(function (b) {
      (b.digests || []).forEach(function (d) {
        cache.dig[d] = b;
      });
    });
  }
  if (f.digest && cache.dig[f.digest]) return cache.dig[f.digest];
  if (!raw || !f.scanDate || !f.rows || !f.rows.length) return null;
  var cands = (batches || []).filter(function (b) {
    return (
      !(b.digests && b.digests.length) &&
      b.date === f.scanDate &&
      (b.files || [b.file]).some(function (n) {
        n = String(n || "");
        return n === f.name || n.indexOf(f.name + " (") === 0;
      })
    );
  });
  if (!cands.length) return null;
  var fk = f.rows.map(function (x) {
    return x.key || fingerprint(x);
  });
  return (
    cands.find(function (b) {
      var ks = cache.keys[b.id];
      if (!ks) {
        ks = cache.keys[b.id] = {};
        raw.forEach(function (x) {
          if (x.batch === b.id) ks[x.key] = 1;
        });
      }
      return fk.every(function (k) {
        return ks[k];
      });
    }) || null
  );
}
/* a merged scan covers what each part covered, per scanner */
export function mergeScopeBy(x, batch) {
  var out = {};
  if (x.scopeBy)
    Object.keys(x.scopeBy).forEach(function (k) {
      out[k] = x.scopeBy[k].slice();
    });
  else
    sourcesOf(x.tools).forEach(function (src) {
      out[src] = (x.scope || []).slice();
    });
  var add = batch.scopeBy || {};
  if (!batch.scopeBy)
    sourcesOf(batch.tool).forEach(function (src) {
      add[src] = batch.scope || [];
    });
  Object.keys(add).forEach(function (k) {
    out[k] = uniq((out[k] || []).concat(add[k]));
  });
  return out;
}

/* findings re-keyed: governance and campaign membership follow (evidence is moved by App after the save) */
export function moveKeys(S: ImportState, map, moves) {
  if (!Object.keys(map).length) return;
  S.gov = mergeGovKeys(S.gov, map);
  S.campaigns = S.campaigns.map(function (c) {
    return Object.assign({}, c, {
      keys: uniq(
        (c.keys || []).map(function (k) {
          return map[k] || k;
        }),
      ),
    });
  });
  moves.push(map);
}

/* add alias → canonical pairs; fold saved findings, scopes, governance and assets onto the canonical host.
   Returns the new alias map, or null when nothing was added. */
export function addAliasesTo(S: ImportState, pairs, why, out: { logs: any[]; moves: any[] }) {
  var n = Object.assign({}, S.aliases),
    added = [];
  pairs.forEach(function (pq) {
    var a = String(pq[0] || "")
        .toLowerCase()
        .trim(),
      c = String(pq[1] || "")
        .toLowerCase()
        .trim();
    if (!a || !c || a === c || n[a] === c) return;
    if (canonHost(c, n) === a) return; /* would loop */
    if (n[a] && why === "scan") return; /* an alias someone set by hand wins over a scanner's */
    n[a] = c;
    added.push(a + " → " + c);
  });
  if (!added.length) return null;
  S.aliases = n;
  var r = aliasRows(S.raw, n),
    ks = Object.keys(r.map);
  if (
    r.rows.some(function (x, i) {
      return x !== S.raw[i];
    })
  )
    S.raw = r.rows;
  S.batches = S.batches.map(function (b0) {
    if (!b0.scope && !b0.scopeBy) return b0;
    var sb = null;
    if (b0.scopeBy) {
      sb = {};
      Object.keys(b0.scopeBy).forEach(function (k) {
        sb[k] = uniq(
          b0.scopeBy[k].map(function (hh) {
            return canonHost(hh, n);
          }),
        );
      });
    }
    return Object.assign({}, b0, {
      scope: uniq(
        (b0.scope || []).map(function (hh) {
          return canonHost(hh, n);
        }),
      ),
      scopeBy: sb || undefined,
    });
  });
  moveKeys(S, r.map, out.moves);
  var B = Object.assign({}, S.assets),
    ch = false;
  Object.keys(n).forEach(function (a) {
    if (B[a]) {
      var c = canonHost(a, n);
      B[c] = Object.assign({}, B[a], B[c] || {});
      delete B[a];
      ch = true;
    }
  });
  if (ch) S.assets = B;
  out.logs.push({
    action: "ALIAS",
    detail:
      (why === "scan" ? "Learned from scan: " : why === "path" ? "Same Windows folder written with \\ and /: " : "Set by hand: ") +
      aliasText(added) +
      (ks.length ? " · " + ks.length + " findings merged" : ""),
  });
  return n;
}

function vexOn(S: ImportState, list, findings, govCheck, E: ImportEnv, toasts: Toast[]) {
  S.vexList = list;
  var patch = applyVex(list, findings, govCheck),
    rv = vexCounts(patch);
  if (Object.keys(patch).length) S.gov = vexPatchGov(S.gov, patch, E.isAdmin, E.username, E.now());
  if (!E.isAdmin && rv.set)
    toasts.push({
      title: rv.set + " VEX suppressions sent for approval",
      message: "An administrator approves false positives, including ones from VEX.",
      tone: "info",
    });
  return rv;
}

/* rule results onto governance (a new ticket only where there is none) and campaigns */
export function rulePatchGov(o, patches, nextTicket) {
  var n = Object.assign({}, o);
  Object.keys(patches).forEach(function (k) {
    var p = Object.assign({}, patches[k]);
    if (p.ticket === "__new__") {
      if (o[k] && o[k].ticket) delete p.ticket;
      else p.ticket = nextTicket();
    }
    delete p.campaign;
    n[k] = Object.assign({}, o[k] || {}, p);
  });
  return n;
}
export function ruleCampaigns(cs, patches) {
  var add = Object.keys(patches).filter(function (k) {
    return patches[k].campaign;
  });
  if (!add.length) return cs;
  return cs.map(function (c) {
    var ks = add.filter(function (k) {
      return patches[k].campaign === c.id && c.keys.indexOf(k) < 0;
    });
    return ks.length ? Object.assign({}, c, { keys: c.keys.concat(ks) }) : c;
  });
}
export function ticketOf(n) {
  return "SEC-" + String(n).padStart(4, "0");
}

function liteEnv(S: ImportState, E: ImportEnv) {
  return Object.assign(engineEnvOf(S.gov, Object.assign({}, E.engine, { assets: S.assets })), { lite: true });
}
function liteEngine(S: ImportState, E: ImportEnv) {
  return runEngine(S.raw, S.batches, liteEnv(S, E));
}

/* the rules a finished import runs (all enabled rules, when one of them runs on import), on the open list it left */
function rulesAfter(S: ImportState, E: ImportEnv, eng, out: { logs: any[]; ruled: Record<string, number> }) {
  var res = applyRules(E.rules, activeOf(eng.data, eng.latest, S.gov, eng.findings, S.batches), S.gov, {
    buOf: function (hh) {
      return assetOf(hh, S.assets).bu;
    },
    campaignHas: function (cid, k) {
      var c = S.campaigns.find(function (x) {
        return x.id === cid;
      });
      return !c || c.keys.indexOf(k) >= 0;
    },
  });
  var keys = Object.keys(res.patches);
  if (!keys.length) return;
  S.campaigns = ruleCampaigns(S.campaigns, res.patches);
  S.gov = rulePatchGov(S.gov, res.patches, function () {
    S.ticketSeq += 1;
    return ticketOf(S.ticketSeq);
  });
  out.logs.push({
    action: "RULES",
    detail: res.hits
      .filter(function (x) {
        return x.n;
      })
      .map(function (x) {
        return x.rule + " → " + x.n;
      })
      .join("; "),
    ref: keys.length === 1 ? keys[0] : keys,
  });
  keys.forEach(function (k) {
    out.ruled[k] = 1;
  });
}

/* fold the steps, oldest first. st0 is not changed. */
export function foldImport(st0: ImportState, steps: ImportStep[], E: ImportEnv): ImportResult {
  var f = folder(st0, steps, E);
  while (f.next());
  return f.result();
}
/* the same, giving the browser a moment between dates (input, paint, a progress label) */
export function foldImportAsync(st0: ImportState, steps: ImportStep[], E: ImportEnv, onStep?: (done: number, of: number) => void): Promise<ImportResult> {
  var f = folder(st0, steps, E),
    i = 0;
  return new Promise(function (ok, bad) {
    function go() {
      try {
        var t0 = Date.now();
        /* a few dates per slice when they're quick; the engine between dates runs in slices of its own (PERF4) */
        while (!f.needsEngine() && f.next()) {
          i++;
          if (Date.now() - t0 > 40) {
            if (onStep) onStep(i, steps.length);
            setTimeout(go, 0);
            return;
          }
        }
        if (f.needsEngine()) {
          f.engineAsync().then(function (e) {
            try {
              f.giveEngine(e);
            } catch (x) {
              bad(x);
              return;
            }
            go();
          }, bad);
          return;
        }
        ok(f.result());
      } catch (e) {
        bad(e);
      }
    }
    go();
  });
}
function folder(st0: ImportState, steps: ImportStep[], E: ImportEnv) {
  var S: ImportState = Object.assign({}, st0);
  var logs = [],
    toasts: Toast[] = [],
    moves = [],
    ruled = {},
    imported = 0,
    scans = 0,
    vexOnly = false;
  var out = { logs: logs, moves: moves, ruled: ruled };
  var runsRules = (E.rules || []).some(function (r) {
    return r.enabled !== false && r.onImport !== false;
  });
  /* the engine as the next date (and the last date's rules) see it: worked out when it's first read, so the last date of
     an import without automation rules doesn't run it at all (nothing reads it after the last date) */
  var pre = null,
    rulesDue = false,
    at = 0;
  function needsEngine() {
    return !pre && (at < steps.length || rulesDue);
  }
  function giveEngine(e) {
    pre = e;
    /* rules set team, tags, tickets and campaigns, never what the engine reads, so pre stays valid after them */
    if (rulesDue) {
      rulesDue = false;
      rulesAfter(S, E, pre, out);
    }
  }
  function step(a, k) {
    var batch = a.batch,
      rows = a.rows,
      vex = a.vex,
      gov0 = S.gov,
      batches0 = S.batches;
    var m0 = moves.length;
    /* the findings as this step's moves left them (pre was worked out before them): a VEX decision never lands on a key
       that just moved away (it did: an orphan decision on the old key, beside the right one on the new key) */
    function firstsNow() {
      var mv = {};
      moves.slice(m0).forEach(function (m) {
        Object.assign(mv, m);
      });
      return pre.firsts.map(function (f) {
        return mv[f.key] ? Object.assign({}, f, { key: mv[f.key], host: canonHost(f.host, S.aliases) }) : f;
      });
    }
    var merge = a.mode === "merge" && S.batches.length > 0,
      latest = pre.latest;
    var latestB = S.batches.find(function (x) {
      return x.id === latest;
    });
    /* merging keeps the target scan's date; a file from another day becomes its own scan so ages and SLAs stay honest */
    if (merge && latestB && batch.date && batch.date !== latestB.date) {
      merge = false;
      toasts.push({
        title: "Imported as a new scan",
        message: "The file is dated " + batch.date + " but the latest scan is " + latestB.date + ", so it wasn't merged.",
        tone: "info",
      });
    }
    /* L3: a Windows folder is one host whichever slash the scanner wrote (c:\\a\\b and c:/a/b): a host with a backslash
       (never in a real host name) is folded into its "/" spelling, saved findings, status, notes and history with it */
    var pathPairs = [];
    S.raw.concat(rows).forEach(function (x) {
      var h = String(x.host || "");
      if (h.indexOf("\\") >= 0) pathPairs.push([h, h.replace(/\\/g, "/")]);
    });
    if (pathPairs.length) addAliasesTo(S, pathPairs, "path", out);
    /* host aliases the scanners reported (FQDN/NetBIOS → IP): fold saved data, then this import */
    var amap = S.aliases;
    if (a.aliases && a.aliases.length) amap = addAliasesTo(S, a.aliases, "scan", out) || S.aliases;
    rows = rows.map(function (x) {
      var c = canonHost(x.host, amap);
      return c === String(x.host || "").toLowerCase() ? x : Object.assign({}, x, { host: c });
    });
    var sb0 = {};
    Object.keys(batch.scopeBy || {}).forEach(function (src) {
      sb0[src] = uniq(
        batch.scopeBy[src].map(function (hh) {
          return canonHost(hh, amap);
        }),
      );
    });
    batch = Object.assign({}, batch, {
      scope: uniq(
        (batch.scope || []).map(function (hh) {
          return canonHost(hh, amap);
        }),
      ),
      scopeBy: batch.scopeBy ? sb0 : undefined,
    });
    /* VEX alone: store the statements and apply them to the findings there are */
    if (vex && vex.length && !rows.length) {
      var rv0 = vexOn(S, mergeVex(S.vexList, vex, E.now()), firstsNow(), gov0, E, toasts);
      toasts.push({
        title: "VEX applied",
        message:
          rv0.set +
          " findings marked not affected" +
          (rv0.lifted ? ", " + rv0.lifted + " reopened" : "") +
          " from " +
          vex.length +
          " statements. They're kept and applied to future scans too.",
      });
      logs.push({ action: "VEX", detail: vex.length + " statements stored · " + rv0.set + " not affected · " + rv0.lifted + " lifted" });
      vexOnly = steps.length === 1;
      return;
    }
    var id = merge ? latest : ++S.seq;
    var stamp = E.stamp ? E.stamp() : Date.now().toString(36);
    var rowsR = rows.map(function (x, i) {
      var lib = libraryMatch(E.library, x.name);
      var o: any = Object.assign({}, x, {
        /* the step number keeps ids unique when several dates are folded in the same millisecond */
        id: "u" + stamp + "-" + (k ? k + "-" : "") + i,
        key: fingerprint(x),
        batch: id,
      });
      if (lib) {
        o.lib = lib.id;
        if (lib.desc) o.desc = lib.desc;
        if (lib.sol) o.sol = lib.sol;
        if (lib.sev) o.sev = lib.sev;
      }
      return o;
    });
    if (merge)
      S.batches = S.batches.map(function (x) {
        return x.id === latest
          ? Object.assign({}, x, {
              importedAt: E.now(),
              tools: uniq(x.tools.split(" + ").concat(batch.tool.split(" + "))).join(" + "),
              scope: uniq((x.scope || []).concat(batch.scope || [])),
              scopeBy: mergeScopeBy(x, batch),
              full: x.full || batch.full,
              /* one partial file makes the merged scan partial: it can't prove fixes for the rest (D4) */
              partial: x.partial || batch.partial || undefined,
              notes: [x.notes, batch.notes].filter(Boolean).join(" · ") || undefined,
              files: uniq((x.files || (x.file ? [x.file] : [])).concat(batch.files || [])),
              /* R1: the merged files' content digests too */
              digests: uniq((x.digests || []).concat(batch.digests || [])),
              merged: true,
            })
          : x;
      });
    else
      S.batches = S.batches.concat([
        {
          id: id,
          label: batch.label,
          date: batch.date,
          tools: batch.tool,
          file: batch.file,
          files: batch.files,
          /* R1: each file's content digest, to know a second upload of it */
          digests: batch.digests,
          scope: batch.scope,
          scopeBy: batch.scopeBy,
          full: batch.full,
          partial: batch.partial,
          notes: batch.notes,
          importedAt: E.now(),
          importedBy: E.username,
        },
      ]);
    /* saved findings this import files under a better host (project named in the dialog, repository owner, full
       lockfile path) move there with their status, notes, evidence and history (T1); S.raw is already alias-folded */
    var mig = migrateKeys(S.raw, batches0, rowsR),
      moved = Object.keys(mig.map).length;
    rowsR.forEach(function (x) {
      delete x.prevHost;
      delete x.prevPluginId;
      delete x.prevName;
    });
    S.raw = mig.rows.concat(rowsR);
    moveKeys(S, mig.map, moves);
    if (moved)
      logs.push({
        action: "IMPORT",
        detail:
          moved +
          " saved findings moved to their project: " +
          uniq(
            rowsR.map(function (x) {
              return x.host;
            }),
          ).join(", "),
      });
    if (S.engagement && S.engagement.status === "Approved") {
      S.engagement = Object.assign({}, S.engagement, { status: "In review", approvedAt: "", approvedBy: "" });
      logs.push({ action: "REPORT", detail: "New scan data after approval — report back to In review" });
    }
    /* results the scanner itself marks false positive are kept and dismissed with its reason: one statement per
       finding, only when every result in it is marked */
    var fpv = scanFpStatements(rowsR, S.vexList);
    if (fpv.length) vex = (vex || []).concat(fpv);
    /* stored VEX statements (plus any in this upload) apply to the new findings too */
    var vl = vex && vex.length ? mergeVex(S.vexList, vex, E.now()) : S.vexList;
    if (vl.length) {
      var rv = vexOn(S, vl, firstsNow().concat(rowsR), gov0, E, toasts);
      if (vex && vex.length) logs.push({ action: "VEX", detail: vex.length + " statements stored" });
      if (rv.set || rv.lifted) logs.push({ action: "VEX", detail: rv.set + " findings marked not affected · " + rv.lifted + " lifted" });
    }
    logs.push({
      action: "IMPORT",
      detail: rows.length + " findings from " + batch.file + (merge ? " merged into latest scan" : " as " + batch.label),
    });
    imported += rows.length;
    scans += merge ? 0 : 1;
    if (steps.length === 1)
      toasts.push({
        title: (rows.length === 1 ? "1 finding" : rows.length + " findings") + " imported",
        message: batch.file + " · " + batch.tool + (merge ? " · merged into the latest scan" : " · scan dated " + batch.date),
      });
    /* the engine as the next date (and this date's rules) see it: see needsEngine */
    pre = null;
    rulesDue = runsRules;
  }
  return {
    needsEngine: needsEngine,
    giveEngine: giveEngine,
    engineAsync: function () {
      return runEngineAsync(S.raw, S.batches, liteEnv(S, E));
    },
    next: function () {
      if (needsEngine()) giveEngine(liteEngine(S, E));
      if (at >= steps.length) return false;
      step(steps[at], at);
      at++;
      return true;
    },
    result: function (): ImportResult {
      /* the engine didn't run after the last date: its one change to the rows, so they're saved as before */
      if (!pre) engineHosts(S.raw, S.batches);
      var nRuled = Object.keys(ruled).length;
      if (nRuled) toasts.push({ title: "Automation rules applied", message: nRuled + " findings updated" });
      return { st: S, logs: logs, toasts: toasts, moves: moves, imported: imported, scans: scans, vexOnly: vexOnly };
    },
  };
}

/* what an import saves (only the stores it changed, scans as the app's save effect would send it), its audit entries
   (split like log() splits them), and whether the one request would pass the server's 64 MB: then it's refused
   whole before anything changes (N9; several dates are one import, so the later dates aren't kept back alone) */
export function importPayload(st0: ImportState, res: ImportResult, limit?: number) {
  return payloadOver(payloadOf(st0, res), limit);
}
/* the same, the size check in a task of its own so neither half stops the page for long (PERF4) */
export function importPayloadAsync(st0: ImportState, res: ImportResult, limit?: number): Promise<any> {
  return new Promise(function (ok, bad) {
    var p;
    try {
      p = payloadOf(st0, res);
    } catch (e) {
      bad(e);
      return;
    }
    nextTask(function () {
      try {
        ok(payloadOver(p, limit));
      } catch (e) {
        bad(e);
      }
    });
  });
}
function payloadOver(p, limit?: number) {
  return { values: p.values, audit: p.audit, prep: p.prep, over: p.values.scans ? overSaveLimit({ stores: p.body, audit: p.audit }, limit) : 0 };
}
function payloadOf(st0: ImportState, res: ImportResult) {
  var S = res.st,
    values: any = {};
  if (S.raw !== st0.raw || S.batches !== st0.batches || S.seq !== st0.seq)
    values.scans = { v: 2, keyV: 2, seq: S.seq, batches: S.batches, data: slimRows(S.raw) };
  if (S.gov !== st0.gov) values.remediation = S.gov;
  if (S.vexList !== st0.vexList) values.vex = S.vexList;
  if (S.aliases !== st0.aliases) values.aliases = S.aliases;
  if (S.assets !== st0.assets) values.assets = S.assets;
  if (S.campaigns !== st0.campaigns) values.campaigns = S.campaigns;
  /* the approved report going back to review is part of the import: saved in the same transaction */
  if (S.engagement !== st0.engagement) values.engagement = S.engagement;
  var audit = [];
  res.logs.forEach(function (l) {
    auditParts(l.detail, l.ref).forEach(function (x) {
      audit.push(x.ref ? { action: l.action, detail: x.detail, ref: x.ref } : { action: l.action, detail: x.detail });
    });
  });
  var body = {},
    prep = null;
  Object.keys(values).forEach(function (n) {
    /* scans as the save sends them: only the scans that differ from the stored copy (R-1); handed to the save, which
       uses it while the stored copy is still this one */
    if (n === "scans") {
      var sb = scansBase(),
        sw = scansWire(values[n], sb);
      prep = { scans: { base: sb, value: values[n], sw: sw } };
    }
    body[n] = { data: n === "scans" ? sw.wire : values[n], version: 0 };
  });
  return { values: values, audit: audit, body: body, prep: prep };
}
