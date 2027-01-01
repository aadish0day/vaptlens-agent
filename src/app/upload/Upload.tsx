import { uniq, nOf } from "@/app/lib/common";
import { presetMap } from "@/app/upload/utils";
import { detectTool, guessMapping } from "@/lib/data";
import { textDigest } from "@/app/upload/digest";
import { coverKey, fingerprint, isGenericTool, isStandInHost, localDay, sourceOf } from "@/lib/engine";
import { addDays } from "@/app/views/findings/utils";
import {
  FORMATS_HELP,
  SCAN_ACCEPT,
  isoDay,
  parseScanText,
  rowsFromTable,
} from "@/lib/parsers";
import { deduplicateFindings, redactFindings } from "@/lib/redaction";
import { SCANS, TRIAGE, readFileText } from "@/lib/store";
import React, { useEffect, useMemo, useRef, useState } from "react";
import * as V from "@/ui";

/* a scan can't be from the future: a misparsed or skewed date would age every finding (tomorrow allowed for time zones) */
function notFuture(d) {
  return !!d && d <= addDays(localDay(), 1);
}

/* files of one upload, grouped into scans: one per day the files are dated, oldest first (T4); undated files join the
   newest day. A date picked by hand puts them all in one scan */
/* a table's scan date: the "last detected / scan date" column first, then any date column that isn't a publication,
   patch or count column; the first one whose values read as dates (Qualys "Times Detected" is a count, I3) */
export function fileDate(headers, data) {
  var cands = headers
    .filter(function (hh) {
      return /scan|observed|detected|last ?seen|found/i.test(hh) && /date|time|at$|seen|detected/i.test(hh);
    })
    .sort(function (a, b) {
      return (/last|scan/i.test(b) ? 1 : 0) - (/last|scan/i.test(a) ? 1 : 0);
    })
    .concat(
      headers.filter(function (hh) {
        return /date|time/i.test(hh) && !/publi|patch|modif|releas|disclos|creat|plugin|vuln|exploit|cve|due|expir/i.test(hh);
      }),
    );
  for (var i = 0; i < cands.length; i++) {
    var d = data
      .map(function (x) {
        return isoDay(x[cands[i]]);
      })
      .filter(notFuture)
      .sort()
      .pop();
    if (d) return d;
  }
  return null;
}

/* columns a mapped table still lacks; such a file is skipped, as its card says */
export function missing(f) {
  if (!f.map) return [];
  var m = [];
  if (!f.map.name) m.push("name");
  if (!f.map.host) m.push("host");
  if (!f.map.severity && !f.map.cvss) m.push("severity or cvss");
  return m;
}
/* files the Import button takes: parsed, not skipped for missing columns (I13: an unmapped JSON imported one
   "[object Object]" finding while its card said skipped), with findings, VEX, or a scanner's clean result */
export function importable(files) {
  return files.filter(function (f) {
    return (
      !f.error &&
      f.rows &&
      !missing(f).length &&
      (f.rows.length || (f.vex && f.vex.length) || f.tool || f.clean)
    );
  });
}

/* L2: files with no usable scan date (none, or one in the future) take the upload's date; never silently: the scan
   records which files and which date (in its notes, shown with the scan), unless the user picked the date */
export function undatedNote(files, date, picked) {
  if (picked) return "";
  var u = files.filter(function (f) {
    return !notFuture(f.scanDate);
  });
  if (!u.length) return "";
  var names = u.map(function (f) {
    return f.name;
  });
  return (
    u.length +
    (u.length > 1 ? " files have" : " file has") +
    " no scan date and " +
    (u.length > 1 ? "are" : "is") +
    " dated " +
    date +
    ": " +
    names.slice(0, 5).join(", ") +
    (names.length > 5 ? " and " + (names.length - 5) + " more" : "")
  );
}
export { textDigest };
/* LAG: one worker does the dialog's heavy work off the main thread (parseWorker.ts); none (tests, old browsers): done
   here. A request that gets no answer in time (a worker that died without a word, or hangs) stops the worker; the
   caller then does the work here. Counts of which path parsed each file: window.__vlParse (checks) */
var parseW: any = null,
  parseWaiting: Record<number, (m: any) => void> = {},
  parseSeq = 0;
function parseCount(k) {
  var c = ((window as any).__vlParse = (window as any).__vlParse || { worker: 0, page: 0 });
  c[k]++;
}
function stopParseWorker() {
  var w = parseWaiting;
  parseWaiting = {};
  if (parseW) {
    try {
      parseW.terminate();
    } catch (e) {}
  }
  parseW = false;
  Object.keys(w).forEach(function (k) {
    w[k]({ fallback: true });
  });
}
/* the dialog is closed: end the worker (unlike stopParseWorker, a later dialog may start a new one) */
function endParseWorker() {
  /* requests still out are dropped, not redone on the page: nobody is waiting for them */
  parseWaiting = {};
  if (parseW) {
    try {
      parseW.terminate();
    } catch (e) {}
    parseW = null;
  }
}
function parseWorker() {
  if (parseW === null) {
    try {
      parseW = typeof Worker !== "undefined" ? new Worker(new URL("./parseWorker.ts", import.meta.url), { type: "module" }) : false;
    } catch (e) {
      parseW = false;
    }
    if (parseW) {
      parseW.onmessage = function (ev) {
        var fn = parseWaiting[ev.data.id];
        delete parseWaiting[ev.data.id];
        if (fn) fn(ev.data);
      };
      /* a worker that fails to start, dies, or can't hand an answer back: its work is done here instead */
      parseW.onerror = stopParseWorker;
      parseW.onmessageerror = stopParseWorker;
    }
  }
  return parseW || null;
}
/* one request to the worker; ms: how long to wait for it (then the worker is stopped and { fallback: true } returned) */
function workerAsk(msg, ms) {
  var w = parseWorker();
  if (!w) return Promise.resolve({ fallback: true });
  return new Promise(function (ok) {
    var id = ++parseSeq,
      t = setTimeout(function () {
        if (parseWaiting[id]) stopParseWorker();
      }, ms);
    parseWaiting[id] = function (m) {
      clearTimeout(t);
      ok(Object.assign({ id: id }, m));
    };
    w.postMessage(Object.assign({ id: id }, msg));
  });
}
export function scanGroups(files, picked, today) {
  var dated = files.filter(function (f) {
      return notFuture(f.scanDate);
    }),
    newest =
      dated
        .map(function (f) {
          return f.scanDate;
        })
        .sort()
        .pop() || today;
  if (picked) return [{ date: picked, files: files, undated: [] }];
  var groups = uniq(
    dated.map(function (f) {
      return f.scanDate;
    }),
  )
    .sort()
    .map(function (d) {
      return {
        date: d,
        files: dated.filter(function (f) {
          return f.scanDate === d;
        }),
        undated: [],
      };
    });
  /* L2/LB9: files with no date of their own become a scan of their own (dated like the newest file, and named so),
     not part of a real scan: "latest scan" was a mix of every undated report. It goes just before the newest dated
     scan, so a scan that carries its date stays the latest */
  var und = files.filter(function (f) {
    return !notFuture(f.scanDate);
  });
  if (und.length)
    groups.splice(groups.length && groups[groups.length - 1].date === newest ? groups.length - 1 : groups.length, 0, {
      date: newest,
      files: und,
      undated: und.map(function (f) {
        return f.name;
      }),
    });
  return groups;
}

export function Upload(p) {
  var fs = useState([]),
    files = fs[0],
    setFiles = fs[1],
    busy = useState<number | false>(false) /* files being read, or false */,
    inp = useRef(null),
    md = useState("New scan batch");
  var dt = useState(null),
    full = useState(false),
    pt = useState(null),
    pv = useState(false),
    srv = useState<{
      busy: boolean;
      scanId?: string;
      msg?: string;
      err?: string;
    }>({
      busy: false,
    }),
    trg = useState<{ busy: boolean; msg?: string; err?: string }>({
      busy: false,
    });
  var ps = useState(function () {
      try {
        return JSON.parse(localStorage.getItem("vaptlens.mappings.v1") || "[]");
      } catch (e) {
        return [];
      }
    }),
    presets = ps[0];
  function savePresets(list) {
    ps[1](list);
    try {
      localStorage.setItem("vaptlens.mappings.v1", JSON.stringify(list));
    } catch (e) {}
  }
  function presetFits(pr, headers) {
    return Object.keys(pr.map).every(function (k) {
      return headers.indexOf(pr.map[k]) >= 0;
    });
  }
  function remap(fid, map, tool?) {
    setFiles(function (xs) {
      return xs.map(function (f) {
        if (f.id !== fid) return f;
        var t = tool || f.tool;
        return Object.assign({}, f, {
          map: map,
          tool: t,
          rows: rowsFromTable(f.headers, f.data, map, t),
        });
      });
    });
  }
  function setCol(f, k, col) {
    var m = Object.assign({}, f.map);
    if (col) m[k] = col;
    else delete m[k];
    remap(f.id, m);
  }
  function toggleOpen(fid) {
    setFiles(function (xs) {
      return xs.map(function (f) {
        return f.id === fid
          ? Object.assign({}, f, {
              open: !f.open,
            })
          : f;
      });
    });
  }
  function readFile(f) {
    return readFileText(f);
  }
  /* LAG: a text file parsed in the worker ({ digest, r } or { digest, err }); XML, and anything the worker can't do,
     read and parsed here ({ digest, text }) */
  function parseFile(f) {
    var here = function () {
      parseCount("page");
      return readFile(f).then(function (text) {
        return { text: text, digest: textDigest(text), wid: "p" + ++parseSeq };
      });
    };
    /* time allowed in the worker: a minute, and a second more per MB */
    return workerAsk({ file: f }, 60000 + (f.size / 1048576) * 1000).then(function (m: any) {
      if (m.readErr) throw new Error(m.readErr);
      if (m.xml || m.fallback) return here();
      parseCount("worker");
      return Object.assign({}, m, { wid: m.id, native: !!(m.r && !m.r.csvLike) });
    });
  }
  /* files dropped before the dialog opened (e.g. on an empty view) are parsed right away */
  useEffect(function () {
    if (p.initialFiles && p.initialFiles.length) handle(p.initialFiles);
  }, []);
  function handle(list) {
    var arr = Array.prototype.slice.call(list || []);
    if (!arr.length) return;
    busy[1](arr.length);
    Promise.all(
      arr.map(function (f) {
        var id =
          f.name + "#" + f.size + "#" + Math.random().toString(36).slice(2, 7);
        if (
          !/\.(csv|tsv|txt|nessus|xml|json|jsonl|ndjson|sarif)(\.gz)?$/i.test(
            f.name,
          )
        )
          return Promise.resolve({
            id: id,
            name: f.name,
            size: f.size,
            error:
              "Unsupported file type. Use CSV, XML, .nessus, JSON, JSONL or SARIF.",
          });
        return parseFile(f).then(
          function (pf: any) {
            var digest = pf.digest;
            try {
              if (pf.err) throw new Error(pf.err);
              var r = pf.r || parseScanText(f.name, pf.text);
              if (r.csvLike) {
                var det = detectTool(r.headers),
                  fdate = fileDate(r.headers, r.data),
                  saved =
                    !det &&
                    presets.find(function (pr) {
                      return presetFits(pr, r.headers);
                    });
                var map = det
                    ? presetMap(det.preset.map, r.headers)
                    : saved
                      ? Object.assign({}, saved.map)
                      : guessMapping(r.headers),
                  tool = det
                    ? det.preset.tool
                    : saved
                      ? saved.tool
                      : r.format === "Generic JSON"
                        ? "Custom JSON"
                        : "Custom CSV";
                var needMap = !map.name || !map.host;
                var tableRows: any = rowsFromTable(r.headers, r.data, map, tool);
                /* NS1: a Nessus CSV says when it was scanned in its scan-information result */
                fdate = tableRows.scanDate || fdate || null;
                return {
                  id: id,
                  name: f.name,
                  size: f.size,
                  digest: digest,
                  /* LAG: the worker's id for this file's rows; native: the worker parsed them and holds them */
                  wid: pf.wid,
                  native: !!pf.native && !r.csvLike,
                  format:
                    r.format +
                    (det
                      ? " · " + det.preset.tool
                      : saved
                        ? " · preset " + saved.name
                        : "") +
                    (fdate ? " · scanned " + fdate : "") +
                    (tableRows.unknownSev
                      ? " · " + tableRows.unknownSev + " unknown severit" + (tableRows.unknownSev > 1 ? "ies" : "y") + " kept as medium"
                      : "") +
                    (tableRows.fixed ? " · " + tableRows.fixed + " marked fixed by the scanner (not open)" : "") +
                    (tableRows.notes ? " · " + tableRows.notes : ""),
                  notes: tableRows.notes || null,
                  scanDate: fdate,
                  tool: tool,
                  det: det,
                  preset: saved ? saved.name : null,
                  headers: r.headers,
                  data: r.data,
                  map: map,
                  open: needMap || (!det && !saved),
                  rows: tableRows,
                };
              }
              return {
                id: id,
                name: f.name,
                size: f.size,
                digest: digest,
                /* LAG: the worker's id for this file's rows; native: the worker parsed them and holds them */
                wid: pf.wid,
                native: !!pf.native && !r.csvLike,
                format:
                  r.format + (r.scanDate ? " · scanned " + r.scanDate : "") + (r.notes ? " · " + r.notes : ""),
                tool: r.tool,
                rows: r.rows,
                vex: r.vex || [],
                notes: r.notes || null,
                aliases: r.aliases || [],
                scope: r.scope,
                scanDate: r.scanDate,
                scanName: r.scanName || null,
                partial: r.partial || null,
                det: {
                  matched: 1,
                  total: 1,
                },
              };
            } catch (e) {
              return {
                id: id,
                name: f.name,
                size: f.size,
                error: "Couldn't parse " + f.name + ": " + e.message + ".",
              };
            }
          },
          function (e) {
            return {
              id: id,
              name: f.name,
              size: f.size,
              error: "Couldn't read " + f.name + ": " + e.message + ".",
            };
          },
        );
      }),
    ).then(function (res) {
      setFiles(function (x) {
        return x.concat(res);
      });
      busy[1](false);
      if (inp.current) inp.current.value = "";
    });
  }
  /* a file that names no project (SARIF with no repository, a scan of "/workspace", …): its stand-in host is replaced
     by the project typed for it; prevHost lets the import move findings saved under the stand-in (T1) */
  function standIns(f) {
    return f.error || !f.rows
      ? []
      : uniq(
          f.rows
            .filter(function (x) {
              return isStandInHost(x.host, x.tool);
            })
            .map(function (x) {
              return x.host;
            }),
        );
  }
  function named(f) {
    var name = String(f.project || "")
      .trim()
      .toLowerCase()
      .slice(0, 200);
    if (!name) return f;
    var rows = f.rows.map(function (x) {
      return isStandInHost(x.host, x.tool)
        ? Object.assign({}, x, { host: name, prevHost: x.prevHost || x.host })
        : x;
    });
    return Object.assign({}, f, {
      rows: rows,
      scope: uniq(
        (f.scope || []).map(function (h) {
          return isStandInHost(h, f.tool) ? name : h;
        }),
      ),
    });
  }
  /* L2: date an undated file by hand; it then joins (or makes) the scan for that day */
  function setFileDate(id, v) {
    setFiles(function (xs) {
      return xs.map(function (x) {
        return x.id === id ? Object.assign({}, x, { scanDate: v || null, dateByHand: !!v }) : x;
      });
    });
  }
  function setProject(id, v) {
    setFiles(function (xs) {
      return xs.map(function (x) {
        return x.id === id ? Object.assign({}, x, { project: v }) : x;
      });
    });
  }
  var knownHosts = p.knownHosts || [];
  /* R1: files already imported (same content, or the same file and date already in a scan) are left out of the
     import and named when it runs: never a second copy of a scan, never a file dropped silently */
  var okAll = importable(files).map(named),
    dups = okAll
      .map(function (f) {
        var of = p.dupOf ? p.dupOf(f) : null;
        return of ? { name: f.name, of: of } : null;
      })
      .filter(Boolean),
    ok = okAll.filter(function (f) {
      return !dups.some(function (d) {
        return d.name === f.name;
      });
    });
  var vexAll = [].concat.apply(
    [],
    ok.map(function (f) {
      return (f.vex || []).map(function (v) {
        return Object.assign(
          {
            source: f.name,
          },
          v,
        );
      });
    }),
  );
  var aliasAll = [].concat.apply(
    [],
    ok.map(function (f) {
      return f.aliases || [];
    }),
  );
  var total = ok.reduce(function (t, f) {
    return t + f.rows.length;
  }, 0);
  /* LAG: duplicates across the staged files and the privacy redaction for AI triage (Module 1) are worked out in the
     worker over the rows it holds (1.5 s per ~7k rows on the page: most of a big upload's freeze); the page gets the
     counts, the stats and the preview, and the full redacted list only when it's exported or sent. rd = null while
     it's being worked out */
  var rdS = useState<any>(null),
    rd = rdS[0],
    sentRows = useRef<Record<string, any>>({}),
    rdSeq = useRef(0);
  var rdKey = ok
    .map(function (f) {
      return f.wid + ":" + (f.project || "") + ":" + (f.rows || []).length;
    })
    .join("|");
  function rdHere() {
    var rows = [];
    ok.forEach(function (f) {
      rows = rows.concat(f.rows || []);
    });
    var dd = rows.length ? deduplicateFindings(rows) : { unique: [], duplicates: [] as any[] };
    var red: any = dd.unique.length ? redactFindings(dd.unique) : { findings: [], stats: { total: 0, hosts: 0, ips: 0, emails: 0, users: 0 } };
    return { unique: dd.unique.length, duplicates: dd.duplicates.length, stats: red.stats, preview: red.findings.slice(0, 3), all: red.findings };
  }
  useEffect(
    function () {
      var n = ++rdSeq.current;
      rdS[1](null);
      /* rows of files no longer staged leave the worker */
      var gone = Object.keys(sentRows.current).filter(function (w) {
        return !ok.some(function (f) {
          return String(f.wid) === w;
        });
      });
      if (gone.length) {
        gone.forEach(function (w) {
          delete sentRows.current[w];
        });
        workerAsk({ type: "forget", wids: gone }, 30000);
      }
      if (!ok.length) return;
      if (!parseWorker()) {
        rdS[1](rdHere());
        return;
      }
      /* rows the worker doesn't hold yet (CSV mapped here, XML parsed here, a changed mapping) go to it first */
      var sends = ok.map(function (f) {
        var fr = files.find(function (x) {
          return x.id === f.id;
        });
        var rows = (fr && fr.rows) || [];
        if (fr && fr.native && !(f.wid in sentRows.current)) sentRows.current[f.wid] = rows;
        if (sentRows.current[f.wid] === rows) return Promise.resolve({});
        sentRows.current[f.wid] = rows;
        return workerAsk({ type: "rows", wid: f.wid, rows: Array.from(rows) }, 120000);
      });
      Promise.all(sends)
        .then(function () {
          return workerAsk(
            {
              type: "redact",
              files: ok.map(function (f) {
                return { wid: f.wid, project: f.project || "" };
              }),
            },
            300000,
          );
        })
        .then(function (m: any) {
          if (n !== rdSeq.current) return;
          rdS[1](m.fallback || m.err ? rdHere() : m);
        });
    },
    [rdKey],
  );
  /* the dialog closes: the worker ends, and with it every staged row it kept, the full redacted copy of the last upload
     and its heap (a worker kept alive held ~800 MB after three labs, and the tab passed 2.5 GB on the fourth); the
     next dialog starts a new one */
  useEffect(function () {
    return function () {
      endParseWorker();
    };
  }, []);
  /* the full redacted findings, for the export and for sending to AI triage */
  function redactedAll() {
    if (rd && rd.all) return Promise.resolve(rd.all);
    return workerAsk({ type: "redactedAll" }, 120000).then(function (m: any) {
      return m.fallback ? rdHere().all : m.findings;
    });
  }
  var today = localDay();
  var detected =
    ok
      .map(function (f) {
        return f.scanDate;
      })
      .filter(notFuture)
      .sort()
      .pop() || null;
  var scanDate = dt[0] || detected || today;
  var groups = scanGroups(ok, dt[0], today),
    dates = groups.map(function (g) {
      return g.date;
    });
  var scopeHosts = uniq(
    [].concat.apply(
      [],
      ok.map(function (f) {
        return (f.scope || []).concat(
          f.rows.scope || [],
          f.rows.map(function (x) {
            return x.host;
          }),
        );
      }),
    ),
  );
  /* partial scan (D4): ticked for the user when a file says it stopped early; a partial scan proves nothing fixed */
  var hints = ok
    .filter(function (f) {
      return f.partial;
    })
    .map(function (f) {
      return f.name + ": " + f.partial;
    });
  var partial = pt[0] === null ? hints.length > 0 : pt[0];
  /* how many open findings this import would mark fixed, per host + scanner it covers */
  var wouldFix = (function () {
    var open = p.openKeys || {},
      seen = {},
      cover = {};
    ok.forEach(function (f) {
      var src = sourceOf(f.tool);
      f.rows.forEach(function (x) {
        seen[fingerprint(x)] = 1;
        /* the engine's rule (coverKey): host + scanner, and port for web scanners */
        cover[coverKey(String(x.host).toLowerCase(), x.port, src)] = 1;
      });
    });
    var n = 0,
      of = 0,
      hosts = [];
    Object.keys(cover).forEach(function (k) {
      var ks = open[k] || [],
        miss = ks.filter(function (kk) {
          return !seen[kk];
        }).length;
      of += ks.length;
      n += miss;
      if (miss) hosts.push(k.split("|")[0]);
    });
    return { n: n, of: of, hosts: uniq(hosts) };
  })();
  /* opened with files fetched from Nessus: import them unasked, unless a file can't be read, the scan stopped early or it
     would mark half of the open findings fixed. Then the dialog stays for a person to decide */
  var autoDone = useRef(false);
  useEffect(function () {
    if (!p.auto || autoDone.current || p.saving || busy[0] !== false || !files.length) return;
    autoDone.current = true;
    var bad = files.some(function (f) {
      return f.error || missing(f).length;
    });
    if (bad || partial || (wouldFix.n >= 5 && wouldFix.n * 2 >= wouldFix.of)) return;
    importAll();
  });
  function importAll() {
    if (p.saving) return;
    if (!ok.length) {
      p.onImport([], dups);
      /* only already-imported files: the toast names them; nothing is left to do here */
      if (dups.length && p.onClose) p.onClose();
      return;
    }
    /* files from different days become one scan per day, oldest first, so first-seen dates and SLAs stay right (T4).
       Undated files join the newest. VEX goes with the last scan (it then sees them all), aliases with the first.
       All of them go to App as one import: one save, all or nothing (PERF1) */
    if (groups.length > 1) {
      p.onImport(
        groups.map(function (g, i) {
          return stepOf(g.files, g.date, i === groups.length - 1 ? vexAll : [], i === 0 ? aliasAll : [], true);
        }),
        dups,
      );
      return;
    }
    p.onImport([stepOf(ok, scanDate, vexAll, aliasAll, false)], dups);
  }
  function stepOf(ok, scanDate, vexAll, aliasAll, split) {
    var rows = [];
    ok.forEach(function (f) {
      rows = rows.concat(f.rows);
    });
    var scopeHosts = uniq(
      [].concat.apply(
        [],
        ok.map(function (f) {
          return (f.scope || []).concat(
            f.rows.scope || [],
            f.rows.map(function (x) {
              return x.host;
            }),
          );
        }),
      ),
    );
    var partial =
      pt[0] === null
        ? ok.some(function (f) {
            return f.partial;
          })
        : pt[0];
    /* which scanner covered which hosts, per file */
    var scopeBy: Record<string, any> = {};
    ok.forEach(function (f) {
      var src: any = sourceOf(f.tool);
      scopeBy[src] = uniq(
        (scopeBy[src] || []).concat(
          f.scope || [],
          f.rows.scope || [],
          f.rows.map(function (x) {
            return x.host;
          }),
        ),
      );
    });
    var tools = uniq(
      ok.map(function (f) {
        return f.tool;
      }),
    );
    return {
      batch: {
        /* the scan's own name when one file has it; every file (and its scan name) is kept on the batch (N11) */
        label:
          ok.length === 1 && ok[0].scanName
            ? ok[0].scanName
            : "Scan " +
              scanDate +
              /* LB9: the date is the upload's, not the files' */
              (!dt[0] &&
              ok.every(function (f) {
                return !notFuture(f.scanDate);
              })
                ? " · no date in the files"
                : ""),
        date: scanDate,
        tool: tools.join(" + "),
        file: ok.length === 1 ? ok[0].name : nOf(ok.length, "file"),
        /* R1: each file's content digest, to know it again */
        digests: ok
          .map(function (f) {
            return f.digest;
          })
          .filter(Boolean),
        files: ok.map(function (f) {
          return f.name + (f.scanName ? " (" + f.scanName + ")" : "");
        }),
        scope: scopeHosts,
        scopeBy: scopeBy,
        /* a split upload never claims full scope: one day's files alone may not cover every host (no false fixes) */
        full: full[0] && !partial && !split,
        partial: partial || undefined,
        /* scan health (login failed, old plugins, checks that didn't finish) stays with the scan */
        notes: ok.map(function (f) { return f.notes; }).concat([undatedNote(ok, scanDate, dt[0])]).filter(Boolean).join(" · ") || undefined,
      },
      rows: rows,
      mode: md[0] === "New scan batch" ? "new" : "merge",
      vex: vexAll,
      aliases: aliasAll,
    };
  }
  function exportRedactedJson() {
    if (!rd) return;
    redactedAll().then(function (all) {
      saveRedacted(all);
    });
  }
  function saveRedacted(all) {
    var payload = {
      generatedAt: new Date().toISOString(),
      stats: rd.stats,
      findings: all,
    };
    var blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = "vaptlens-redacted-" + scanDate + ".json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }
  function kb(n) {
    return n > 1048576
      ? (n / 1048576).toFixed(1) + " MB"
      : Math.max(1, Math.round(n / 1024)) + " KB";
  }
  return (
    <V.Modal
      title="Upload scans"
      /* closing by backdrop/Esc/× with files staged asks first, so parsing and column mapping aren't lost by accident */
      onCloseGuard={
        files.length
          ? "Discard " + nOf(files.length, "staged file") + " and their column mapping?"
          : null
      }
      subtitle="Drop one or many exports at once. Files are parsed in this tab; only the findings are saved to your VAPTLens server."
      onClose={p.onClose}
      width="760px"
      footer={
        files.length
          ? [
              p.saving ? (
                <V.LoadingState
                  key="ld"
                  className="up-saving"
                  label={typeof p.saving === "string" ? p.saving : "Saving " + nOf(total, "finding")}
                />
              ) : null,
              <V.Button
                key="a"
                icon="upload"
                disabled={!!p.saving}
                onClick={function () {
                  if (inp.current) inp.current.click();
                }}
              >
                Add files
              </V.Button>,
              <V.Button
                key="i"
                variant="primary"
                disabled={p.saving || (!total && !vexAll.length && ok.length === 0 && !dups.length)}
                onClick={importAll}
              >
                {p.saving
                  ? typeof p.saving === "string"
                    ? p.saving
                    : "Saving to the server…"
                  : total
                  ? "Import " +
                    nOf(total, "finding") +
                    " from " +
                    nOf(ok.length, "file") +
                    (vexAll.length ? " + " + nOf(vexAll.length, "exploitability statement") : "")
                  : vexAll.length
                    ? "Apply " + nOf(vexAll.length, "exploitability statement") + " (VEX)"
                    : ok.length
                      ? /* a scanner's clean result is worth importing: it shows what is fixed (I15) */
                        "Import clean scan (no findings)"
                      : dups.length
                        ? "Skip " + nOf(dups.length, "file") + " already imported"
                        : "Nothing to import"}
              </V.Button>,
            ]
          : null
      }
    >
      <input
        ref={inp}
        id="scan-files"
        type="file"
        multiple={true}
        accept={SCAN_ACCEPT}
        hidden={true}
        onChange={function (e) {
          handle(e.target.files);
        }}
      />
      {files.length ? (
        <div className="stack">
          <div className="up-list">
            {files.map(function (f) {
              var miss = missing(f);
              /* R1: say before import which files are skipped, and why */
              var dup = dups.find(function (d) {
                return d.name === f.name;
              });
              /* MSF1: a CSV export of a scan also given as a fuller file (staged here or imported before): that file's
                 rating and details are kept (the engine's rule), so the CSV doesn't change them */
              var fuller = dup || f.error || !/\.csv$/i.test(f.name) || !f.scanDate
                ? null
                : (ok.find(function (o) {
                    return o !== f && o.tool === f.tool && o.scanDate === f.scanDate && !/\.csv$/i.test(o.name);
                  }) || {}).name || (p.sameScanOf ? p.sameScanOf(f) : null);
              return (
                <div
                  key={f.id}
                  className={"up-row" + (f.error ? " is-error" : "")}
                >
                  <div className="up-main">
                    <span className="up-name" title={f.name}>{f.name}</span>
                    <span className="up-meta">
                      {kb(f.size) + (f.format ? " · " + f.format : "")}
                    </span>
                  </div>
                  {f.error ? (
                    <span className="up-err">{f.error}</span>
                  ) : (
                    <div className="row-wrap">
                      <V.ScannerBadge
                        tool={f.tool}
                        matched={f.det || f.preset ? undefined : 0}
                        total={f.det || f.preset ? undefined : 5}
                      />
                      <span className="up-count">
                        {nOf(f.rows.length, "finding") +
                          (f.vex && f.vex.length
                            ? " · " + nOf(f.vex.length, "exploitability statement") + " (VEX)"
                            : "")}
                      </span>
                      {f.map ? (
                        <button
                          type="button"
                          className="up-edit"
                          aria-expanded={!!f.open}
                          onClick={function () {
                            toggleOpen(f.id);
                          }}
                        >
                          {f.open ? "Hide mapping" : "Edit mapping"}
                        </button>
                      ) : null}
                    </div>
                  )}
                  <button
                    type="button"
                    className="vl-icon-btn"
                    aria-label={"Remove " + f.name}
                    onClick={function () {
                      setFiles(
                        files.filter(function (x) {
                          return x.id !== f.id;
                        }),
                      );
                    }}
                  >
                    <V.Icon name="x" size={14} />
                  </button>
                  {/* R1 / L1: notes about the file on a full-width line of the row */}
                  {dup || f.partial || fuller ? (
                    <div className="up-notes">
                      {dup ? <span>{"Already imported as " + dup.of + ": skipped"}</span> : null}
                      {fuller ? (
                        <span>
                          {"Same scan as " +
                            fuller +
                            ": where both have a finding, that file's severity and details are kept; this CSV only fills in what it left empty."}
                        </span>
                      ) : null}
                      {f.partial ? <span>{f.partial}</span> : null}
                    </div>
                  ) : null}
                  {!f.error && !dt[0] && (f.dateByHand || !notFuture(f.scanDate)) ? (
                    <label className="up-filedate">
                      <span>
                        {f.dateByHand
                          ? "Scan date (set by you)"
                          : "No scan date in this file, so it counts as " +
                            ((
                              groups.find(function (g) {
                                return g.undated.indexOf(f.name) >= 0;
                              }) || { date: today }
                            ).date) +
                            ". Scanned on another day? Set it:"}
                      </span>
                      <input
                        className="wb-select"
                        type="date"
                        max={today}
                        value={f.dateByHand ? f.scanDate || "" : ""}
                        aria-label={"Scan date of " + f.name}
                        onChange={function (e) {
                          setFileDate(f.id, e.target.value);
                        }}
                      />
                    </label>
                  ) : null}
                  {standIns(f).length ? (
                    <div className="up-map">
                      <label className="wb-field">
                        <span className="vl-label">Project / repository</span>
                        <input
                          className="wb-select"
                          list={"up-hosts-" + f.id}
                          value={f.project || ""}
                          maxLength={200}
                          placeholder="e.g. github.com/acme/shop"
                          onChange={function (e) {
                            setProject(f.id, e.target.value);
                          }}
                        />
                      </label>
                      <datalist id={"up-hosts-" + f.id}>
                        {knownHosts.map(function (h) {
                          return <option key={h} value={h} />;
                        })}
                      </datalist>
                      <p className="up-help">
                        {"This file doesn't say which project it scanned, so its findings would show as \u201c" +
                          standIns(f).join(", ") +
                          "\u201d. Name the project (pick the same name for a re-scan) so a later scan of it can mark fixes. Left empty, no scan can mark these findings fixed."}
                      </p>
                    </div>
                  ) : null}
                  {f.map && f.open ? (
                    <div className="up-map">
                      {f.det || f.preset ? null : (
                        <V.Banner
                          tone={miss.length ? "danger" : "warn"}
                          title={
                            miss.length
                              ? "Map required columns"
                              : "Columns matched by name"
                          }
                        >
                          {miss.length
                            ? "No column found for: " +
                              miss.join(", ") +
                              ". Pick them below or this file is skipped."
                            : "Scanner not recognised. Check the guessed columns, then save them as a preset for next time."}
                        </V.Banner>
                      )}
                      {presets.length ? (
                        <div className="up-presets">
                          <span className="vl-label">Presets</span>
                          {presets.map(function (pr) {
                            var fits = presetFits(pr, f.headers);
                            return (
                              <span
                                key={pr.name}
                                className={
                                  "up-pill" +
                                  (f.preset === pr.name ? " is-on" : "")
                                }
                              >
                                <button
                                  type="button"
                                  disabled={!fits}
                                  title={
                                    fits
                                      ? "Apply " + pr.name
                                      : "This file lacks some of the preset's columns"
                                  }
                                  onClick={function () {
                                    setFiles(function (xs) {
                                      return xs.map(function (x) {
                                        return x.id === f.id
                                          ? Object.assign({}, x, {
                                              preset: pr.name,
                                            })
                                          : x;
                                      });
                                    });
                                    remap(
                                      f.id,
                                      Object.assign({}, pr.map),
                                      pr.tool,
                                    );
                                  }}
                                >
                                  {pr.name}
                                </button>
                                <button
                                  type="button"
                                  className="up-pill-x"
                                  aria-label={"Delete preset " + pr.name}
                                  onClick={function () {
                                    savePresets(
                                      presets.filter(function (x) {
                                        return x.name !== pr.name;
                                      }),
                                    );
                                  }}
                                >
                                  ×
                                </button>
                              </span>
                            );
                          })}
                        </div>
                      ) : null}
                      {[
                        "name",
                        "host",
                        "severity",
                        "cvss",
                        "cve",
                        "port",
                        "description",
                        "solution",
                        "url",
                        "status",
                      ].map(function (k) {
                        return (
                          <V.ColumnMapRow
                            key={k}
                            field={k}
                            required={k === "host" || k === "name"}
                            header={f.map[k]}
                            options={f.headers}
                            onChange={function (col) {
                              setCol(f, k, col);
                            }}
                            sample={
                              f.map[k]
                                ? String(
                                    (f.data[0] || {})[f.map[k]] == null
                                      ? ""
                                      : f.data[0][f.map[k]],
                                  ).slice(0, 60)
                                : ""
                            }
                          />
                        );
                      })}
                      <div className="up-save">
                        <label className="wb-field">
                          <span className="vl-label">Tool name</span>
                          <input
                            className="wb-select"
                            value={f.tool}
                            onChange={function (e) {
                              var v = e.target.value;
                              setFiles(function (xs) {
                                return xs.map(function (x) {
                                  return x.id === f.id
                                    ? Object.assign({}, x, {
                                        tool: v,
                                        rows: rowsFromTable(
                                          x.headers,
                                          x.data,
                                          x.map,
                                          v || "Custom",
                                        ),
                                      })
                                    : x;
                                });
                              });
                            }}
                          />
                        </label>
                        <V.Button
                          size="sm"
                          icon="check"
                          disabled={!!miss.length}
                          onClick={function () {
                            var nm = (f.tool || "Custom").trim() || "Custom";
                            savePresets(
                              presets
                                .filter(function (x) {
                                  return x.name !== nm;
                                })
                                .concat([
                                  {
                                    name: nm,
                                    tool: nm,
                                    map: f.map,
                                  },
                                ]),
                            );
                            setFiles(function (xs) {
                              return xs.map(function (x) {
                                return x.id === f.id
                                  ? Object.assign({}, x, {
                                      preset: nm,
                                    })
                                  : x;
                              });
                            });
                          }}
                        >
                          Save as preset
                        </V.Button>
                      </div>
                      {isGenericTool(f.tool) ? (
                        <p className="up-help">
                          Name the scanner (for example Acunetix). Files from unnamed scanners all look alike, so a later
                          unnamed file can't mark these findings fixed; with a name, a re-scan by the same tool can.
                        </p>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
          {/* slow work: the pixel-grid loader with what is being read and for how long (owner, 31 Dec) */}
          {busy[0] ? <V.LoadingState label={busy[0] > 1 ? "Reading " + busy[0] + " files" : "Reading file"} /> : null}
          {total ? (
            <div className="up-mode">
              <span className="vl-label">
                Module 1 Normalization &amp; Privacy
              </span>
              <div className="up-help">
                {total +
                  " normalized findings · " +
                  (rd ? rd.unique : "…") +
                  " unique (" +
                  (rd ? rd.duplicates : "…") +
                  " duplicates across scans)"}
              </div>
              <div className="up-help">
                {"Privacy redaction ready: " +
                  (rd ? rd.stats.hosts : "…") +
                  " hosts, " +
                  (rd ? rd.stats.ips : "…") +
                  " IPs, " +
                  (rd ? rd.stats.emails : "…") +
                  " emails, " +
                  (rd ? rd.stats.users : "…") +
                  " users masked with stable pseudonyms (e.g. HOST-XXXX)."}
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 4 }}>
                <V.Button
                  size="sm"
                  onClick={function () {
                    pv[1](function (v) {
                      return !v;
                    });
                  }}
                >
                  {pv[0] ? "Hide preview" : "Preview redacted"}
                </V.Button>
                <V.Button size="sm" onClick={exportRedactedJson}>
                  Export redacted JSON
                </V.Button>
                <V.Button
                  size="sm"
                  disabled={srv[0].busy || !rd || !rd.unique}
                  onClick={function () {
                    var tools = uniq(
                      ok.map(function (f) {
                        return f.tool;
                      }),
                    );
                    srv[1]({ busy: true });
                    redactedAll()
                      .then(function (all) {
                        return SCANS.upload({
                          scanner: tools.join(" + ") || "Custom",
                          label: "Scan " + scanDate,
                          scanDate: scanDate,
                          duplicateCount: rd.duplicates,
                          redactionStats: rd.stats,
                          findings: all,
                        });
                      })
                      .then(function (res) {
                        srv[1]({
                          busy: false,
                          scanId: res.scanId,
                          msg:
                            "Uploaded " +
                            res.findingCount +
                            " redacted findings (scan " +
                            res.scanId.slice(0, 8) +
                            ").",
                        });
                      })
                      .catch(function (e) {
                        srv[1]({
                          busy: false,
                          err:
                            (e && e.message) ||
                            "Failed to upload redacted findings.",
                        });
                      });
                  }}
                >
                  {srv[0].busy ? "Sending…" : "Send redacted to server"}
                </V.Button>
                {srv[0].scanId ? (
                  <V.Button
                    size="sm"
                    variant="primary"
                    disabled={trg[0].busy}
                    onClick={function () {
                      trg[1]({ busy: true });
                      TRIAGE.run({ scanId: srv[0].scanId })
                        .then(function (res) {
                          var rev = res.needsReviewCount || 0;
                          var ver = (res.completedCount || 0) - rev;
                          trg[1]({
                            busy: false,
                            msg:
                              "AI Triage complete (run " +
                              String(res.runId || "").slice(0, 8) +
                              "): " +
                              ver +
                              " verified, " +
                              rev +
                              " needs human review.",
                          });
                        })
                        .catch(function (e) {
                          trg[1]({
                            busy: false,
                            err: (e && e.message) || "AI Triage failed.",
                          });
                        });
                    }}
                  >
                    {trg[0].busy ? "Triaging…" : "Run AI Triage"}
                  </V.Button>
                ) : null}
              </div>
              {srv[0].msg ? (
                <div className="up-help">{srv[0].msg}</div>
              ) : srv[0].err ? (
                <div className="up-err">{srv[0].err}</div>
              ) : null}
              {trg[0].busy ? <V.LoadingState label="Running AI triage on the redacted findings" /> : null}
              {trg[0].msg ? (
                <div className="up-help">{trg[0].msg}</div>
              ) : trg[0].err ? (
                <div className="up-err">{trg[0].err}</div>
              ) : null}
              {pv[0] ? (
                <pre className="ti-pre">
                  {JSON.stringify(rd ? rd.preview : [], null, 2)}
                </pre>
              ) : null}
            </div>
          ) : null}
          {total ? (
            <div className="up-mode up-when">
              <label className="wb-field">
                <span className="vl-label">Scan date</span>
                <input
                  className="wb-select"
                  type="date"
                  value={scanDate}
                  max={today}
                  onChange={function (e) {
                    dt[1](e.target.value || null);
                  }}
                />
              </label>
              <span className="up-help">
                {!dt[0] && dates.length > 1
                  ? "The files are from " +
                    nOf(dates.length, "day") + " (" +
                    dates[0] +
                    " to " +
                    dates[dates.length - 1] +
                    "), so each day becomes its own scan and ages and SLAs count from each file's date; Full-scope doesn't apply then. Pick a date to put them all in one scan."
                  : (detected
                      ? (ok.some(function (f) {
                          return f.dateByHand;
                        })
                          ? "Set by you: "
                          : "Read from the file: ") +
                        detected +
                        ". "
                      : "No date in the files, so today is used. ") +
                    "Ages and SLAs count from this date."}
              </span>
              <V.Checkbox
                label={
                  "Full-scope scan (" +
                  scopeHosts.length +
                  (scopeHosts.length === 1 ? " host" : " hosts") +
                  " in these files). Tick only if it covered every host you track; then anything missing counts as fixed."
                }
                checked={full[0] && !partial}
                disabled={partial}
                onChange={full[1]}
              />
              <V.Checkbox
                label="Partial scan (aborted, failed login, fewer checks or ports than usual). It shows what it found, but nothing it missed is marked fixed."
                checked={partial}
                onChange={function (v) {
                  pt[1](!!v);
                }}
              />
              {/* L1: a cut-short or stopped-early file is a warning, not grey help text */}
              {hints.length ? (
                <V.Banner
                  tone="warn"
                  title={nOf(hints.length, "file") + " may be incomplete, so Partial scan is ticked"}
                >
                  {hints.join("; ") + ". A partial scan marks nothing fixed."}
                </V.Banner>
              ) : null}
              {!partial &&
              ok.some(function (f) {
                return f.tool === "Acunetix";
              }) ? (
                <V.Banner tone="warn" title="Acunetix files imported as a complete scan">
                  {"Every finding these Acunetix files don't list will count as fixed on the hosts they cover, including findings marked Ignored or Fixed in Acunetix (its exports leave them out) and everything a failed scan never reached (a failed scan exports as complete). Tick Partial scan unless Acunetix shows the scan completed and nothing in it is Ignored."}
                </V.Banner>
              ) : null}
              {!partial && wouldFix.n >= 5 && wouldFix.n * 2 >= wouldFix.of ? (
                <V.Banner tone="warn" title={"This scan would mark " + wouldFix.n + " of " + wouldFix.of + " open findings fixed"}>
                  {"On " +
                    wouldFix.hosts.slice(0, 5).join(", ") +
                    (wouldFix.hosts.length > 5 ? " and " + (wouldFix.hosts.length - 5) + " more" : "") +
                    ". If the scan was aborted, couldn't log in or checked less than before, tick Partial scan so nothing is closed by mistake."}
                </V.Banner>
              ) : null}
            </div>
          ) : null}
          <div className="up-mode">
            <span className="vl-label">Import as</span>
            <V.SegmentedControl
              label="Import as"
              options={["New scan batch", "Merge into " + p.latestLabel]}
              value={
                md[0] === "New scan batch"
                  ? md[0]
                  : "Merge into " + p.latestLabel
              }
              onChange={md[1]}
            />
            <span className="up-help">
              {md[0] === "New scan batch"
                ? "Becomes the latest scan; findings it doesn't contain count as fixed in Re-Test."
                : "Adds these findings to the current scan without replacing it."}
            </span>
          </div>
          <p className="up-help">
            {"Supported: " +
              FORMATS_HELP +
              ", plus any CSV or JSON you map yourself."}
          </p>
        </div>
      ) : (
        <div className="stack">
          <V.FileDropzone
            state={busy[0] ? "parsing" : "idle"}
            fileName="files"
            progress={50}
            hint="The supported formats are listed below."
            onBrowse={function () {
              if (inp.current) inp.current.click();
            }}
            onFiles={handle}
          />
          <p className="up-help">
            {"Supported: " +
              FORMATS_HELP +
              ", plus any CSV or JSON you map yourself."}
          </p>
        </div>
      )}
    </V.Modal>
  );
}

/* ===================== v12: exposure management features ===================== */
