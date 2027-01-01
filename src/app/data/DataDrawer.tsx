import { RO_REASON, count, fmtTime, makeStore, nowIso, nOf } from "@/app/lib/common";
import { saveFile, slug, toCsv } from "@/app/lib/export";
import { buildEvidencePack, evidencePackBig } from "@/app/lib/integrations";
import { AUTH } from "@/lib/auth";
import {
  localDay,
  parseEpssCsv,
  parseKevFeed,
  runSelfTests,
} from "@/lib/engine";
import {
  INTEL,
  IntelStatus,
  WS,
  api,
  exportWorkspace,
  importWorkspace,
  listSafetyCopies,
  safetyCopy,
  backupInfo,
  readFileText,
} from "@/lib/store";
import React, { useEffect, useRef, useState, useSyncExternalStore } from "react";
import * as V from "@/ui";

/* open state outside App (false | true | tab name): opening the drawer re-renders only this host, not every screen
   (U06/FINAL: the Data drawer's 4x open was 180-240 ms because App re-rendered the dashboard under it) */
export var dataStore = makeStore(false);
export function DataDrawerHost(p) {
  var open = useSyncExternalStore(dataStore.sub, dataStore.get);
  return open ? (
    <DataDrawer
      {...Object.assign(
        {
          onClose: function () {
            dataStore.set(false);
          },
        },
        p.ctx,
        { tab: open },
      )}
    />
  ) : null;
}
export function DataDrawer(p) {
  var cfWs = useState(null),
    cf = useState(false),
    /* scale design: deleting a scan of a workspace shown from the server has no undo (its rows aren't in this page) */
    delB = useState<any>(null),
    tb = useState(typeof p.tab === "string" ? p.tab : "Scans"),
    eb = useState(null),
    fin = useRef(null),
    fk = useRef(null),
    fe = useRef(null),
    fex = useRef<HTMLInputElement>(null),
    fr = useRef(null);
  var ib = useState(""),
    st = useState(null),
    intelSt = useState<IntelStatus | null>(null),
    intelSyncing = useState<string | null>(null);

  function refreshIntelStatus() {
    INTEL.status()
      .then(function (st) {
        intelSt[1](st);
      })
      .catch(function () {});
  }

  useEffect(
    function () {
      if (tb[0] === "Threat intel") refreshIntelStatus();
    },
    [tb[0]],
  );

  function syncFeed(feed?: string) {
    intelSyncing[1](feed || "all");
    INTEL.sync(feed)
      .then(function (res) {
        p.toast({
          title: feed ? "Syncing " + feed.toUpperCase() : "Syncing all feeds",
          message:
            res.message ||
            "Threat intelligence feeds are synchronizing in the background.",
          tone: "info",
        });
        setTimeout(refreshIntelStatus, 2000);
      })
      .catch(function (e) {
        p.toast({
          title: "Sync failed",
          message: e.message,
          tone: "danger",
        });
      })
      .finally(function () {
        intelSyncing[1](null);
      });
  }

  function importExploitDb(file: File) {
    if (!file) return;
    ib[1]("Reading " + file.name + "…");
    readFileText(file)
      .then(function (t) {
        return api("/api/intel/sync", {
          method: "POST",
          body: { feed: "exploitdb", fileContent: t, data: t },
        });
      })
      .then(function (r) {
        ib[1]("");
        /* 0 rows means the file wasn't an Exploit-DB export: say so instead of "loaded" (BUG-P04-06) */
        var n = (r && r.count) || 0;
        p.toast(
          n
            ? {
                title: "Exploit-DB CSV loaded",
                message: n + " exploits. This feed is shared by every workspace on this server.",
              }
            : {
                title: "No exploits found in " + file.name,
                message: "Use files_exploits.csv from the Exploit-DB repository. Nothing was changed.",
                tone: "danger",
              },
        );
        refreshIntelStatus();
      })
      .catch(function (e) {
        ib[1]("");
        p.toast({
          title: "Couldn't load " + file.name,
          message: e.message,
          tone: "danger",
        });
      });
  }
  function importFeed(kind, file) {
    if (!file) return;
    ib[1]("Reading " + file.name + "…");
    readFileText(file)
      .then(function (t) {
        var r: any = kind === "kev" ? parseKevFeed(t) : parseEpssCsv(t);
        if (kind === "kev") r.kevLoaded = nowIso();
        else r.epssLoaded = nowIso();
        return p.saveIntel(r).then(function () {
          return r;
        });
      })
      .then(function (r) {
        ib[1]("");
        p.log(
          "INTEL",
          kind === "kev"
            ? "CISA KEV loaded · " + r.kevCount + " CVEs"
            : "EPSS loaded · " + r.epssCount + " CVEs scored " + r.epssDate,
        );
        p.toast({
          title: kind === "kev" ? "CISA KEV loaded" : "EPSS scores loaded",
          message:
            (r.kevCount || r.epssCount) +
            " CVEs · every finding re-scored" +
            (r.epssSkipped ? " · " + r.epssSkipped + " row(s) with a score outside 0–1 skipped" : ""),
        });
      })
      .catch(function (e) {
        ib[1]("");
        p.toast({
          title: "Couldn't load " + file.name,
          /* a plain reason, not the browser's JSON.parse text (FEED-KEV) */
          message:
            e instanceof SyntaxError
              ? "This file isn't valid JSON (it may be cut short). Nothing was changed."
              : e.message,
          tone: "danger",
        });
      });
  }
  function backup() {
    exportWorkspace()
      .then(function (j) {
        return saveFile(p, "vaptlens-workspace-" + localDay() + ".json", j);
      })
      .catch(function (e) {
        p.toast({
          title: "Couldn't save backup",
          message: e.message,
          tone: "danger",
        });
      });
  }
  /* restore asks once: it replaces this workspace's data on the server (accounts are untouched) */
  var rf = useState(null);
  function restore(file) {
    if (!file) return;
    if (fr.current) fr.current.value = "";
    /* the file is checked from its first bytes and sent as it is (a big workspace's backup isn't read into the page) */
    backupInfo(file)
      .then(function (info) {
        rf[1]({
          name: file.name,
          file: file,
          at: info.at,
        });
      })
      .catch(function (e) {
        p.toast({
          title: "Restore failed",
          message: e.message,
          tone: "danger",
        });
      });
  }
  /* a backup holding less than the workspace: the server's numbers, shown before a second hold (D10) */
  var shrink = useState(null),
    safety = useState(null);
  function loadSafety() {
    if (!p.isAdmin) return;
    listSafetyCopies().then(safety[1], function () {
      safety[1](null);
    });
  }
  function doRestore(x0, allowShrink) {
    var x = x0 && x0.file ? x0 : rf[0];
    rf[1](null);
    shrink[1](null);
    Promise.resolve()
      .then(function () {
        return importWorkspace(x.file, allowShrink === true ? x.staged : undefined);
      })
      .then(
        function (r) {
          /* shown once after the reload (who may open the restored workspace, D8) */
          if (r && r.accessNote)
            try {
              sessionStorage.setItem("vaptlens.restoreNote", r.accessNote);
            } catch (e) {}
          location.reload();
        },
        function (e) {
          if (e && e.code === "restore_shrinks" && e.data) {
            /* the server keeps the file it was sent: confirming restores it without sending it again */
            shrink[1]({ x: Object.assign({}, x, { staged: e.data.staged }), current: e.data.current, backup: e.data.backup });
            return;
          }
          p.toast({
            title: "Restore failed",
            message: e.message,
            tone: "danger",
          });
        },
      );
  }
  var tabs = [
    "Scans",
    "Workspaces",
    "Threat intel",
    "Security",
    "Backup",
    "Self-test",
  ];
  var wl = useState(null),
    wn = useState(""),
    wsBusy = useState(false),
    mem = useState(null),
    memName = useState("");
  useEffect(
    function () {
      if (tb[0] === "Workspaces") refreshWs();
      if (tb[0] === "Backup") loadSafety();
      if (tb[0] === "Workspaces" && p.isAdmin) refreshMembers();
    },
    [tb[0]],
  );
  /* who may open this workspace: none listed = everyone signed in; adding one restricts it to its members and the
     administrators (the server enforces it). The member API existed with no screen, so Default couldn't be closed. */
  function refreshMembers() {
    return WS.members(WS.current()).then(mem[1], function () {
      mem[1](null);
    });
  }
  function memberErr(title) {
    return function (e) {
      p.toast({ title: title, message: e.message, tone: "danger" });
    };
  }
  function refreshWs() {
    return WS.list().then(wl[1], function (e) {
      p.toast({
        title: "Couldn't list workspaces",
        message: e.message,
        tone: "danger",
      });
    });
  }
  function switchWs(name) {
    wsBusy[1](true);
    p.log("WORKSPACE", "Switched from " + WS.current() + " to " + name);
    WS.switchTo(name).then(
      function () {
        location.reload();
      },
      function (e) {
        wsBusy[1](false);
        p.toast({
          title: "Couldn't switch workspace",
          message: e.message,
          tone: "danger",
        });
      },
    );
  }
  function createWs(name) {
    wsBusy[1](true);
    WS.create(name).then(
      function () {
        switchWs(name);
      },
      function (e) {
        wsBusy[1](false);
        p.toast({
          title: "Couldn't create workspace",
          message: e.message,
          tone: "danger",
        });
      },
    );
  }
  var sec = tb[0];
  return (
    <>
    <V.ConfirmDialog
      open={!!cf[0]}
      title={"Clear all data in " + WS.current() + "?"}
      confirmLabel="Clear all data"
      typeToConfirm={WS.current()}
      onCancel={function () {
        cf[1](false);
      }}
      onConfirm={function () {
        cf[1](false);
        p.clearAll();
        p.onClose();
      }}
    >
      <p>Every scan, finding and upload in this workspace is deleted. Governance history stays.</p>
    </V.ConfirmDialog>
    <V.ConfirmDialog
      open={!!rf[0]}
      title={rf[0] ? "Restore " + rf[0].name + "?" : ""}
      confirmLabel="Replace everything"
      typeToConfirm={WS.current()}
      onCancel={function () {
        rf[1](null);
      }}
      onConfirm={function () {
        var x = rf[0];
        doRestore(x, false);
      }}
    >
      {rf[0] ? (
        <p>
          {"Backup from " +
            (rf[0].at ? fmtTime(rf[0].at) : "an unknown date") +
            ". Replaces this workspace's findings, decisions, evidence, AI triage, approvals, tickets and re-tests for everyone. Waiting approvals come back expired (re-send them); the backup's audit log is kept as restored history. Accounts aren't affected."}
        </p>
      ) : null}
    </V.ConfirmDialog>
    <V.ConfirmDialog
      open={!!shrink[0]}
      title={"This backup holds less than " + WS.current() + " has now"}
      confirmLabel="Restore anyway"
      typeToConfirm={WS.current()}
      onCancel={function () {
        shrink[1](null);
      }}
      onConfirm={function () {
        doRestore(shrink[0].x, true);
      }}
    >
      {shrink[0] ? (
        <>
          <V.KeyValueList
            items={Object.keys(shrink[0].current).map(function (k) {
              var a = shrink[0].backup[k],
                b = shrink[0].current[k];
              return {
                label: k,
                value: (a < b ? "⚠ " : "") + a + " in the backup · " + b + " now",
              };
            })}
          />
          <p>Restoring it removes what isn't in the backup. A safety copy of the workspace as it is now is kept and listed in Backup.</p>
        </>
      ) : null}
    </V.ConfirmDialog>
    <V.ConfirmDialog
      open={!!cfWs[0]}
      title={cfWs[0] ? "Delete workspace " + cfWs[0] + "?" : ""}
      confirmLabel="Delete workspace"
      typeToConfirm={cfWs[0] || ""}
      onCancel={function () {
        cfWs[1](null);
      }}
      onConfirm={function () {
        var name = cfWs[0];
        cfWs[1](null);
        p.log("WORKSPACE", "Deleted workspace " + name);
        WS.remove(name).then(
          function () {
            refreshWs();
            p.toast({ title: "Deleted workspace " + name, message: "Its audit history is kept." });
          },
          function (e) {
            p.toast({
              title: "Couldn't delete " + name,
              message: e.message,
              tone: "danger",
            });
          },
        );
      }}
    >
      <p>
        Its scans, decisions, notes and evidence are removed for good. There is no undo; its audit history is kept.
        Download a backup first if you may need it.
      </p>
    </V.ConfirmDialog>
    <V.ConfirmDialog
      open={!!delB[0]}
      title={delB[0] ? "Delete " + (/^scan\b/i.test(delB[0].label) ? "" : "scan ") + delB[0].label + "?" : ""}
      confirmLabel="Delete scan"
      onCancel={function () {
        delB[1](null);
      }}
      onConfirm={function () {
        var id = delB[0].id;
        delB[1](null);
        p.deleteBatch(id);
      }}
    >
      {delB[0] ? (
        <p>
          {(delB[0].date ? "Scanned " + delB[0].date + ". " : "") +
            (delB[0].n === 1 ? "Its 1 open finding" : "Its " + (delB[0].n || 0) + " open findings") +
            " and the scan's rows are removed from every view." +
            (p.big
              ? " This workspace is too large to undo it from this page; export a backup first if unsure."
              : " You can undo it from the notice that follows.")}
        </p>
      ) : null}
    </V.ConfirmDialog>
    <V.Drawer
      eyebrow="Data · workspace"
      title={WS.current()}
      onClose={p.onClose}
      footer={
        [              <V.Button
                key="c"
                size="sm"
                variant="secondary" /* C4 (design pass): the filled red lives in its ConfirmDialog (DESIGN: danger) */
                restricted={!p.isAdmin}
                restrictedReason="Only administrators can clear data."
                disabled={p.isAdmin && !p.batches.length}
                onClick={function () {
                  cf[1](true);
                }}
              >
                Clear all data
              </V.Button>,
        ]
      }
    >
      <div className="stack">
        <V.Tabs
          tabs={tabs.map(function (t) {
            return {
              label: t,
            };
          })}
          value={sec}
          onChange={tb[1]}
        />
        {sec === "Scans" ? (
          <div className="stack">
            <V.Banner tone="privacy" title="Parsed here, kept on your server">
              Scan files are parsed in this browser; the findings are saved to
              this VAPTLens server, so they're there from any browser you sign
              in with. Nothing is sent to anyone else.
            </V.Banner>
            {p.batches.length ? (
              <div className="up-list">
                {p.batches
                  .slice()
                  .reverse()
                  .map(function (b) {
                    /* server mode: the rows stored for the scan (the head's order), not worked out here */
                    var n = p.big
                        ? (p.big.head.runs || []).reduce(function (a, r) {
                            return a + (String(r[0]).split("#")[0] === String(b.id) ? r[1] : 0);
                          }, 0)
                        : count(p.eng.rowsByBatch[b.id] || [], function (x) {
                            return (
                              x.lifecycle !== "Fixed" &&
                              !x.unverified
                            );
                          }),
                      sc = Object.keys(p.eng.scope[b.id] || {}).length,
                      ed = eb[0] && eb[0].id === b.id ? eb[0] : null;
                    return (
                      <div key={b.id} className="up-row">
                        <div className="up-main">
                          <span className="up-name">
                            {b.label + (b.id === p.latest ? " · latest" : "")}
                          </span>
                          <span className="up-meta">
                            {b.date +
                              " · " +
                              b.tools +
                              " · " +
                              nOf(sc, "host") +
                              " in scope" +
                              (b.full ? " (full)" : "") +
                              (b.partial ? " · partial" : "")}
                          </span>
                          {b.files && b.files.length ? (
                            <span className="up-meta up-files">{b.files.join(", ")}</span>
                          ) : null}
                          {b.notes ? <span className="up-meta">{b.notes}</span> : null}
                        </div>
                        <span className="up-count">{nOf(n, "finding")}</span>
                        <span className="row-wrap">
                          {/* one scan's findings as they were in it (X1) */}
                          <button
                            type="button"
                            className="up-edit"
                            disabled={!!p.big}
                            title={p.big ? "Not available for a workspace this large yet: its findings aren't in this page." : undefined}
                            aria-label={"Export " + b.label + " as CSV"}
                            onClick={function () {
                              var rows = (p.eng.rowsByBatch[b.id] || []).slice();
                              saveFile(
                                p,
                                "vaptlens-scan-" + slug(b.label || String(b.id)) + "-" + b.date + ".csv",
                                toCsv(
                                  [["severity", "finding", "host", "port", "cvss", "vector", "cves", "cwe", "rule_id", "url", "tool", "status", "description", "solution", "evidence", "references"]].concat(
                                    rows.map(function (x) {
                                      return [x.sev, x.name, x.host, x.port || "", x.cvss || "", x.vector || "", (x.cves || []).join(" "), (x.cwe || []).join(" "), x.pluginId || "", x.url || "", x.tool, x.lifecycle || "", x.desc, x.sol, x.evidence || "", (x.refs || []).join(" ")];
                                    }),
                                  ),
                                ),
                              );
                            }}
                          >
                            Export
                          </button>
                          <button
                            type="button"
                            className="up-edit"
                            disabled={!p.isAdmin}
                            title={
                              p.isAdmin
                                ? null
                                : "Only administrators can edit or delete scans."
                            }
                            onClick={function () {
                              eb[1](
                                ed
                                  ? null
                                  : {
                                      id: b.id,
                                      label: b.label,
                                      date: b.date,
                                      full: !!b.full,
                                      partial: !!b.partial,
                                    },
                              );
                            }}
                          >
                            {ed ? "Close" : "Edit"}
                          </button>
                          <button
                            type="button"
                            className="vl-icon-btn"
                            disabled={!p.isAdmin}
                            title={
                              p.isAdmin
                                ? null
                                : "Only administrators can edit or delete scans."
                            }
                            aria-label={"Delete " + b.label}
                            onClick={function () {
                              /* one confirm for both modes (UI upgrade SA9); the count is what this row shows */
                              delB[1](Object.assign({}, b, { n: n }));
                            }}
                          >
                            <V.Icon name="x" size={14} />
                          </button>
                        </span>
                        {ed ? (
                          <div className="up-map">
                            <div className="up-save">
                              <label className="wb-field">
                                <span className="vl-label">Label</span>
                                <input
                                  className="wb-select"
                                  value={ed.label}
                                  onChange={function (e) {
                                    eb[1](
                                      Object.assign({}, ed, {
                                        label: e.target.value,
                                      }),
                                    );
                                  }}
                                />
                              </label>
                              <label className="wb-field">
                                <span className="vl-label">Scan date</span>
                                <input
                                  className="wb-select"
                                  type="date"
                                  value={ed.date}
                                  onChange={function (e) {
                                    eb[1](
                                      Object.assign({}, ed, {
                                        date: e.target.value,
                                      }),
                                    );
                                  }}
                                />
                              </label>
                            </div>
                            <V.Checkbox
                              label="Full-scope scan: every known host was covered, so anything it didn't find counts as fixed"
                              checked={ed.full}
                              onChange={function (v) {
                                eb[1](
                                  Object.assign({}, ed, {
                                    full: typeof v === "boolean" ? v : !ed.full,
                                  }),
                                );
                              }}
                            />
                            <V.Checkbox
                              label="Partial scan (aborted, failed login, fewer checks): it proves nothing fixed. Ticking it reopens what it closed"
                              checked={ed.partial}
                              onChange={function (v) {
                                eb[1](Object.assign({}, ed, { partial: !!v, full: v ? false : ed.full }));
                              }}
                            />
                            <div className="row-wrap">
                              <V.Button
                                size="sm"
                                variant="primary"
                                disabled={!ed.date || !ed.label.trim()}
                                onClick={function () {
                                  p.updateBatch(b.id, {
                                    label: ed.label.trim(),
                                    date: ed.date,
                                    full: ed.full && !ed.partial,
                                    partial: ed.partial || undefined,
                                  });
                                  p.log(
                                    "SCAN",
                                    "Scan " +
                                      ed.label +
                                      " set to " +
                                      ed.date +
                                      (ed.full ? " (full scope)" : "") +
                                      (ed.partial ? " (partial)" : ""),
                                  );
                                  eb[1](null);
                                }}
                              >
                                Save
                              </V.Button>
                            </div>
                          </div>
                        ) : null}
                      </div>
                    );
                  })}
              </div>
            ) : (
              <V.EmptyState
                title="No scans loaded."
                action={
                  <V.Button
                    size="sm"
                    icon="upload"
                    onClick={function () {
                      p.onClose();
                      p.openUpload();
                    }}
                  >
                    Upload scans
                  </V.Button>
                }
              />
            )}
          </div>
        ) : null}
        {sec === "Workspaces" ? (
          <div className="stack">
            <p className="up-help">
              Keep each client or engagement in its own workspace: scans,
              governance, notes, evidence, library and report settings switch
              together. Threat-intel feeds are shared. A workspace with no
              members is open to everyone signed in to this server.
            </p>
            <div className="up-list">
              {[
                {
                  name: WS.current(),
                  cur: true,
                },
              ]
                .concat(
                  (wl[0] || []).filter(function (x) {
                    return x.name !== WS.current();
                  }),
                )
                .map(function (w) {
                  return (
                    <div key={w.name} className="up-row">
                      <div className="up-main">
                        <span className="up-name">
                          {w.name + (w.cur ? " · open" : "")}
                        </span>
                        <span className="up-meta">
                          {w.cur
                            ? nOf(p.batches.length, "scan") + " · " +
                              p.active.length +
                              " active findings"
                            : "Created " +
                              fmtTime((w as any).createdAt) +
                              ((w as any).createdBy
                                ? " by " + (w as any).createdBy
                                : "")}
                        </span>
                      </div>
                      <span />
                      {w.cur ? (
                        <span />
                      ) : (
                        <span className="row-wrap">
                          <V.Button
                            size="sm"
                            disabled={wsBusy[0]}
                            onClick={function () {
                              switchWs(w.name);
                            }}
                          >
                            Open
                          </V.Button>
                          <button
                            type="button"
                            className="vl-icon-btn"
                            disabled={!p.isAdmin}
                            aria-label={"Delete workspace " + w.name}
                            onClick={function () {
                              /* typed-name confirm (UI upgrade SA9); the delete itself is unchanged */
                              cfWs[1](w.name);
                            }}
                          >
                            <V.Icon name="x" size={14} />
                          </button>
                        </span>
                      )}
                    </div>
                  );
                })}
            </div>
            {p.isAdmin && mem[0] ? (
              <div className="stack" aria-label={"Who can open " + WS.current()}>
                <span className="up-name">{"Who can open " + WS.current()}</span>
                <p className="up-help">
                  {mem[0].length
                    ? "Only these members and the administrators."
                    : (wl[0] || []).some(function (w) {
                          return w.name === WS.current() && (w as any).restricted;
                        })
                      ? "Only the administrators: the last member was removed."
                      : "Everyone signed in to this server. Add a member to restrict it to its members and the administrators."}
                </p>
                {!mem[0].length &&
                (wl[0] || []).some(function (w) {
                  return w.name === WS.current() && (w as any).restricted;
                }) ? (
                  <V.Button
                    size="sm"
                    onClick={function () {
                      WS.openToAll(WS.current()).then(function () {
                        refreshWs();
                      }, memberErr("Couldn't open " + WS.current()));
                    }}
                  >
                    Open to everyone
                  </V.Button>
                ) : null}
                {mem[0].length ? (
                  <div className="up-list">
                    {mem[0].map(function (m) {
                      return (
                        <div key={m.userId} className="up-row">
                          <div className="up-main">
                            <span className="up-name">{m.username}</span>
                            <span className="up-meta">{m.role + " · added by " + m.addedBy}</span>
                          </div>
                          <span />
                          <button
                            type="button"
                            className="vl-icon-btn"
                            aria-label={"Remove " + m.username + " from " + WS.current()}
                            onClick={function () {
                              WS.removeMember(WS.current(), m.userId).then(function () {
                                refreshMembers();
                                refreshWs();
                              }, memberErr("Couldn't remove " + m.username));
                            }}
                          >
                            <V.Icon name="x" size={14} />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                ) : null}
                <form
                  className="sv-form"
                  onSubmit={function (e) {
                    e.preventDefault();
                    var n = memName[0].trim();
                    if (!n) return;
                    WS.addMember(WS.current(), { username: n }).then(function () {
                      memName[1]("");
                      refreshMembers();
                      refreshWs();
                    }, memberErr("Couldn't add " + n));
                  }}
                >
                  <input
                    className="wb-select"
                    aria-label="Username to add"
                    placeholder="Username to add"
                    value={memName[0]}
                    onChange={function (e) {
                      memName[1](e.target.value);
                    }}
                  />
                  <V.Button size="sm" type="submit" disabled={!memName[0].trim()}>
                    Add member
                  </V.Button>
                </form>
              </div>
            ) : null}
            <form
              className="sv-form"
              onSubmit={function (e) {
                e.preventDefault();
                var n = wn[0].trim();
                if (!n || n === WS.current()) return;
                createWs(n);
              }}
            >
              <input
                className="wb-select"
                placeholder="New workspace, e.g. Globex Bank 2026"
                value={wn[0]}
                onChange={function (e) {
                  wn[1](e.target.value);
                }}
              />
              <V.Button
                size="sm"
                variant="primary"
                type="submit"
                icon="plus"
                disabled={!wn[0].trim() || wsBusy[0] || p.readOnly}
                title={p.readOnly ? RO_REASON : null}
              >
                {"Create & open"}
              </V.Button>
            </form>
            {wsBusy[0] ? <V.Skeleton variant="rows" rows={1} /> : null}
          </div>
        ) : null}
        {sec === "Threat intel" ? (
          <div className="stack">
            <div
              className="row-wrap"
              style={{
                justifyContent: "space-between",
                alignItems: "center",
                gap: 12,
              }}
            >
              <p className="up-help" style={{ margin: 0, flex: 1 }}>
                Local vulnerability intelligence pipeline: CISA KEV, FIRST EPSS,
                Exploit-DB, and NVD local cache. Automatic on-demand
                synchronization with offline file drop fallbacks.
              </p>
              <V.Button
                size="sm"
                variant="primary"
                icon="refresh-cw"
                restricted={p.readOnly}
                restrictedReason={RO_REASON}
                disabled={intelSyncing[0] !== null}
                onClick={function () {
                  syncFeed();
                }}
              >
                {intelSyncing[0] === "all"
                  ? "Syncing all feeds…"
                  : "Sync all feeds"}
              </V.Button>
            </div>
            <div className="intel">
              {/* CISA KEV */}
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">
                    CISA Known Exploited Vulnerabilities (KEV)
                  </span>
                  <span className="up-meta">
                    {(() => {
                      var ist = intelSt[0];
                      /* a file loaded after the last server sync is what scores findings now: show it (FEED-KEV) */
                      var fromFile =
                        p.intel.kevLoaded &&
                        !(ist && ist.kev && ist.kev.updated_at && ist.kev.updated_at > p.intel.kevLoaded);
                      if (fromFile) ist = null;
                      var kevCount =
                        (ist && ist.kev && ist.kev.count) || p.intel.kevCount || 0;
                      var kevVersion =
                        (ist && ist.kev && ist.kev.version) ||
                        p.intel.kevVersion ||
                        "";
                      var kevDate =
                        (ist && ist.kev && ist.kev.updated_at) ||
                        p.intel.kevLoaded ||
                        "";
                      /* the server seeds the bundled list with its start time: that isn't a sync (B8) */
                      var oldDays = kevDate ? Math.floor((Date.now() - Date.parse(kevDate)) / 864e5) : 0;
                      return kevCount && kevVersion !== "bundled"
                        ? kevCount.toLocaleString() +
                            " CVEs" +
                            (kevVersion ? " · catalog " + kevVersion : "") +
                            (fromFile ? " · loaded from file " : " · last synced ") +
                            (kevDate ? fmtTime(kevDate) : "bundled") +
                            (oldDays > 14 ? " · " + nOf(oldDays, "day") + " old: sync it" : "")
                        : "Using the bundled list (" + (kevCount || "~45") + " CVEs, never synced). Sync online or load the CISA JSON for the full catalog.";
                    })()}
                  </span>
                </div>
                <div className="row-wrap">
                  <V.Button
                    size="sm"
                    variant="secondary"
                    icon="refresh-cw"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    disabled={intelSyncing[0] !== null}
                    onClick={function () {
                      syncFeed("kev");
                    }}
                  >
                    {intelSyncing[0] === "kev" ? "Syncing…" : "Sync KEV"}
                  </V.Button>
                  <V.Button
                    size="sm"
                    icon="upload"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    onClick={function () {
                      if (fk.current) fk.current.click();
                    }}
                  >
                    Load KEV JSON
                  </V.Button>
                </div>
                <input
                  ref={fk}
                  type="file"
                  accept=".json,application/json"
                  hidden={true}
                  onChange={function (e) {
                    importFeed("kev", e.target.files[0]);
                    e.target.value = "";
                  }}
                />
              </div>

              {/* FIRST EPSS */}
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">FIRST EPSS Scores</span>
                  <span className="up-meta">
                    {(() => {
                      var ist = intelSt[0];
                      var fromFile =
                        p.intel.epssLoaded &&
                        !(ist && ist.epss && ist.epss.updated_at && ist.epss.updated_at > p.intel.epssLoaded);
                      if (fromFile) ist = null;
                      var epssCount =
                        (ist && ist.epss && ist.epss.count) ||
                        p.intel.epssCount ||
                        0;
                      var epssDate =
                        (ist && ist.epss && ist.epss.updated_at) ||
                        p.intel.epssLoaded ||
                        p.intel.epssDate ||
                        "";
                      return epssCount
                        ? epssCount.toLocaleString() +
                            (fromFile ? " CVEs scored · loaded from file " : " CVEs scored · last synced ") +
                            (epssDate ? fmtTime(epssDate) : "—")
                        : "Not loaded. Sync online or load epss_scores-current.csv.gz.";
                    })()}
                  </span>
                </div>
                <div className="row-wrap">
                  <V.Button
                    size="sm"
                    variant="secondary"
                    icon="refresh-cw"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    disabled={intelSyncing[0] !== null}
                    onClick={function () {
                      syncFeed("epss");
                    }}
                  >
                    {intelSyncing[0] === "epss" ? "Syncing…" : "Sync EPSS"}
                  </V.Button>
                  <V.Button
                    size="sm"
                    icon="upload"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    onClick={function () {
                      if (fe.current) fe.current.click();
                    }}
                  >
                    Load EPSS CSV
                  </V.Button>
                </div>
                <input
                  ref={fe}
                  type="file"
                  accept=".csv,.gz,text/csv"
                  hidden={true}
                  onChange={function (e) {
                    importFeed("epss", e.target.files[0]);
                    e.target.value = "";
                  }}
                />
              </div>

              {/* Exploit-DB */}
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">Exploit-DB Mapping</span>
                  <span className="up-meta">
                    {(() => {
                      var ist = intelSt[0];
                      var edbCount =
                        (ist && ist.exploitdb && ist.exploitdb.count) || 0;
                      var edbDate =
                        (ist && ist.exploitdb && ist.exploitdb.updated_at) ||
                        "";
                      return edbCount
                        ? edbCount.toLocaleString() +
                            " exploits indexed · last synced " +
                            (edbDate ? fmtTime(edbDate) : "pre-seeded")
                        : "Pre-seeded with bundled mappings. Sync online or load files_exploits.csv.";
                    })()}
                  </span>
                </div>
                <div className="row-wrap">
                  <V.Button
                    size="sm"
                    variant="secondary"
                    icon="refresh-cw"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    disabled={intelSyncing[0] !== null}
                    onClick={function () {
                      syncFeed("exploitdb");
                    }}
                  >
                    {intelSyncing[0] === "exploitdb"
                      ? "Syncing…"
                      : "Sync Exploit-DB"}
                  </V.Button>
                  <V.Button
                    size="sm"
                    icon="upload"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    onClick={function () {
                      if (fex.current) fex.current.click();
                    }}
                  >
                    Load Exploit-DB CSV file
                  </V.Button>
                </div>
                <input
                  ref={fex}
                  type="file"
                  accept=".csv,text/csv"
                  hidden={true}
                  onChange={function (e) {
                    if (e.target.files && e.target.files[0]) {
                      importExploitDb(e.target.files[0]);
                      e.target.value = "";
                    }
                  }}
                />
              </div>

              {/* NIST NVD */}
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">NIST NVD (National Vulnerability Database)</span>
                  <span className="up-meta">
                    {(() => {
                      var ist = intelSt[0];
                      var count =
                        (ist &&
                          ((ist.nvd && ist.nvd.count) ??
                            (ist.cveCache && ist.cveCache.count))) ||
                        0;
                      var status =
                        (ist && ist.nvd && ist.nvd.status) || "Local cache active";
                      return (
                        count.toLocaleString() +
                        " CVEs cached locally · Status: " +
                        status +
                        " · on-demand NIST 2.0 API cache with CVSS & CWE enrichment"
                      );
                    })()}
                  </span>
                </div>
                <div className="row-wrap">
                  <V.Button
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    size="sm"
                    variant="secondary"
                    icon="refresh-cw"
                    disabled={intelSyncing[0] !== null}
                    onClick={function () {
                      syncFeed("nvd");
                    }}
                  >
                    {intelSyncing[0] === "nvd" ? "Syncing…" : "Sync NVD"}
                  </V.Button>
                  <a
                    className="vl-btn vl-btn-ghost vl-btn-sm"
                    href="https://nvd.nist.gov/"
                    target="_blank"
                    rel="noreferrer"
                    style={{ textDecoration: "none" }}
                  >
                    Open NVD ↗
                  </a>
                </div>
              </div>

              {/* MITRE CVE */}
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">MITRE CVE (Canonical Vulnerability Records)</span>
                  <span className="up-meta">
                    {(() => {
                      var ist = intelSt[0];
                      var status =
                        (ist && ist.mitre && ist.mitre.status) ||
                        "Upstream Canonical (Active)";
                      return (
                        "Canonical vulnerability naming system · Status: " +
                        status +
                        " · Official CVE Numbering Authority (CNA) registry"
                      );
                    })()}
                  </span>
                </div>
                <div className="row-wrap">
                  <V.Button
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    size="sm"
                    variant="secondary"
                    icon="refresh-cw"
                    disabled={intelSyncing[0] !== null}
                    onClick={function () {
                      syncFeed("mitre");
                    }}
                  >
                    {intelSyncing[0] === "mitre" ? "Checking…" : "Lookup MITRE"}
                  </V.Button>
                  <a
                    className="vl-btn vl-btn-ghost vl-btn-sm"
                    href="https://cve.mitre.org/"
                    target="_blank"
                    rel="noreferrer"
                    style={{ textDecoration: "none" }}
                  >
                    Open MITRE ↗
                  </a>
                </div>
              </div>

              {/* Google OSV.dev */}
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">Google OSV.dev (Open Source Vulnerabilities)</span>
                  <span className="up-meta">
                    {(() => {
                      var ist = intelSt[0];
                      var status =
                        (ist && ist.osv && ist.osv.status) || "Live & Operational";
                      return (
                        "Distributed open-source vulnerability database · Real-time API query status: " +
                        status +
                        " (npm, PyPI, Go, Maven, Rust, Linux)"
                      );
                    })()}
                  </span>
                </div>
                <div className="row-wrap">
                  <V.Button
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    size="sm"
                    variant="secondary"
                    icon="refresh-cw"
                    disabled={intelSyncing[0] !== null}
                    onClick={function () {
                      syncFeed("osv");
                    }}
                  >
                    {intelSyncing[0] === "osv" ? "Checking…" : "Check OSV.dev"}
                  </V.Button>
                  <a
                    className="vl-btn vl-btn-ghost vl-btn-sm"
                    href="https://osv.dev/"
                    target="_blank"
                    rel="noreferrer"
                    style={{ textDecoration: "none" }}
                  >
                    Open OSV.dev ↗
                  </a>
                </div>
              </div>
            </div>
            {/* attribution the feeds ask for (BUG-P12-08) */}
            <p className="up-help">
              This product uses the NVD API but is not endorsed or certified by
              the NVD. Known-exploited data: CISA KEV catalog. Exploit
              probability: FIRST EPSS (first.org/epss). Exploits: Exploit-DB by
              OffSec. Advisories: OSV.dev and the MITRE CVE List.
            </p>
            <div className="intel">
              <div className="intel-row">
                <div className="up-main">
                  <span className="up-name">
                    VEX statements (CycloneDX / OpenVEX)
                  </span>
                  <span className="up-meta">
                    {p.vexList.length
                      ? p.vexList.length +
                        " stored · " +
                        count(p.vexList, function (v) {
                          return /not_affected|false_positive/.test(v.status);
                        }) +
                        " not affected · " +
                        count(
                          p.data.filter(function (x) {
                            return x.batch === p.latest;
                          }),
                          function (x) {
                            var g0 = p.gov[x.key];
                            return g0 && g0.by === "VEX" && g0.state === "fp";
                          },
                        ) +
                        " findings suppressed now. Matched by CVE and product (purl or name@version); applied to every future scan."
                      : "None yet. Drop a VEX file in Upload scans; it's kept and applied to later scans too."}
                  </span>
                </div>
                {p.vexList.length ? (
                  <V.Button
                    size="sm"
                    variant="ghost"
                    restricted={p.readOnly}
                    restrictedReason={RO_REASON}
                    onClick={p.clearVex}
                  >
                    Clear VEX
                  </V.Button>
                ) : null}
              </div>
              {p.vexList.length ? (
                <div className="scroll-x">
                  <table className="ledger">
                    <thead>
                      <tr>
                        {[
                          "CVE",
                          "Status",
                          "Product",
                          "Justification",
                          "Source",
                        ].map(function (c) {
                          return <th key={c}>{c}</th>;
                        })}
                      </tr>
                    </thead>
                    <tbody>
                      {p.vexList
                        .slice(-8)
                        .reverse()
                        .map(function (v, i) {
                          return (
                            <tr key={i}>
                              <td className="vl-mono">{v.cve}</td>
                              <td>{v.status}</td>
                              <td className="vl-mono">{v.product || "any"}</td>
                              <td>{v.justification || "—"}</td>
                              <td>{v.source || "—"}</td>
                            </tr>
                          );
                        })}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </div>
            {ib[0] ? <V.Skeleton variant="rows" rows={1} /> : null}
            {p.intel.kevCount || p.intel.epssCount ? (
              <V.Button
                size="sm"
                variant="ghost"
                restricted={p.readOnly}
                restrictedReason={RO_REASON}
                onClick={function () {
                  p.saveIntel({
                    kev: null,
                    kevCount: 0,
                    epss: null,
                    epssCount: 0,
                  });
                  p.log("INTEL", "Feeds cleared");
                }}
              >
                Clear loaded feeds
              </V.Button>
            ) : null}
          </div>
        ) : null}
        {sec === "Security" ? (
          <div className="stack">
            <V.Banner
              tone="privacy"
              title={"Signed in as " + p.me.username + " · " + p.role}
            >
              Accounts, sessions and every change live on this VAPTLens server.
              Your role is checked by the server on every request, so what the
              screen hides is also refused if someone calls the API directly.
              The audit log is written by the server, stamped with who did what,
              and hash-chained so edits to the database show up when you verify
              it.
            </V.Banner>
            <dl className="kv">
              <dt>Idle sign-out</dt>
              <dd>{AUTH.idleMinutes + " min"}</dd>
              <dt>Lockout</dt>
              <dd>5 failed attempts → 5 min</dd>
              <dt>Passwords</dt>
              <dd>scrypt-hashed on the server; 12+ characters</dd>
            </dl>
            <p className="up-help">
              {
                "Protect the server itself: serve it over HTTPS, keep its database volume on an encrypted disk, and back it up. Whoever administers the server can read the data, as with any self-hosted web app."
              }
            </p>
            {p.isAdmin ? (
              <V.Button
                size="sm"
                icon="user"
                onClick={function () {
                  p.onClose();
                  p.openUsers();
                }}
              >
                Manage users
              </V.Button>
            ) : null}
          </div>
        ) : null}
        {sec === "Backup" ? (
          <div className="stack">
            <p className="up-help">
              One JSON file with every scan, governance decision, note, library
              entry, setting, evidence image, AI triage result, approval,
              ticket, re-test and the audit log of this workspace, plus who may
              open it. It isn't encrypted and has no accounts in it: store it
              somewhere safe.
            </p>
            <div className="row-wrap">
              <V.Button
                size="sm"
                variant="primary"
                icon="download"
                restricted={!p.isAdmin}
                restrictedReason="Only administrators can export a full backup."
                onClick={backup}
              >
                Export workspace
              </V.Button>
              <V.Button
                size="sm"
                icon="file"
                onClick={function () {
                  p.toast({
                    title: "Building evidence pack…",
                    tone: "info",
                  });
                  /* server mode: the server writes the pack straight to a file */
                  if (p.big) {
                    evidencePackBig(p).catch(function (e) {
                      p.toast({ title: "Couldn't build the evidence pack", message: e.message, tone: "danger" });
                    });
                    return;
                  }
                  buildEvidencePack(p)
                    .then(
                      function (b) {
                        return saveFile(
                          p,
                          "vaptlens-evidence-pack-" + localDay() + ".zip",
                          b,
                        );
                      },
                      function (e) {
                        p.toast({
                          title: "Couldn't build the evidence pack",
                          message: e.message,
                          tone: "danger",
                        });
                      },
                    )
                    .catch(function (e) {
                      p.toast({
                        title: "Couldn't save the evidence pack",
                        message: e.message,
                        tone: "danger",
                      });
                    });
                }}
              >
                Evidence pack (.zip)
              </V.Button>
              <V.Button
                size="sm"
                icon="upload"
                restricted={!p.isAdmin}
                restrictedReason="Only administrators can restore a backup."
                onClick={function () {
                  fr.current.click();
                }}
              >
                Restore from backup…
              </V.Button>
              <input
                ref={fr}
                type="file"
                accept=".json"
                hidden={true}
                onChange={function (e) {
                  restore(e.target.files[0]);
                }}
              />
            </div>

            <V.Banner
              tone="warn"
              title={"Restore replaces workspace " + WS.current()}
            >
              A safety copy of what's here is taken before every restore. A
              backup holding less than the workspace is checked with you
              first. The restore is recorded in the audit log.
            </V.Banner>
            {safety[0] && safety[0].length ? (
              <div className="stack">
                <p className="up-help">
                  Safety copies taken before restores (newest 5). Download one
                  and restore it to undo a restore.
                </p>
                {safety[0].map(function (c) {
                  return (
                    <div className="row-wrap" key={c.id}>
                      <span className="up-help">
                        {fmtTime(c.takenAt) +
                          " · " +
                          (c.takenBy || "?") +
                          " · " +
                          nOf(c.counts.findings, "finding") + ", " +
                          nOf(c.counts.decisions, "decision")}
                      </span>
                      <V.Button
                        size="sm"
                        icon="download"
                        onClick={function () {
                          safetyCopy(c.id)
                            .then(function (j) {
                              return saveFile(p, "vaptlens-safety-copy-" + String(c.takenAt).slice(0, 10) + ".json", j);
                            })
                            .catch(function (e) {
                              p.toast({ title: "Couldn't save the safety copy", message: e.message, tone: "danger" });
                            });
                        }}
                      >
                        Download
                      </V.Button>
                    </div>
                  );
                })}
              </div>
            ) : null}
          </div>
        ) : null}
        {sec === "Self-test" ? (
          <div className="stack">
            <p className="up-help">
              Runs the built-in checks on the scoring and lifecycle logic in
              this browser: CVSS 3.1 maths, fingerprints, partial-scope
              handling, reopen detection, SSVC, EOL and feed parsers.
            </p>
            <V.Button
              size="sm"
              variant="primary"
              icon="shield-check"
              onClick={function () {
                st[1](runSelfTests());
              }}
            >
              Run self-test
            </V.Button>
            {st[0] ? (
              <div className="stack-tight">
                <span className="up-count">
                  {st[0].filter(function (x) {
                    return x.ok;
                  }).length +
                    " / " +
                    st[0].length +
                    " passed"}
                </span>
                {st[0].map(function (x, i) {
                  return (
                    <div
                      key={i}
                      className={"test-row " + (x.ok ? "is-ok" : "is-bad")}
                    >
                      <V.Icon name={x.ok ? "check" : "x"} size={14} />
                      <span>{x.name}</span>
                      {x.err ? <span className="up-err">{x.err}</span> : null}
                    </div>
                  );
                })}
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </V.Drawer>
    </>
  );
}

/* ================= 2. Assets ================= */
/* host profiles are reused until the active findings or asset profiles change (20k-row workspaces open drawers instantly) */
