import { PageHead } from "@/app/components/PageHead";
import { openRow } from "@/app/components/utils";
import { RO_REASON, SEV_LABEL, cvssTxt, hostLabel, uniq } from "@/app/lib/common";
import { slug, toCsv } from "@/app/lib/export";
import { batchLabelMap } from "@/app/lib/filters";
import { CsvBox } from "@/app/views/retest/CsvBox";
import { APPROVALS } from "@/lib/store";
import React, { useEffect, useMemo, useRef, useState } from "react";
import * as V from "@/ui";

/* ================= 7. Re-test ================= */
export function Retest(ctx) {
  var bs = ctx.batches || [],
    labelsById = useMemo(
      function () {
        return batchLabelMap(bs);
      },
      [bs],
    );
  function lab(x) {
    return x ? labelsById[x.id] || x.label || "Batch " + x.id : "";
  }
  var A = useState(
      bs.length >= 2 ? bs[bs.length - 2].id : bs[0] ? bs[0].id : null,
    ),
    B = useState(bs.length ? bs[bs.length - 1].id : null),
    tb = useState("New risk"),
    cp = useState(false),
    retests = useState<any[]>([]),
    rtMsg = useState(""),
    rtBusy = useState(false);

  var batchSig = bs
    .map(function (b) {
      return b.id;
    })
    .join(",");
  var prevBatchIdsRef = useRef<any[]>(
    bs.map(function (b) {
      return b.id;
    }),
  );

  function loadRetests() {
    APPROVALS.list()
      .then(function (data) {
        retests[1](data.retests || []);
      })
      .catch(function () {});
  }

  useEffect(
    function () {
      var prevIds = prevBatchIdsRef.current;
      var curIds = bs.map(function (b) {
        return b.id;
      });
      prevBatchIdsRef.current = curIds;
      if (!bs.length) {
        if (A[0] !== null) A[1](null);
        if (B[0] !== null) B[1](null);
        return;
      }
      if (bs.length === 1) {
        if (A[0] !== bs[0].id) A[1](bs[0].id);
        if (B[0] !== bs[0].id) B[1](bs[0].id);
        return;
      }
      var prevLast = prevIds.length ? prevIds[prevIds.length - 1] : null;
      var curLast = curIds[curIds.length - 1];
      var newTail =
        prevIds.length > 0 &&
        curLast !== prevLast &&
        prevIds.indexOf(curLast) < 0;
      var hasA = bs.some(function (b) {
        return b.id === A[0];
      });
      var hasB = bs.some(function (b) {
        return b.id === B[0];
      });
      if (prevIds.length < 2 || (!hasA && !hasB)) {
        A[1](bs[bs.length - 2].id);
        B[1](bs[bs.length - 1].id);
      } else if (newTail && B[0] === prevLast) {
        if (A[0] === B[0]) A[1](prevLast);
        B[1](curLast);
      } else if (!hasA) {
        var idxB = bs.findIndex(function (b) {
          return b.id === B[0];
        });
        A[1](idxB > 0 ? bs[idxB - 1].id : bs[bs.length - 1].id);
      } else if (!hasB) {
        var idxA = bs.findIndex(function (b) {
          return b.id === A[0];
        });
        if (idxA === bs.length - 1 && idxA > 0) {
          A[1](bs[idxA - 1].id);
          B[1](bs[idxA].id);
        } else {
          B[1](bs[bs.length - 1].id);
        }
      }
    },
    [batchSig],
  );

  useEffect(
    function () {
      loadRetests();
    },
    [batchSig],
  );

  var ba = bs.length
      ? bs.find(function (x) {
          return x.id === A[0];
        }) || (bs.length >= 2 ? bs[bs.length - 2] : bs[0])
      : null,
    bb = bs.length
      ? bs.find(function (x) {
          return x.id === B[0];
        }) || bs[bs.length - 1]
      : null;

  var diff = useMemo(
    function () {
      var rows = ctx.data || [];
      /* scanner evidence only: rows the scan itself produced (no carried-over or synthetic rows) */
      var ra = ba
          ? rows.filter(function (x) {
              return (
                x.batch === ba.id && x.lifecycle !== "Fixed" && !x.unverified
              );
            })
          : [],
        rb = bb
          ? rows.filter(function (x) {
              return (
                x.batch === bb.id && x.lifecycle !== "Fixed" && !x.unverified
              );
            })
          : [];
      var ka: Record<string, any> = {},
        kb: Record<string, any> = {};
      ra.forEach(function (x) {
        ka[x.key] = x;
      });
      rb.forEach(function (x) {
        kb[x.key] = x;
      });

      /* Track reopenCount & open status as of baseline A so findings reopened before A
         (e.g., carried over unverified in A) are not miscounted as newly reopened in B. */
      var idxA = ba
        ? bs.findIndex(function (b) {
            return b.id === ba.id;
          })
        : -1;
      var upToA: Record<string, boolean> = {};
      if (idxA >= 0) {
        for (var i = 0; i <= idxA; i++) upToA[String(bs[i].id)] = true;
      }
      var reopenAtA: Record<string, number> = {};
      var openAtA: Record<string, boolean> = {};
      rows.forEach(function (r) {
        if (upToA[String(r.batch)]) {
          var rc = Number(r.reopenCount || 0);
          if (rc > (reopenAtA[r.key] || 0)) reopenAtA[r.key] = rc;
        }
        if (ba && r.batch === ba.id && r.lifecycle !== "Fixed") {
          openAtA[r.key] = true;
        }
      });

      function isReopenedInB(x) {
        if (ka[x.key]) return false;
        var cntB = Number(x.reopenCount || 0);
        var cntA = reopenAtA[x.key] || 0;
        if (cntB > cntA) return true;
        if (x.lifecycle === "Reopened" && x.reopenCount == null) {
          return !openAtA[x.key];
        }
        return false;
      }

      var gone = ra.filter(function (x) {
        return !kb[x.key];
      });
      var covers =
        ctx.eng && typeof ctx.eng.covers === "function"
          ? ctx.eng.covers
          : function () {
              return false;
            };
      /* fixed only if B's own scanner re-tested the host (a Nessus re-scan says nothing about a Burp finding) */
      var fixed = gone.filter(function (x) {
          return bb && covers(bb.id, x);
        }),
        untested = gone.filter(function (x) {
          return !bb || !covers(bb.id, x);
        });
      var reopened = rb.filter(function (x) {
          return isReopenedInB(x);
        }),
        added = rb.filter(function (x) {
          return !ka[x.key] && !isReopenedInB(x);
        }),
        pers = rb.filter(function (x) {
          return !!ka[x.key];
        });
      var sa = ra.reduce(function (t, x) {
          return t + (Number(x.cvss) || 0);
        }, 0),
        sb = rb.concat(untested).reduce(function (t, x) {
          return t + (Number(x.cvss) || 0);
        }, 0);
      var pct =
        sa > 0 ? Math.round(((sb - sa) / sa) * 100) : sb > 0 ? 100 : 0;
      var groups: Array<[string, any[], string]> = [
        ["Verified fixed", fixed, "fixed"],
        ["New risk", added, "new"],
        ["Reopened", reopened, "reopened"],
        ["Persistent", pers, "persistent"],
        ["Not re-tested", untested, "unverified"],
      ];
      return {
        untested: untested,
        sa: sa,
        sb: sb,
        pct: pct,
        groups: groups,
      };
    },
    [ctx.data, ctx.eng, bs, ba && ba.id, bb && bb.id],
  );

  var role = ctx.role || (ctx.me && ctx.me.role) || "";
  var canCheckRetests =
    !ctx.readOnly &&
    (role ? role === "Administrator" || role === "Remediation Lead" : true);

  var groups = diff.groups,
    untested = diff.untested,
    sa = diff.sa,
    sb = diff.sb,
    pct = diff.pct;
  var list = (
    groups.find(function (g2) {
      return g2[0] === tb[0];
    }) || groups[1]
  )[1];
  var same = !ba || !bb || ba.id === bb.id;

  useEffect(
    function () {
      if ((same || bs.length < 2) && cp[0]) {
        cp[1](false);
      }
    },
    [same, bs.length],
  );

  var csv = useMemo(
    function () {
      if (!cp[0] || same) return "";
      return toCsv(
        [
          [
            "status",
            "severity",
            "host",
            "port",
            "finding",
            "cvss",
            "cves",
            "first_seen",
          ],
        ].concat(
          [].concat.apply(
            [],
            groups.map(function (g2) {
              return g2[1].map(function (x) {
                return [
                  g2[0],
                  SEV_LABEL[x.sev],
                  x.host,
                  x.port,
                  x.name,
                  x.cvss,
                  (x.cves || []).join(" "),
                  x.firstSeen,
                ];
              });
            }),
          ),
        ),
      );
    },
    [cp[0], same, groups],
  );

  var csvName = useMemo(
    function () {
      if (!ba || !bb) return "vaptlens-retest-verification.csv";
      var saSlug = slug(lab(ba)) || "batch-" + slug(ba.id) || "baseline";
      var sbSlug = slug(lab(bb)) || "batch-" + slug(bb.id) || "retest";
      if (saSlug === sbSlug) {
        saSlug = saSlug + "-" + (slug(ba.id) || "a");
        sbSlug = sbSlug + "-" + (slug(bb.id) || "b");
      }
      return "vaptlens-retest-verification-" + saSlug + "-vs-" + sbSlug + ".csv";
    },
    [ba && ba.id, bb && bb.id, labelsById],
  );

  var idxA = ba
      ? bs.findIndex(function (x) {
          return x.id === ba.id;
        })
      : -1,
    idxB = bb
      ? bs.findIndex(function (x) {
          return x.id === bb.id;
        })
      : -1;
  var isReversed =
    !same &&
    ba &&
    bb &&
    (ba.date && bb.date && ba.date !== bb.date
      ? ba.date > bb.date
      : idxA > idxB);

  var scheduledCard = (
    <V.WidgetCard title="Scheduled Retests (n8n Workflow C)" draggable={false}>
      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 10 }}>
        <V.Button
          size="sm"
          loading={rtBusy[0]}
          restricted={!canCheckRetests}
          restrictedReason={
            ctx.readOnly
              ? RO_REASON
              : "Only Administrators and Remediation Leads can check due retests."
          }
          onClick={function () {
            if (rtBusy[0] || !canCheckRetests) return;
            rtBusy[1](true);
            APPROVALS.checkRetests()
              .then(function (r) {
                rtBusy[1](false);
                rtMsg[1]("Checked scheduled retests: " + r.dueCount + " due.");
                loadRetests();
              })
              .catch(function (e) {
                rtBusy[1](false);
                rtMsg[1]((e && e.message) || "Retest check failed.");
              });
          }}
        >
          Check Due Retests
        </V.Button>
        {rtMsg[0] ? <span className="up-help">{rtMsg[0]}</span> : null}
      </div>
      {retests[0].length ? (
        <div className="stack-tight">
          {retests[0].map(function (rt) {
            return (
              <div key={rt.id} className="diff-item">
                <span className="ssvc ssvc-track">
                  {String(rt.status || "scheduled").toUpperCase()}
                </span>
                <span className="breach-name">{rt.title}</span>
                <span className="vl-mono diff-host">{rt.asset_ref}</span>
                <span className="vl-mono">{String(rt.due_at || "").slice(0, 10)}</span>
              </div>
            );
          })}
        </div>
      ) : (
        <V.EmptyState title="No n8n scheduled retests yet. Approve a finding to schedule a retest." />
      )}
    </V.WidgetCard>
  );
  /* zero or one scan: nothing to compare yet — say what to do instead of showing two identical pickers */
  if (bs.length < 2)
    return (
      <div className="page">
        <PageHead
          title="Re-Test Verification"
          sub="Compare a re-test scan against the original to see what's fixed, still open or new."
        />
        <V.EmptyState
          title={
            bs.length === 0
              ? "Upload a baseline scan to begin"
              : "Upload a re-test scan to compare"
          }
          hint={
            bs.length === 0
              ? "There are no scans in this workspace yet. Upload a baseline scan first, then upload a re-test scan after fixes."
              : "There's one scan in this workspace (" +
                lab(bs[0]) +
                "). After the fixes, scan the same hosts again and upload it here."
          }
          action={
            ctx.readOnly ? null : (
              <V.Button
                variant="primary"
                size="sm"
                icon="upload"
                onClick={function () {
                  ctx.openUpload();
                }}
              >
                {bs.length === 0 ? "Upload baseline scan" : "Upload re-test scan"}
              </V.Button>
            )
          }
        />
        {scheduledCard}
      </div>
    );
  return (
    <div className="page">
      <PageHead
        title="Re-Test Verification"
        sub="Findings match on a fingerprint (CVE or scanner rule + host + port). Something counts as fixed only if the re-test scanned its host; otherwise it's Not re-tested."
      />
      <section className="retest-pick">
        <div className="pick">
          <span className="vl-label">Baseline scan A</span>
          <V.SegmentedControl
            label="Baseline"
            options={bs.map(lab)}
            value={lab(ba)}
            onChange={function (val) {
              var m = bs.find(function (x) {
                return lab(x) === val;
              });
              if (m) A[1](m.id);
            }}
          />
        </div>
        <div className="pick">
          <span className="vl-label">Re-test scan B</span>
          <V.SegmentedControl
            label="Re-test"
            options={bs.map(lab)}
            value={lab(bb)}
            onChange={function (val) {
              var m = bs.find(function (x) {
                return lab(x) === val;
              });
              if (m) B[1](m.id);
            }}
          />
        </div>
      </section>
      {isReversed ? (
        <V.Banner
          tone="warn"
          title="Baseline scan A is newer than re-test scan B"
          action={
            <V.Button
              size="sm"
              onClick={function () {
                if (!ba || !bb) return;
                A[1](bb.id);
                B[1](ba.id);
              }}
            >
              Swap A ↔ B
            </V.Button>
          }
        >
          Comparing backwards in time inverts Verified fixed and New risk. Swap A and B to compare chronologically.
        </V.Banner>
      ) : null}
      {same ? (
        <V.Banner tone="warn" title="Pick two different scans">
          Baseline and re-test are the same batch.
        </V.Banner>
      ) : (
        [
          <section key="s" className="retest-sum">
            <V.RiskDelta
              pct={pct}
              baseline={lab(ba)}
              retest={lab(bb)}
              before={sa.toFixed(1)}
              after={sb.toFixed(1)}
            />
            <div className="diff-row">
              {groups.map(function (g2) {
                return (
                  <V.DiffBadge key={g2[2]} kind={g2[2]} count={g2[1].length} />
                );
              })}
            </div>
          </section>,
          untested.length ? (
            <V.Banner
              key="u"
              tone="warn"
              title={untested.length + " findings weren't re-tested"}
            >
              {"Scan " +
                lab(bb) +
                " didn't cover " +
                uniq(
                  untested.map(function (x) {
                    return x.host;
                  }),
                ).join(", ") +
                ". Re-scan those hosts to verify the fixes."}
            </V.Banner>
          ) : null,
          <V.WidgetCard
            key="t"
            title="Differential results"
            draggable={false}
            actions={
              <V.Button
                size="sm"
                variant="ghost"
                icon="file"
                onClick={function () {
                  cp[1](!cp[0]);
                }}
              >
                {cp[0] ? "Hide CSV" : "Export audit CSV"}
              </V.Button>
            }
          >
            <div className="stack">
              <V.Tabs
                tabs={groups.map(function (g2) {
                  return {
                    label: g2[0],
                    count: g2[1].length,
                  };
                })}
                value={tb[0]}
                onChange={tb[1]}
              />
              {list.length > 300 ? (
                <p className="up-help">
                  {"Showing the 300 highest-CVSS of " +
                    list.length +
                    ". Download the CSV for all of them."}
                </p>
              ) : null}
              {list.length ? (
                <div className="stack-tight">
                  {list
                    .slice()
                    .sort(function (p, q) {
                      return q.cvss - p.cvss;
                    })
                    .slice(0, 300)
                    .map(function (x) {
                      return (
                        <div
                          {...Object.assign(
                            {
                              key: x.id,
                            },
                            openRow(ctx, x.key, "diff-item"),
                          )}
                        >
                          <V.SeverityBadge severity={x.sev} />
                          <span className="breach-name">{x.name}</span>
                          <span className="vl-mono diff-host">
                            {hostLabel(x)}
                          </span>
                          <span className="vl-mono">{cvssTxt(x)}</span>
                        </div>
                      );
                    })}
                </div>
              ) : (
                <V.EmptyState title="Nothing in this group." />
              )}
            </div>
          </V.WidgetCard>,
        ]
      )}
      {scheduledCard}
      <V.Modal
        open={cp[0] && !same}
        title="Audit CSV Export"
        subtitle={
          ba && bb
            ? lab(ba) + " → " + lab(bb)
            : "Differential verification export"
        }
        width="860px"
        onClose={function () {
          cp[1](false);
        }}
      >
        <CsvBox csv={csv} name={csvName} toast={ctx.toast} />
      </V.Modal>
    </div>
  );
}
