import { PageHead } from "@/app/components/PageHead";
import { RO_REASON, count, uniq, nOf } from "@/app/lib/common";
import { saveFile } from "@/app/lib/export";
import { assetsCsv, parseAssetCsv } from "@/app/lib/integrations";
import { hostProfiles, hostProfilesBig, lsRisk, registersOf } from "@/app/views/assets/utils";
import { BigWait, useBigScreen } from "@/app/views/big/Big";
import { assetBand, assetRisk, localDay, unitRisk } from "@/lib/engine";
import { readFileText } from "@/lib/store";
import React, { useRef, useState } from "react";
import * as V from "@/ui";

export function Assets(ctx) {
  /* server mode: per-host counts and the registers from the server (FINDINGS.screen("assets")) */
  var bigA = useBigScreen(ctx, "assets");
  var hp0 = ctx.big ? hostProfilesBig(ctx, bigA.data) : hostProfiles(ctx),
    max = 1000,
    bf = useState("All"),
    hq = useState(""),
    tf = useState("All"),
    ef = useState("All"),
    ain = useRef(null),
    lim = useState(200);
  var busAll = uniq(
    hp0.map(function (x) {
      return x.bu || "Unassigned";
    }),
  ).sort();
  var q = hq[0].trim().toLowerCase();
  var hp = hp0.filter(function (x) {
    if (bf[0] !== "All" && (x.bu || "Unassigned") !== bf[0]) return false;
    if (tf[0] !== "All" && "Tier " + x.tier !== tf[0]) return false;
    if (ef[0] !== "All") {
      var exp = (x.exposure || "").toLowerCase();
      if (ef[0] === "Internet-facing" && exp !== "internet") return false;
      if (ef[0] === "Internal" && exp !== "internal") return false;
      if (ef[0] === "Isolated" && exp !== "isolated") return false;
    }
    if (q) {
      var hay = [
        x.host,
        x.owner,
        x.device,
        x.os,
        x.bu,
        (x.tags || []).join(" "),
      ]
        .join(" ")
        .toLowerCase();
      if (hay.indexOf(q) < 0) return false;
    }
    return true;
  });
  var hasFilter =
    bf[0] !== "All" || tf[0] !== "All" || ef[0] !== "All" || !!q;
  var buStats = busAll
    .map(function (b) {
      var r = hp0.filter(function (x) {
        return (x.bu || "Unassigned") === b;
      });
      var rows = [].concat.apply(
        [],
        r.map(function (x) {
          return x.rows;
        }),
      );
      var big = !!ctx.big;
      var sum = function (f) {
        return r.reduce(function (t, x) {
          return t + f(x);
        }, 0);
      };
      return {
        bu: b,
        hosts: r.length,
        /* UX3: from its hosts' scores, the same way in both modes */
        score: unitRisk(
          r.map(function (x) {
            return x.score;
          }),
        ),
        open: big
          ? sum(function (x) {
              return x.n;
            })
          : rows.length,
        crit: big
          ? sum(function (x) {
              return x.counts.critical || 0;
            })
          : count(rows, function (x) {
              return x.sev === "critical";
            }),
        jewels: count(r, function (x) {
          return x.tier === 1;
        }),
      };
    })
    .sort(function (a, b) {
      return b.score - a.score;
    });
  /* zero-day and end-of-life registers (registersOf; the server's in server mode) */
  /* LAG: the registry shows the 100 entries reaching the most hosts (zero-days first); drawing all of them (3,743 on
     the 36 labs) held the page for half a second */
  var regAll = ctx.big ? (bigA.data ? bigA.data.zeroday.concat(bigA.data.eol) : []) : registersOf(ctx.active),
    regN = ctx.big ? (bigA.data ? (bigA.data.zerodayN || 0) + (bigA.data.eolN || 0) : 0) : regAll.length,
    reg = regAll.slice(0, 100);
  if (ctx.big && !bigA.data && !bigA.error) return <BigWait title="Asset Inventory" />;
  return (
    <div className="page">
      <PageHead
        title="Asset Inventory"
        sub={
          nOf(hp0.length, "host") +
          " ever scanned · " +
          nOf(
            count(hp0, function (x) {
              return x.tier === 1;
            }),
            "crown jewel",
          ) +
          " · asset risk 0–1000 (Severe 850+, High 700+, Medium 500+)."
        }
        actions={[
          <V.SegmentedControl
            key="b"
            label="Business unit"
            options={["All"].concat(busAll)}
            value={bf[0]}
            onChange={function (v) {
              bf[1](v);
              lim[1](200);
            }}
          />,
          <V.DropdownMenu
            key="c"
            label="CMDB"
            icon="database"
            align="right"
            items={[
              {
                label: "Import assets CSV…",
                hint: "owner, BU, tier",
                onSelect: function () {
                  if (ctx.readOnly) {
                    ctx.toast({
                      title: RO_REASON,
                      tone: "info",
                    });
                    return;
                  }
                  if (ain.current) ain.current.click();
                },
              },
              {
                label: "Export assets CSV",
                hint: ".csv",
                onSelect: function () {
                  saveFile(
                    ctx,
                    "vaptlens-assets-" + localDay() + ".csv",
                    assetsCsv(ctx, ctx.big ? bigA.data : null),
                  );
                },
              },
            ]}
          />,
        ]}
      />
      <input
        ref={ain}
        type="file"
        accept=".csv"
        hidden={true}
        onChange={function (e) {
          var f0 = e.target.files[0];
          e.target.value = "";
          if (!f0) return;
          readFileText(f0)
            .then(function (t) {
              if (!String(t || "").trim()) {
                ctx.toast({
                  title: "Empty CSV file",
                  message:
                    "Check that the file has a host column and at least one valid row.",
                  tone: "info",
                });
                return;
              }
              var skip = [],
                got = parseAssetCsv(t, ctx, skip),
                n = Object.assign({}, ctx.assets),
                k = Object.keys(got);
              if (k.length === 0) {
                ctx.toast({
                  title: "No assets found in CSV",
                  message:
                    "Check that the file has a host column and at least one valid row.",
                  tone: "info",
                });
                return;
              }
              k.forEach(function (hh) {
                n[hh] = Object.assign({}, n[hh] || {}, got[hh]);
              });
              ctx.setAssets(n);
              ctx.log(
                "CMDB",
                f0.name +
                  ": " +
                  nOf(k.length, "asset") + " imported (owner, business unit, tier, exposure)",
              );
              ctx.toast({
                title:
                  k.length === 1
                    ? "1 asset imported"
                    : nOf(k.length, "asset") + " imported",
                /* D3: cells it couldn't read are named; the stored value stays */
                message: skip.length
                  ? nOf(skip.length, "cell") +
                    " not recognised, so left as stored: " +
                    skip
                      .slice(0, 8)
                      .map(function (s) {
                        return s.host + " " + s.field + " \u201c" + s.value + "\u201d";
                      })
                      .join(", ") +
                    (skip.length > 8 ? " and " + (skip.length - 8) + " more" : "") +
                    ". Risk, SSVC and attack paths recalculated."
                  : "Risk, SSVC and attack paths recalculated.",
                tone: skip.length ? "info" : undefined,
                sticky: skip.length ? true : undefined,
              });
            })
            .catch(function (er) {
              ctx.toast({
                title: "Couldn't import assets",
                message: er.message,
                tone: "danger",
              });
            });
        }}
      />
      <V.WidgetCard title="Business units" draggable={false}>
        <div className="bu-grid">
          {buStats.map(function (b) {
            return (
              <button
                key={b.bu}
                type="button"
                className={"bu-card" + (bf[0] === b.bu ? " is-on" : "")}
                onClick={function () {
                  bf[1](bf[0] === b.bu ? "All" : b.bu);
                  lim[1](200);
                }}
              >
                <span className="bu-name">{b.bu}</span>
                <span
                  className={"bu-score bu-" + assetBand(b.score).toLowerCase()}
                >
                  {b.score}
                </span>
                <span className="bu-band">{assetBand(b.score)}</span>
                <span className="up-meta">
                  {nOf(b.hosts, "host") +
                    " · " +
                    b.open +
                    " open · " +
                    b.crit +
                    " critical · " +
                    nOf(b.jewels, "crown jewel")}
                </span>
              </button>
            );
          })}
        </div>
      </V.WidgetCard>
      <section className="grid-side">
        <V.WidgetCard
          title={
            hasFilter
              ? "Hosts · " + hp.length + " of " + hp0.length
              : "Hosts"
          }
          draggable={false}
          actions={
            hp.length > lim[0] ? (
              <V.Button
                size="sm"
                onClick={function () {
                  lim[1](lim[0] + 500);
                }}
              >
                {"Showing " + lim[0] + " of " + hp.length + " · show 500 more"}
              </V.Button>
            ) : null
          }
        >
          <div
            className="row-wrap"
            style={{ marginBottom: "var(--space-3)" }}
          >
            <div style={{ flex: "1 1 220px", minWidth: 0 }}>
              <V.SearchInput
                label="Filter hosts"
                placeholder="Search host, owner, device, OS, BU, tags…"
                value={hq[0]}
                onChange={function (v) {
                  hq[1](v);
                  lim[1](200);
                }}
              />
            </div>
            <V.SegmentedControl
              label="Tier"
              options={["All", "Tier 1", "Tier 2", "Tier 3"]}
              value={tf[0]}
              onChange={function (v) {
                tf[1](v);
                lim[1](200);
              }}
            />
            <V.SegmentedControl
              label="Exposure"
              options={["All", "Internet-facing", "Internal", "Isolated"]}
              value={ef[0]}
              onChange={function (v) {
                ef[1](v);
                lim[1](200);
              }}
            />
          </div>
          {hp.length ? (
            <div className="table-bleed scroll-x" style={{ marginTop: 0 }}>
              <div className="asset-list">
                {hp.slice(0, lim[0]).map(function (x) {
                  return (
                    <V.AssetRow
                      key={x.host}
                      host={x.host}
                      device={x.device}
                      os={x.os}
                      eol={x.eol}
                      tier={x.tier}
                      owner={x.owner}
                      counts={x.counts}
                      score={x.score}
                      onClick={function () {
                        ctx.openHost(x.host);
                      }}
                    />
                  );
                })}
              </div>
            </div>
          ) : (
            <V.EmptyState
              title={
                hp0.length
                  ? "No hosts match the current filters."
                  : "No hosts in this workspace yet."
              }
              hint={
                hp0.length
                  ? "Try clearing the search query or changing the BU, Tier, or Exposure filters."
                  : "Upload a scan or import a CMDB assets CSV to populate the inventory."
              }
              action={
                hasFilter ? (
                  <V.Button
                    size="sm"
                    onClick={function () {
                      bf[1]("All");
                      hq[1]("");
                      tf[1]("All");
                      ef[1]("All");
                      lim[1](200);
                    }}
                  >
                    Reset filters
                  </V.Button>
                ) : null
              }
            />
          )}
        </V.WidgetCard>
        <div className="stack">
          <V.WidgetCard title="Host risk leaderboard" draggable={false}>
            {hp.length ? (
              <div className="stack">
                {hp.slice(0, 8).map(function (x) {
                  return (
                    <button
                      key={x.host}
                      type="button"
                      className="meter-btn"
                      onClick={function () {
                        ctx.openHost(x.host);
                      }}
                    >
                      <V.RiskMeter
                        host={x.host}
                        score={x.score}
                        max={max}
                        criticals={x.counts.critical}
                      />
                    </button>
                  );
                })}
              </div>
            ) : (
              <V.EmptyState title="No hosts to rank." />
            )}
          </V.WidgetCard>
          <V.WidgetCard title="Tier mix" draggable={false}>
            <div className="tier-mix">
              {[1, 2, 3].map(function (t) {
                return (
                  <div key={t} className="tier-cell">
                    <V.TierBadge tier={t} />
                    <span className="tier-n">
                      {count(hp, function (x) {
                        return x.tier === t;
                      })}
                    </span>
                  </div>
                );
              })}
            </div>
          </V.WidgetCard>
        </div>
      </section>
      {reg.length ? (
        <V.WidgetCard
          title={"Exposure registry · EOL & Zero-day"}
          draggable={false}
        >
          <V.ExposureRegistry items={reg} />
          {regN > reg.length ? (
            <p className="toc-help">
              {"The " + reg.length + " reaching the most hosts, of " + regN.toLocaleString() + ". Filter the findings by EOL or zero-day for the rest."}
            </p>
          ) : null}
        </V.WidgetCard>
      ) : null}
    </div>
  );
}
