import { myPrefsSeen, slimRows, MAX_SAVE_BYTES, auditParts, govState, isRegressionOf, activeOf, engineEnvOf, govSigOf } from "@/app/appUtils";
import { Assistant } from "@/app/assistant/Assistant";
import { DEFAULT_RULES } from "@/app/automation/utils";
import { ErrorBoundary } from "@/app/components/ErrorBoundary";
import { FindingDrawerHost, findingStore } from "@/app/components/FindingDrawer";
import { InboxHost, inboxStore, useUnreadNotices } from "@/app/components/Inbox";
import { Palette } from "@/app/components/Palette";
import { ShortcutsHelp, singleKeysOn } from "@/app/components/ShortcutsHelp";
import { inboxItems } from "@/app/components/utils";
import { DataDrawerHost, dataStore } from "@/app/data/DataDrawer";
import {
  RO_REASON,
  VIEWS,
  PAGES,
  isRoute,
  fmtTime,
  nOf,
  nowIso,
  store,
  uniq,
} from "@/app/lib/common";
import { addAliasesTo, duplicateOf, foldImportAsync, importPayloadAsync, rulePatchGov, ruleCampaigns, ticketOf, vexCounts, vexPatchGov } from "@/app/importFold";
import { EMPTY_FILTERS, batchLabelMap } from "@/app/lib/filters";
import { vlLabel } from "@/app/lib/integrations";
import { ThemePicker } from "@/app/shell/ThemePicker";
import { signOut } from "@/app/shell/utils";

var signOutFailed = {
  tone: "danger",
  title: "Couldn't sign out",
  message: "The server didn't answer, so you're still signed in. Try again in a moment.",
};
import { sampleNs } from "@/app/assistant/utils";
import { Upload } from "@/app/upload/Upload";
import { MyPasswordModal } from "@/app/users/MyPasswordModal";
import { UsersModal } from "@/app/users/UsersModal";
import { cleanScans, migrateScans } from "@/app/users/utils";
import { Assets } from "@/app/views/assets/Assets";
import { HostDrawer } from "@/app/views/assets/HostDrawer";
import { AttackPaths } from "@/app/views/attack/AttackPaths";
import { Dashboard } from "@/app/views/dashboard/Dashboard";
import { BigDashboard, BigLoading, loadAllRows, useAllRows, useSummary } from "@/app/views/big/Big";
import { NoData } from "@/app/views/dashboard/NoData";
import { Governance } from "@/app/views/governance/Governance";
import { Metrics } from "@/app/views/metrics/Metrics";
import { Network } from "@/app/views/network/Network";
import { Priority } from "@/app/views/priority/Priority";
import { Remediation } from "@/app/views/remediation/Remediation";
import { Report } from "@/app/views/report/Report";
import { Retest } from "@/app/views/retest/Retest";
import { Sla } from "@/app/views/sla/Sla";
import { Account } from "@/app/views/account/Account";
import { Admin } from "@/app/views/admin/Admin";
import { AuditLog } from "@/app/views/audit/AuditLog";
import { Help } from "@/app/views/help/Help";
import { ErrorPage } from "@/app/views/errors/ErrorPage";
import { AUTH, ROLE_HELP } from "@/lib/auth";
import { DEFAULT_LAYOUT, DEFAULT_WIDGETS } from "@/lib/dash";
import { SLA_DAYS } from "@/lib/data";
import {
  AS_OF,
  SLA_DEFAULTS,
  aliasRows,
  applyRules,
  applyVex,
  assetOf,
  buildAttackGraph,
  isStandInHost,
  isLoopbackHost,
  fingerprint,
  coverKey,
  localDay,
  metricsOf,
  runEngine,
  runEngineAsync,
  setAS_OF,
  sourcesOf,
  threatIndex,
} from "@/lib/engine";
import { AUDIT, AUDIT_CAP, FINDINGS, IDB, INTEL, P, WS, api, bigRows } from "@/lib/store";
import { nextTask } from "@/lib/tasks";
import React, { useEffect, useMemo, useRef, useState } from "react";
import ReactDOM from "react-dom";
import * as V from "@/ui";

/* a toast's auto-dismiss timer, kept outside App: a closure made inside App keeps that render's whole scope alive,
   engine results included, until the timer runs (PERF1: one toast per imported date held 15 old results at once) */
/* audit actions the server writes itself from the store diff (server.mjs DECISION_ACTIONS) */
var SERVER_LOGGED = [
  "ACCEPT-REQUEST", "ACCEPT-APPROVE", "ACCEPT-REJECT", "ACCEPT-RENEW", "FP-REQUEST", "FP-APPROVE", "FP-REJECT", "FP-VEX",
  "FP-LIFTED", "REQUEST-WITHDRAWN", "REVOKE", "PATCH", "POLICY", "UNDO", "FALSE-POSITIVE", "TICKET", "SLA-PAUSE",
  "SLA-RESUME", "CVSS", "ACCEPT", "APPROVE", "REJECT",
];
function expireToastLater(id, ms, setToasts, paused, lastUndo) {
  function expire() {
    if (paused.current) {
      setTimeout(expire, 2000);
      return;
    }
    if (lastUndo.current && lastUndo.current.id === id) lastUndo.current = null;
    setToasts(function (x) {
      return x.filter(function (y) {
        return y.id !== id;
      });
    });
  }
  setTimeout(expire, ms);
}

/* SA13: the four header counts are one Tab stop ("Active", always shown); arrow keys, Home and End move between the
   counts that are visible (SCANS hides below 1280) */
function statArrows(e) {
  var k = e.key;
  if (k !== "ArrowRight" && k !== "ArrowLeft" && k !== "Home" && k !== "End") return;
  var all = Array.prototype.slice.call(document.querySelectorAll(".status .st-btn")).filter(function (b) {
    return b.offsetParent !== null;
  });
  var i = all.indexOf(e.currentTarget);
  var j = k === "Home" ? 0 : k === "End" ? all.length - 1 : i + (k === "ArrowRight" ? 1 : -1);
  if (all[j]) {
    e.preventDefault();
    all[j].focus();
  }
}

/* SA4: the phone bar's "More" button and its sheet: every screen and the account */
function PhoneMore(p) {
  var open = useState(false);
  function close() {
    open[1](false);
  }
  return (
    <>
      <button
        type="button"
        className={"rail-item rail-more" + (p.tabs.indexOf(p.route) < 0 ? " is-on" : "")}
        aria-haspopup="dialog"
        aria-expanded={open[0]}
        onClick={function () {
          open[1](true);
        }}
      >
        <V.Icon name="menu" size={16} />
        <span className="rail-label">More</span>
      </button>
      {/* portalled: inside the fixed rail (its own stacking context) the scrim sat under the top strip */}
      {open[0]
        ? ReactDOM.createPortal(
      <V.BottomSheet open={open[0]} title="All screens" onClose={close}>
        <nav className="more-nav" aria-label="All screens">
          {VIEWS.map(function (v) {
            var on = v[0] === p.route;
            return (
              <a
                key={v[0]}
                href={"#" + v[0]}
                className={"more-item" + (on ? " is-on" : "")}
                aria-current={on ? "page" : undefined}
                onClick={function (e) {
                  e.preventDefault();
                  close();
                  p.go(v[0]);
                }}
              >
                <V.Icon name={p.icons[v[0]]} size={16} />
                {v[1]}
              </a>
            );
          })}
          <button
            type="button"
            className="more-item"
            onClick={function () {
              close();
              p.onAccount();
            }}
          >
            <V.Icon name="user" size={16} />
            {"Account: " + p.who + " · theme · sign out"}
          </button>
        </nav>
      </V.BottomSheet>,
            document.body,
          )
        : null}
    </>
  );
}

/* save status from the storage layer; its own state, so "Saving… / Saved" re-renders this chip, not the app and
   every dashboard widget (twice per save before: about 140 ms at 4x CPU, F3/U06) */
function SaveChip(p) {
  var svs = useState({ state: "saved", answered: false });
  useEffect(function () {
    return P.on(function (e) {
      if (e.type === "status")
        svs[1](function (o) {
          return o.state === e.state && o.answered === !!e.answered ? o : { state: e.state, answered: !!e.answered };
        });
    });
  }, []);
  var st = svs[0].state;
  return (
    <span
      className={"st-local is-" + st}
      role="status"
      title={"Signed in as " + p.username + " (" + p.role + "). Data is kept on the VAPTLens server."}
    >
      <span className="led" />
      {st === "offline"
        ? /* the server replied with an error (LB19), or nothing / a proxy replied: it isn't there */
          svs[0].answered
          ? "SERVER ERROR · RETRYING"
          : "SERVER UNREACHABLE · RETRYING"
        : st === "busy"
          ? "SERVER BUSY · RETRYING SOON"
          : st === "saving"
            ? "SAVING…"
            : "SAVED"}
    </span>
  );
}

export function App(props) {
  var boot = props.boot,
    me = props.me;
  var initRoute = (location.hash || "").replace("#", "");
  if (initRoute === "matrix") initRoute = "priority";
  var r = useState(isRoute(initRoute) ? initRoute : "dashboard");
  var route = r[0],
    setRoute = r[1];
  /* scale design stage 5: { head, rows } when this workspace is shown from the server (store.ts); bigTick asks its
     screens to load again (after a decision the server has worked in) */
  var big = P.big;
  var bt = useState(0),
    bigTick = bt[0];
  var bigSum = useSummary({ big: big, bigTick: bigTick });
  var saved0 = useMemo(function () {
    return migrateScans(boot);
  }, []);
  var d = useState(function () {
      return saved0 ? saved0.data : [];
    }),
    raw = d[0],
    setRaw = d[1];
  var b = useState(saved0 ? saved0.batches : []),
    batchesRaw = b[0],
    setBatches = b[1];
  var dm = useState(!!saved0),
    dataDirty = dm[0],
    setDataDirty = dm[1];
  /* scan ids only ever go up (an Undo after a newer import must never collide) */
  var batchIds = useRef({
    seq: Math.max(
      (saved0 && saved0.seq) || 0,
      (saved0 ? saved0.batches : []).reduce(function (m, x) {
        return Math.max(m, x.id);
      }, 0),
    ),
    used: {},
  });
  var batchesNow = useRef(batchesRaw);
  batchesNow.current = batchesRaw;
  /* per-user preferences (filters, saved views, dashboard layout): the server keeps one private copy per user */
  var legacyGone = useRef(false),
    prefsAll = useRef(boot.prefs || {}),
    myPrefs = useMemo(function () {
      var mp0 = (boot.prefs || {})[me.username];
      if (mp0) return mp0;
      /* first sign-in: start from any older settings left in this browser */
      return {
        filters: store("vaptlens.filters." + me.username),
        views: store("vaptlens.views.v1"),
        layout: store("vaptlens.layout.v1"),
      };
    }, []);
  var lay = useState(function () {
      var x = myPrefs.layout;
      return x && x.v === 2 && x.widgets
        ? x
        : {
            v: 2,
            widgets: DEFAULT_WIDGETS,
            layout: DEFAULT_LAYOUT,
          };
    }),
    dash = lay[0],
    setDash = lay[1];
  var role = me.role,
    isAdmin = role === "Administrator";
  var um = useState(false),
    usersOpen = um[0],
    mp = useState(false);
  var th = useState(function () {
      return store("vaptlens-theme") || "auto";
    }),
    theme = th[0],
    setTheme = th[1];
  var au = useState(function () {
      return boot.audit || [];
    }),
    audit = au[0],
    setAudit = au[1];
  var gv = useState(function () {
      return boot.remediation || {};
    }),
    gov = gv[0],
    setGov = gv[1];
  var as = useState(function () {
      return boot.assets || {};
    }),
    assets = as[0],
    setAssets = as[1];
  var assetsNow = useRef(assets);
  assetsNow.current = assets;
  var lb = useState(function () {
      return boot.library || [];
    }),
    library = lb[0],
    setLibrary = lb[1];
  var cp = useState(function () {
      return boot.campaigns || [];
    }),
    campaigns = cp[0],
    setCampaigns = cp[1];
  var rl = useState(function () {
      return boot.rules || DEFAULT_RULES;
    }),
    rules = rl[0],
    setRules = rl[1];
  var gl2 = useState(function () {
      return boot.goals || [];
    }),
    goals = gl2[0],
    setGoals = gl2[1];
  var asst = useState(null),
    assistant = asst[0],
    setAssistant = asst[1],
    pal = useState(false);
  var vx = useState(function () {
      return boot.vex || [];
    }),
    vexList = vx[0],
    setVexList = vx[1];
  /* governance policy: max exception length per severity, separation of duties, two-person approval, framework preset */
  var pl = useState(function () {
      return Object.assign(
        {
          maxDays: {
            critical: 30,
            high: 90,
            medium: 180,
            low: 365,
            info: 365,
          },
          sod: true,
          twoPerson: false,
          framework: null,
          currency: "USD",
          assetValue: {
            1: 5000000,
            2: 1000000,
            3: 150000,
          },
        },
        boot.policy || {},
      );
    }),
    policy = pl[0],
    setPolicy = pl[1];
  useEffect(
    function () {
      P.save("policy", policy);
    },
    [policy],
  );
  var al = useState(function () {
      return boot.aliases || {};
    }),
    aliases = al[0],
    setAliases = al[1];
  var aliasesNow = useRef(aliases);
  aliasesNow.current = aliases;
  var en = useState(function () {
      return boot.engagement || null;
    }),
    engagement = en[0],
    setEngagement = en[1];
  var rpt = useState(function () {
      if (boot.report) return boot.report;
      try {
        return JSON.parse(localStorage.getItem("vaptlens.report.v1") || "{}");
      } catch (e) {
        return {};
      }
    }),
    report = rpt[0],
    setReport = rpt[1];
  /* SLA windows are workspace policy (stored in the admin-only policy store, so everyone measures against the same
     numbers); older per-browser settings are picked up once */
  var sl = useState(function () {
      return Object.assign(
        {},
        SLA_DEFAULTS,
        (boot.policy && boot.policy.sla) || store("vaptlens.sla.v1") || {},
      );
    }),
    sla = sl[0],
    setSla = sl[1];
  var stt = useState(function () {
      return (
        (boot.policy && boot.policy.slaTier) ||
        store("vaptlens.slaTier.v1") || {
          1: {
            critical: 7,
            high: 15,
          },
        }
      );
    }),
    slaTier = stt[0],
    setSlaTier = stt[1];
  function slaFor(sev, tier) {
    var o = slaTier[tier] || {};
    return o[sev] || sla[sev];
  }
  var it = useState({}),
    intel: any = it[0],
    setIntel = it[1];
  var ts = useState([]),
    toasts = ts[0],
    setToasts = ts[1];
  var hd = useState(null),
    hostDrawer = hd[0],
    setHostDrawer = hd[1];
  var setFindingOpen = findingStore.set,
    kh = useState(false),
    qu = useState("Active"),
    seen = useState(function () {
      var x = myPrefsSeen(boot, me);
      return typeof x === "string"
        ? {
            Mentions: x,
            Mine: x,
          }
        : x || {};
    });
  var hostRef = useRef(null);
  hostRef.current = hostDrawer;
  var up = useState(false),
    uploadOpen = up[0],
    setUploadOpen = up[1];
  var st = useState(false),
    settingsOpen = st[0],
    setSettingsOpen = st[1];
  var setDataOpen = dataStore.set; /* the Data drawer's open state lives in its host (DataDrawerHost) */
  /* filters survive a reload (this browser, this user); they're a convenience, never shared */
  var fl = useState(function () {
      var x = myPrefs.filters;
      return x ? Object.assign({}, EMPTY_FILTERS, x) : EMPTY_FILTERS;
    }),
    filters = fl[0],
    setFilters = fl[1];
  var readOnly = role === "Security Auditor";
  P.readOnly = readOnly;
  P.isAdmin = role === "Administrator";
  var auditChain = useRef(Promise.resolve());
  /* a read-only role sees many disabled controls: give each one its reason (tooltip + accessible description)
     instead of a silent grey button (N-19, WCAG 3.3.2). ponytail: one observer for the whole page rather
     than a reason prop on ~50 controls; scoped to the Auditor and batched per frame */
  useEffect(
    function () {
      if (!readOnly) return;
      var why = "Read-only: the Security Auditor role can view and export, not change.";
      var queued = 0;
      function mark() {
        queued = 0;
        document
          .querySelectorAll(
            "button:disabled:not([title]), input:disabled:not([title]), select:disabled:not([title]), textarea:disabled:not([title]), button[aria-disabled=true]:not([title])",
          )
          .forEach(function (el) {
            el.setAttribute("title", why);
          });
      }
      var mo = new MutationObserver(function () {
        if (!queued) queued = requestAnimationFrame(mark);
      });
      mo.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "aria-disabled"] });
      mark();
      return function () {
        mo.disconnect();
        if (queued) cancelAnimationFrame(queued);
      };
    },
    [readOnly],
  );
  /* the open finding is a module store (FindingDrawerHost): clear it when App goes (sign-out, workspace reload) */
  useEffect(function () {
    return function () {
      findingStore.set(null);
    };
  }, []);
  useEffect(function () {
    IDB.get("intel").then(function (x) {
      if (x) setIntel(x);
    });
  }, []);
  /* print in the light theme whatever is on screen (BUG-P09-04) */
  useEffect(function () {
    var was = null;
    function before() {
      was = document.documentElement.getAttribute("data-vt");
      document.documentElement.setAttribute("data-vt", "light");
    }
    function after() {
      if (was == null) document.documentElement.removeAttribute("data-vt");
      else document.documentElement.setAttribute("data-vt", was);
    }
    addEventListener("beforeprint", before);
    addEventListener("afterprint", after);
    return function () {
      removeEventListener("beforeprint", before);
      removeEventListener("afterprint", after);
    };
  }, []);
  useEffect(
    function () {
      if (theme === "auto") document.documentElement.removeAttribute("data-vt");
      else document.documentElement.setAttribute("data-vt", theme);
      store("vaptlens-theme", theme);
      /* browser chrome (mobile address bar, PWA title bar) follows the chosen theme's canvas */
      var canvas = getComputedStyle(document.documentElement)
        .getPropertyValue("--canvas")
        .trim();
      if (canvas)
        [].forEach.call(
          document.querySelectorAll('meta[name="theme-color"]'),
          function (m) {
            if (!m.hasAttribute("data-default"))
              m.setAttribute("data-default", m.getAttribute("content") || "");
            m.setAttribute(
              "content",
              theme === "auto" ? m.getAttribute("data-default") : canvas,
            );
          },
        );
    },
    [theme],
  );
  useEffect(function () {
    var lg = boot.login || {};
    if (lg.wsFallback)
      toast({
        title: "Opened " + lg.wsFallback.to + " instead of " + lg.wsFallback.from,
        message:
          lg.wsFallback.status === 403
            ? "You no longer have access to " + lg.wsFallback.from + ". Ask an administrator if you need it."
            : lg.wsFallback.from + " no longer exists (it was deleted or renamed).",
        tone: "danger",
        keep: true,
      });
    if (lg.hadFails)
      toast({
        title: lg.hadFails + " failed sign-in attempt(s) on your account",
        message:
          "Since your last sign-in" +
          (lg.prevLogin ? " (" + fmtTime(lg.prevLogin) + ")" : "") +
          ".",
        tone: "danger",
        keep: true,
      });
    /* idle sign-out: the server ends idle sessions; activity pings it at most once a minute so reading
       without saving doesn't count as idle, and the screen locks here once the limit passes */
    var lastAct = Date.now(),
      lastPing = Date.now(),
      warnId = null;
    /* every tab shares one session cookie, so activity in any tab keeps all of them signed in (BUG-P03-10) */
    var bc = typeof BroadcastChannel === "function" ? new BroadcastChannel("vl-activity") : null;
    function seen(n) {
      lastAct = n;
      if (warnId != null) {
        dropToast(warnId);
        warnId = null;
      }
    }
    if (bc)
      bc.onmessage = function (e) {
        if (e.data && typeof e.data.at === "number") seen(Math.max(lastAct, e.data.at));
      };
    function act() {
      var n = Date.now();
      seen(n);
      if (n - lastPing > 60000) {
        lastPing = n;
        if (bc) bc.postMessage({ at: n });
        /* a session killed elsewhere (deleted user, password change, admin sign-out) answers 200 with no user:
           leave now instead of showing data until the next data call (BUG-P03-01) */
        api("/api/auth/state").then(
          function (r) {
            if (r && !r.user) P.authLost(r.signedOut || "");
          },
          function () {},
        );
      }
    }
    ["mousedown", "keydown", "touchstart", "scroll"].forEach(function (ev) {
      window.addEventListener(ev, act, {
        passive: true,
      });
    });
    var t = setInterval(function () {
      var left = AUTH.idleMinutes * 60000 - (Date.now() - lastAct);
      if (left <= 0)
        signOut("Signed out after " + AUTH.idleMinutes + " minutes idle.", true);
      /* a warning with a way to stay, two minutes before (WCAG 2.2.1, BUG-P03-11) */ else if (
        left <= 120000 &&
        warnId == null
      )
        warnId = toast({
          title: "You'll be signed out in about " + Math.max(1, Math.round(left / 60000)) + " minute(s)",
          message: "No activity for a while. Unsaved typing in an open form is lost when that happens.",
          tone: "info",
          sticky: true,
          action: {
            label: "Stay signed in",
            onClick: function () {
              lastPing = 0;
              act();
            },
          },
        });
    }, 15000);
    return function () {
      clearInterval(t);
      if (bc) bc.close();
      ["mousedown", "keydown", "touchstart", "scroll"].forEach(function (ev) {
        window.removeEventListener(ev, act);
      });
    };
  }, []);
  /* error toasts don't follow you to another view (they stay put until dismissed otherwise) */
  useEffect(
    function () {
      /* sign-in notices (failed attempts, workspace swapped) are about the account, not the view: they stay
         (this also runs on mount, which used to wipe them before anyone saw them, BUG-P03-12) */
      setToasts(function (x) {
        return x.some(function (y) {
          return y.tone === "danger" && !y.keep;
        })
          ? x.filter(function (y) {
              return y.tone !== "danger" || y.keep;
            })
          : x;
      });
    },
    [route],
  );
  /* show "Ask" whenever claude.ai or the VAPTLens server assistant is available */
  var ak = useState(false),
    askOk = ak[0];
  useEffect(function () {
    sampleNs().then(
      function (s) {
        ak[1](!!s);
      },
      function () {},
    );
  }, []);
  /* conflicts and refusals from the storage layer (the save status is SaveChip's own, so a save doesn't
     re-render the app) */
  var cf = useState([]),
    conflicts = cf[0],
    rf = useState([]),
    refusals = rf[0];
  /* pick up other people's saves while this tab is open (D1) */
  useEffect(function () {
    function tick() {
      if (document.visibilityState === "visible") P.poll();
    }
    var t = setInterval(tick, 15000);
    addEventListener("focus", tick);
    return function () {
      clearInterval(t);
      removeEventListener("focus", tick);
    };
  }, []);
  useEffect(function () {
    return P.on(function (e) {
      if (e.type === "conflict")
        cf[1](function (x) {
          return x.indexOf(e.store) >= 0 ? x : x.concat([e.store]);
        });
      else if (e.type === "refused")
        rf[1](function (x) {
          return x.concat([{ store: e.store, message: e.message }]);
        });
      else if (e.type === "merged") {
        /* someone else saved: show their change merged with ours (D1) */
        var v = e.data;
        if (e.store === "remediation") setGov(v || {});
        else if (e.store === "assets") setAssets(v || {});
        else if (e.store === "library") setLibrary(v || []);
        else if (e.store === "campaigns") setCampaigns(v || []);
        else if (e.store === "rules") setRules(v || DEFAULT_RULES);
        else if (e.store === "goals") setGoals(v || []);
        else if (e.store === "vex") setVexList(v || []);
        else if (e.store === "aliases") setAliases(v || {});
        else if (e.store === "engagement") setEngagement(v || null);
        else if (e.store === "report") setReport(v || {});
        else if (e.store === "policy")
          setPolicy(function (cur) {
            return Object.assign({}, cur, v || {});
          });
        else if (e.store === "scans") {
          v = cleanScans(v);
          var ok = v && v.v === 2 && Array.isArray(v.batches);
          setRaw(ok ? v.data || [] : []);
          setBatches(ok ? v.batches : []);
          setDataDirty(!!ok);
          if (ok)
            batchIds.current.seq = Math.max(
              batchIds.current.seq,
              v.seq || 0,
              v.batches.reduce(function (m, x) {
                return Math.max(m, x.id);
              }, 0),
            );
        }
        if (e.conflicts)
          toast({
            title: "Saved alongside " + (e.by || "another user") + "'s changes",
            message:
              e.conflicts +
              (e.conflicts === 1 ? " value was" : " values were") +
              " changed by both of you; yours were kept. Everything else from both of you is saved.",
            tone: "info",
          });
      }
    });
  }, []);
  var auditTotal = useRef(boot.auditTotal || (boot.audit || []).length),
    auditWaiting = useRef(0);
  /* closing the tab while edits are still waiting for the server (offline, retrying) would lose them */
  useEffect(function () {
    function warn(e) {
      if (!P.hasUnsaved() && !auditWaiting.current) return;
      e.preventDefault();
      e.returnValue = "";
    }
    addEventListener("beforeunload", warn);
    return function () {
      removeEventListener("beforeunload", warn);
    };
  }, []);
  /* vex before remediation: a VEX false positive is accepted only once its statement is stored */
  useEffect(
    function () {
      P.save("vex", vexList);
    },
    [vexList],
  );
  useEffect(
    function () {
      P.save("remediation", gov);
    },
    [gov],
  );
  useEffect(
    function () {
      P.save("assets", assets);
    },
    [assets],
  );
  useEffect(
    function () {
      P.save("library", library);
    },
    [library],
  );
  useEffect(
    function () {
      P.save("campaigns", campaigns);
    },
    [campaigns],
  );
  useEffect(
    function () {
      P.save("rules", rules);
    },
    [rules],
  );
  useEffect(
    function () {
      P.save("goals", goals);
    },
    [goals],
  );
  useEffect(
    function () {
      P.save("aliases", aliases);
    },
    [aliases],
  );
  useEffect(function () {
    function k(e) {
      if ((e.metaKey || e.ctrlKey) && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        pal[1](function (x) {
          return !x;
        });
      }
    }
    window.addEventListener("keydown", k);
    return function () {
      window.removeEventListener("keydown", k);
    };
  }, []);
  var engSaveRef = useRef<Promise<any>>(Promise.resolve(true));
  useEffect(
    function () {
      if (engagement) engSaveRef.current = P.save("engagement", engagement);
    },
    [engagement],
  );
  useEffect(
    function () {
      var cancelled = false;
      var target = report;
      Promise.resolve(engSaveRef.current)
        .catch(function () {})
        .then(function () {
          if (!cancelled) P.save("report", target);
        });
      return function () {
        cancelled = true;
      };
    },
    [report],
  );
  useEffect(
    function () {
      setPolicy(function (p0) {
        if (
          JSON.stringify(p0.sla) === JSON.stringify(sla) &&
          JSON.stringify(p0.slaTier) === JSON.stringify(slaTier)
        )
          return p0;
        return Object.assign({}, p0, { sla: sla, slaTier: slaTier });
      });
    },
    [sla, slaTier],
  );
  useEffect(function () {
    if (boot.rekeyed)
      log(
        "MIGRATE",
        nOf(boot.rekeyed, "finding") + " re-keyed to v2 fingerprints; governance carried over",
      );
    var rn = null;
    try {
      rn = sessionStorage.getItem("vaptlens.restoreNote");
      sessionStorage.removeItem("vaptlens.restoreNote");
    } catch (e) {}
    if (rn) toast({ title: "Backup restored", message: rn, tone: "info" });
    var inote = null;
    try {
      inote = JSON.parse(sessionStorage.getItem("vaptlens.importNote") || "null");
      sessionStorage.removeItem("vaptlens.importNote");
    } catch (e) {}
    if (inote) toast(inote);
    if (saved0 && saved0.dropped)
      toast({
        title: saved0.dropped + " broken scan " + (saved0.dropped === 1 ? "entry was" : "entries were") + " skipped",
        message: "They were empty, so nothing was lost. The next save removes them.",
        tone: "info",
      });
  }, []);
  var vw = useState(function () {
      return myPrefs.views || [];
    }),
    views = vw[0],
    setViews = vw[1];
  var cols = useState(function () {
      return myPrefs.cols || ["risk", "slaLeft", "team"];
    }),
    sortP = useState(function () {
      return myPrefs.sort || null;
    });
  var prefsNow = useRef(null);
  prefsNow.current = {
    filters: filters,
    views: views,
    layout: dash,
    inboxSeenAt: seen[0],
    cols: cols[0],
    sort: sortP[0],
  };
  useEffect(savePrefs, [filters, views, dash, seen[0], cols[0], sortP[0]]);
  function savePrefs() {
      /* the whole entry is replaced, so a "colW" left by the removed column resize (B5, 31 Dec) goes with the next save */
      var mine0 = Object.assign({}, prefsNow.current);
      /* merge into what's stored now (another tab may have saved another user's prefs);
         update() does the read inside the save chain so two tabs can't both merge from a stale copy */
      P.update("prefs", function (cur) {
        var all = Object.assign({}, cur || {});
        all[me.username] = mine0;
        prefsAll.current = all;
        return all;
      }).then(function (ok) {
        if (ok && !legacyGone.current) {
          legacyGone.current = true;
          try {
            localStorage.removeItem("vaptlens.filters." + me.username);
          } catch (e) {}
        }
      });
  }
  useEffect(
    function () {
      if (!dataDirty) {
        P.save("scans", null);
        return;
      }
      var slim = slimRows(raw);
      P.save("scans", {
        v: 2,
        keyV: 2,
        seq: batchIds.current.seq,
        batches: batchesRaw,
        data: slim,
      });
    },
    [raw, batchesRaw, dataDirty],
  );
  /* ===== routing: every view, host and finding has its own history entry, so Back/Forward and deep links work =====
     #dashboard … #report · #host-<ip> · #f-<finding label> (only plain anchor characters, as artifact links allow) */
  var routeRef = useRef(route),
    hostsRef = useRef<string[]>([]);
  routeRef.current = route;
  function closeModals() {
    setUploadOpen(false);
    pal[1](false);
    kh[1](false);
    setAssistant(null);
    um[1](false);
    mp[1](false);
    setSettingsOpen(false);
  }
  function applyHash(initial, st) {
    var x = location.hash.replace("#", "");
    if (x === "matrix") x = "priority";
    if (isRoute(x)) {
      setRoute(x);
      setHostDrawer(null);
      setFindingOpen(null);
      setDataOpen(false);
      closeModals();
      return;
    }
    if (x.indexOf("host-") === 0) {
      var hx = x.slice(5);
      try {
        hx = decodeURIComponent(hx);
      } catch (e) {}
      /* links carry a token, not the IP, so addresses stay out of the URL bar and history (C-NEO-05);
         old links with the raw host still open */
      if (/^vl-/.test(hx)) {
        var tok = hx;
        hx =
          (hostsRef.current || []).find(function (h) {
            return vlLabel("host:" + h) === tok;
          }) || null;
        if (!hx) return;
      }
      if (initial) setRoute("assets");
      setHostDrawer(hx);
      setFindingOpen(null);
      closeModals();
      return;
    }
    /* a finding drawer sits on top of the host drawer it was opened from, and only that one */
    if (x.indexOf("f-") === 0) {
      setFindingOpen({
        label: x.slice(2),
      });
      setHostDrawer(st && st.host ? st.host : null);
      closeModals();
      return;
    }
    /* Back to the entry URL (no hash): that page was the dashboard */
    if (!x && !initial) {
      setRoute("dashboard");
      setHostDrawer(null);
      setFindingOpen(null);
      return;
    }
    if (x) {
      /* U08: a page that says so, with the address left as typed (was a toast over the previous page, BUG-P01-04) */
      setRoute("notfound");
      setHostDrawer(null);
      setFindingOpen(null);
      closeModals();
    }
  }
  function pushNav(hash, extra?) {
    if (location.hash === "#" + hash) return;
    try {
      history.pushState(
        Object.assign(
          {
            vl: 1,
          },
          extra || {},
        ),
        "",
        "#" + hash,
      );
    } catch (e) {
      location.hash = hash;
    }
  }
  /* close an overlay we opened: step back through history if we pushed it, otherwise just clean the URL */
  function popOverlay(prefix) {
    try {
      history.replaceState(null, "", "#" + routeRef.current);
    } catch (e) {
      location.hash = routeRef.current;
    }
  }
  useEffect(function () {
    applyHash(true, history.state);
    function onPop(e) {
      applyHash(false, (e && e.state) || history.state);
    }
    window.addEventListener("popstate", onPop);
    window.addEventListener("hashchange", onPop);
    return function () {
      window.removeEventListener("popstate", onPop);
      window.removeEventListener("hashchange", onPop);
    };
  }, []);
  useEffect(function () {
    function onKey(e) {
      var tg = e.target && e.target.tagName;
      if (
        tg === "INPUT" ||
        tg === "TEXTAREA" ||
        tg === "SELECT" ||
        e.target.isContentEditable ||
        e.metaKey ||
        e.ctrlKey ||
        e.altKey ||
        !singleKeysOn()
      )
        return;
      /* nothing fires behind an open dialog, drawer or menu */
      if (
        document.querySelector(
          '[aria-modal="true"], .vl-menu, .vl-ms-menu, .settings-pop',
        )
      )
        return;
      if (e.key === "?") {
        e.preventDefault();
        kh[1](true);
        return;
      }
      if (e.key === "/") {
        e.preventDefault();
        focusSearch();
        return;
      }
      var n = parseInt(e.key, 10);
      if (n === 0) n = 10;
      if (n >= 1 && n <= VIEWS.length) {
        go(VIEWS[n - 1][0]);
      }
    }
    window.addEventListener("keydown", onKey);
    return function () {
      window.removeEventListener("keydown", onKey);
    };
  }, []);
  useEffect(
    function () {
      if (!settingsOpen) return;
      function k(e) {
        var b0: any = document.querySelector(".rail-role");
        if (e.key === "Escape") {
          setSettingsOpen(false);
          if (b0) b0.focus();
        }
        /* Tab past either end of the popover closes it and goes back to its trigger (it isn't modal) */
        if (e.key === "Tab") {
          var all = Array.prototype.slice.call(
            document.querySelectorAll(".settings-pop button:not([disabled]), .settings-pop [href], .settings-pop input, .settings-pop select"),
          );
          var edge = e.shiftKey ? all[0] : all[all.length - 1];
          if (edge && document.activeElement === edge) {
            e.preventDefault();
            setSettingsOpen(false);
            if (b0) b0.focus();
          }
        }
      }
      function down(e) {
        if (
          !e.target.closest(".settings-pop") &&
          !e.target.closest(".rail-role")
        )
          setSettingsOpen(false);
      }
      /* the popover is portalled to <body>, so Tab from the trigger never reaches it: focus moves in on open, and it
         closes when focus leaves it (U03) */
      function out(e) {
        var to = e.target;
        if (to && to.closest && !to.closest(".settings-pop") && !to.closest(".rail-role")) setSettingsOpen(false);
      }
      var t0 = setTimeout(function () {
        var f: any = document.querySelector(
          ".settings-pop button:not([disabled]), .settings-pop [href], .settings-pop input, .settings-pop select",
        );
        if (f) f.focus();
      }, 0);
      document.addEventListener("keydown", k);
      document.addEventListener("mousedown", down, true);
      document.addEventListener("focusin", out);
      return function () {
        clearTimeout(t0);
        document.removeEventListener("keydown", k);
        document.removeEventListener("mousedown", down, true);
        document.removeEventListener("focusin", out);
      };
    },
    [settingsOpen],
  );
  /* the account popover lives in <body> (the blurred rail would trap a fixed child); anchor it to the trigger */
  function popPos() {
    var b0 = document.querySelector(".rail-role");
    if (!b0) return {};
    var r0 = b0.getBoundingClientRect();
    if (window.innerWidth <= 1023)
      return {
        top: Math.round(r0.bottom + 8) + "px",
        left: "16px",
        right: "16px",
      };
    return {
      left: Math.round(r0.left) + "px",
      bottom: Math.round(window.innerHeight - r0.top + 8) + "px",
    };
  }
  /* each view has its own tab title; keyboard focus moves to the new heading */
  var firstRoute = useRef(true);
  useEffect(
    function () {
      var v = VIEWS.concat(PAGES).find(function (x) {
        return x[0] === route;
      });
      document.title = (v ? v[1] + " · " : route === "notfound" ? "No such page · " : "") + "VAPTLens Agent";
      if (firstRoute.current) {
        firstRoute.current = false;
        return;
      }
      setTimeout(function () {
        var hh: any = document.querySelector(".main .page-title");
        if (hh && !document.querySelector('[aria-modal="true"]'))
          hh.focus({
            preventScroll: true,
          });
      }, 60);
    },
    [route],
  );
  /* one sign-out for the account menu and the Account page */
  function signOutNow() {
    log("LOGOUT", me.username + " signed out");
    setTimeout(function () {
      signOut("Signed out.").then(function (ok) {
        if (!ok) toast(signOutFailed);
      });
    }, 150);
  }
  function go(id) {
    setRoute(id);
    setHostDrawer(null);
    setFindingOpen(null);
    setDataOpen(false);
    pushNav(id);
    window.scrollTo(0, 0);
  }
  function focusSearch() {
    function f0() {
      var el: any = document.querySelector(
        ".slicer input[type=search], .slicer .vl-input input, input[aria-label^='Search']",
      );
      if (el) {
        el.focus();
        el.select && el.select();
        return true;
      }
      return false;
    }
    if (!f0()) {
      go("dashboard");
      setTimeout(f0, 120);
    }
  }
  /* jump to the findings table (after a KPI or counter sets a filter) */
  function showFindings(q?) {
    qu[1](typeof q === "string" ? q : "Active");
    if (routeRef.current !== "dashboard") go("dashboard");
    else {
      if (findingStore.get()) {
        setFindingOpen(null);
        popOverlay("f-");
      }
      if (hostDrawer) {
        setHostDrawer(null);
        popOverlay("host-");
      }
    }
    setTimeout(function () {
      var el = document.getElementById("findings-top");
      if (el) {
        el.scrollIntoView({
          behavior: "smooth",
          block: "start",
        });
        el.focus({
          preventScroll: true,
        });
      }
    }, 150);
  }
  /* row: the table's own occurrence (SA10: a table filtered to an older scan opens that copy, not the latest) */
  function openFinding(key, row?, list?) {
    if (!key) {
      setFindingOpen(null);
      popOverlay("f-");
      return;
    }
    /* list: the rows of the table it was opened from, in its order (the drawer's previous / next) */
    setFindingOpen({
      key: key,
      row: row,
      list: list && list.length > 1 ? list : undefined,
    });
    pushNav("f-" + vlLabel(key), {
      host: hostRef.current,
    });
  }

  /* a finding marked remediated regresses when a scan imported AFTER the mark (or dated after it) still finds it */
  function isRegression(g0, fi) {
    return isRegressionOf(g0, fi, batchesRaw);
  }
  /* governance state helpers (accepted risk expires; an acceptance without an end date counts as expired) */
  function stateOf(key) {
    return govState(gov, key);
  }
  /* measure to today's local date. Set during render (not in an effect) so the engine never runs with a stale
     "today"; a timer re-renders after midnight so an open tab rolls over. Future-dated scans never move it. */
  var tdy = useState(localDay()),
    today0 = tdy[0];
  useEffect(
    function () {
      var t = setInterval(function () {
        if (localDay() !== tdy[0]) tdy[1](localDay());
      }, 60000);
      return function () {
        clearInterval(t);
      };
    },
    [today0],
  );
  if (AS_OF !== today0) setAS_OF(today0);
  for (var sk in sla) SLA_DAYS[sk] = sla[sk];
  /* only the governance fields that change scoring re-run the engine (notes, tags and owners don't) */
  var govSig = govSigOf(gov);
  /* PERF4: an import works out the engine it will show (primeEngine) while it saves; used only when every input is the
     one it was worked out from, else the engine runs here as always */
  var primed = useRef<any>(null);
  var eng = useMemo(
    function () {
      var pr = primed.current;
      if (
        pr &&
        pr.raw === raw &&
        pr.batches === batchesRaw &&
        pr.intel === intel &&
        pr.assets === assets &&
        pr.sla === sla &&
        pr.slaTier === slaTier &&
        pr.govSig === govSig &&
        pr.today === today0 &&
        pr.asOf === AS_OF &&
        pr.slaDays === JSON.stringify(SLA_DAYS) &&
        /* P.evKeys is changed in place (evidence added, moved with a finding): its keys, not the object */
        pr.evSig === evSigOf()
      )
        return pr.eng;
      return runEngine(raw, batchesRaw, engineEnvOf(gov, { intel: intel, assets: assets, sla: sla, slaFor: slaFor, evKeys: P.evKeys }));
    },
    [raw, batchesRaw, intel, assets, sla, slaTier, govSig, today0],
  );
  useEffect(
    function () {
      primed.current = null;
    },
    [eng],
  );
  function evSigOf() {
    return Object.keys(P.evKeys || {})
      .sort()
      .join("\n");
  }
  /* the engine the page will show once an import is saved (its rows, scans, decisions and assets; the rest as now), in
     slices so the page stays free; null when something it read changed meanwhile */
  function primeEngine(st0, S) {
    if (S.raw === st0.raw && S.batches === st0.batches) return Promise.resolve(null);
    var g = S.gov !== st0.gov ? S.gov : gov,
      a = S.assets !== st0.assets ? S.assets : assets,
      asOf = AS_OF,
      slaDays = JSON.stringify(SLA_DAYS),
      evSig = evSigOf(),
      at = { intel: intel, sla: sla, slaTier: slaTier, today: today0 };
    return runEngineAsync(S.raw, S.batches, engineEnvOf(g, { intel: intel, assets: a, sla: sla, slaFor: slaFor, evKeys: P.evKeys }))
      .then(function (e) {
        if (AS_OF !== asOf || JSON.stringify(SLA_DAYS) !== slaDays || evSigOf() !== evSig) return null;
        /* the open list and the attack graph the render builds from it next, in a task of their own */
        return new Promise(function (ok) {
          nextTask(ok);
        }).then(function () {
          var act = activeOf(e.data, e.latest, g, e.findings, S.batches);
          return Object.assign(at, {
            eng: e,
            raw: S.raw,
            batches: S.batches,
            assets: a,
            gov: g,
            govSig: govSigOf(g),
            asOf: asOf,
            evSig: evSig,
            slaDays: slaDays,
            active: act,
            attack: buildAttackGraph(act, a),
          });
        });
      })
      .catch(function () {
        /* anything went wrong: the render works it out as always */
        return null;
      });
  }
  /* risk scoring reads intel.epss / intel.kev; fill them from the server's live lookups (FIRST EPSS, synced CISA KEV)
     for every CVE in the findings, so the score agrees with the Threat intelligence panel. In memory only. */
  var intelAsked = useRef<any>({}),
    intelWarned = useRef(false),
    ir = useState(0),
    intelRetry = ir[0],
    setIntelRetry = ir[1];
  /* the server's feed status, for the top-bar INTEL label (the browser's own intel store is usually empty now) */
  var si = useState<any>(null),
    srvIntel = si[0];
  useEffect(function () {
    INTEL.status()
      .then(function (st: any) {
        var f = (st && (st.feeds || st)) || {};
        si[1]({
          kev: (f.kev && f.kev.count) || 0,
          kevAt: f.kev && f.kev.updated_at,
          kevVer: f.kev && f.kev.version,
          epssAt: f.epss && f.epss.updated_at,
        });
      })
      .catch(function () {});
  }, []);
  useEffect(
    function () {
      var want: string[] = [];
      raw.forEach(function (r) {
        (r.cves || []).forEach(function (c) {
          c = String(c).toUpperCase();
          if (!intelAsked.current[c] && !(intel.epss && intel.epss[c] && intel.nvd && intel.nvd[c])) {
            intelAsked.current[c] = 1;
            want.push(c);
          }
        });
      });
      /* two requests in flight, each lane at most one per 2.1 s: the server allows 60 lookups a minute per user, and
         a big import (16,000 CVEs) sent 80 at once, so 58 were refused and their CVEs had no intel
         ponytail: 16,000 CVEs take a few minutes; a reload restarts the queue (answers are cached on the server) */
      var lanes: Promise<any>[] = [Promise.resolve(), Promise.resolve()];
      /* PERF3: answers are applied together, when every request is back or at most every 8 s: each update re-runs the
         engine, and a big workspace got one run per 200 CVEs while it opened */
      var buf = {},
        flushT: any = null;
      function flush() {
        clearTimeout(flushT);
        flushT = null;
        var res = buf;
        buf = {};
        if (Object.keys(res).length) applyIntel(res);
      }
      for (var i = 0, n = 0; i < want.length; i += 200, n++) {
        lanes[n % 2] = lanes[n % 2].then(
          (function (part, gap) {
            return function () {
              return new Promise(function (ok) {
                setTimeout(ok, gap);
              }).then(function () {
                return askIntel(part);
              });
            };
          })(want.slice(i, i + 200), n < 2 ? 0 : 2100),
        );
      }
      if (want.length) Promise.all(lanes).then(flush);
      function askIntel(part) {
        return INTEL.lookup(part)
          .then(function (res) {
            Object.assign(buf, res);
            if (!flushT) flushT = setTimeout(flush, 8000);
          })
          .catch(
            (function (cves) {
              /* a failed lookup is asked again in a minute, and the user is told once (BUG-P06-20) */
              return function () {
                cves.forEach(function (c) {
                  delete intelAsked.current[c];
                });
                if (!intelWarned.current) {
                  intelWarned.current = true;
                  toast({
                    tone: "info",
                    title: "Threat intel lookup failed",
                    message: "Risk scores use the data already here until it works. Trying again in a minute.",
                  });
                }
                if (intelRetry < 5)
                  setTimeout(function () {
                    setIntelRetry(function (n) {
                      return n + 1;
                    });
                  }, 60000);
              };
            })(part),
          );
      }
      function applyIntel(res) {
            setIntel(function (cur: any) {
              var epss = Object.assign({}, cur.epss),
                kev = Object.assign({}, cur.kev),
                nvd = Object.assign({}, cur.nvd),
                edb = Object.assign({}, cur.edb),
                hit = false;
              Object.keys(res || {}).forEach(function (c) {
                var e = res[c].epss,
                  k = res[c].kev;
                if (e && typeof e.score === "number" && !epss[c]) {
                  epss[c] = [e.score, e.percentile];
                  hit = true;
                }
                var nx = (res[c].exploits || []).length;
                if (nx && !edb[c]) {
                  edb[c] = nx;
                  hit = true;
                }
                if (res[c].vector && !nvd[c]) {
                  nvd[c] = { vector: res[c].vector, cvss: res[c].cvss };
                  hit = true;
                }
                if (k && k.listed && !kev[c]) {
                  kev[c] = { due: k.due, added: k.added, ransom: k.ransom };
                  hit = true;
                }
              });
              return hit ? Object.assign({}, cur, { epss: epss, kev: kev, nvd: nvd, edb: edb }) : cur;
            });
      }
      return function () {
        /* the workspace changed or the page closed: what came back so far still counts */
        flush();
      };
    },
    [raw, intelRetry],
  );
  var data = eng.data,
    batches = eng.order,
    latest = eng.latest;
  hostsRef.current = uniq(
    data
      .map(function (f) {
        return f.host;
      })
      .concat(Object.keys(assets || {})),
  );
  /* only the governance fields that move a finding in or out of the queue (not notes, tags or owners) */
  var activeSig = Object.keys(gov)
    .map(function (k) {
      var x = gov[k];
      return x.state || x.fixed
        ? k +
            ":" +
            (x.state || "") +
            ":" +
            (x.until || "") +
            ":" +
            (x.fixed ? 1 : 0) +
            ":" +
            (x.fixedAt || "")
        : "";
    })
    .filter(Boolean)
    .sort()
    .join("|");
  /* marked remediated by hand in the latest scan and not seen again: out of every "open" count */
  function isManFixed(x) {
    var g0 = gov[x.key];
    return !!(
      g0 &&
      g0.fixed &&
      x.batch === latest &&
      !isRegression(g0, eng.findings[x.key])
    );
  }
  var active = useMemo(
    function () {
      /* PERF4: worked out by primeEngine from this same engine and governance */
      var pr = primed.current;
      if (pr && pr.eng === eng && pr.gov === gov && pr.active) return pr.active;
      return activeOf(data, latest, gov, eng.findings, batchesRaw);
    },
    [data, latest, activeSig, eng],
  );
  var parked = useMemo(
    function () {
      return data.filter(function (f) {
        var s2 = stateOf(f.key);
        return (
          f.batch === latest &&
          f.lifecycle !== "Fixed" &&
          (s2 === "fp" || s2 === "accepted")
        );
      });
    },
    [data, latest, gov],
  );
  var fixedKeys = useMemo(
    function () {
      var seenLatest = {};
      active.forEach(function (f) {
        seenLatest[f.key] = 1;
      });
      parked.forEach(function (f) {
        seenLatest[f.key] = 1;
      });
      return uniq(
        data
          .filter(function (f) {
            return (
              (f.lifecycle === "Fixed" || (gov[f.key] && gov[f.key].fixed)) &&
              !seenLatest[f.key]
            );
          })
          .map(function (f) {
            return f.key;
          }),
      );
    },
    [data, active, parked, gov],
  );
  function openHost(ip) {
    if (!ip) {
      setHostDrawer(null);
      popOverlay("host-");
      return;
    }
    setFindingOpen(null);
    setHostDrawer(ip);
    pushNav("host-" + vlLabel("host:" + ip));
  }
  /* an upload: every scan date folded oldest first over a copy of the state (importFold), sent as one request with its
     audit entries, shown in one update. Refused, too big, or not saved = nothing changed, the user is told and the
     files stay in the dialog (PERF1: one import per date per render ran the whole engine each time and crashed) */
  var impB = useState<any>(false),
    importing = impB[0];
  /* R1: the scan a file was already imported in, or null (importFold.duplicateOf) */
  var dupCache = useMemo(
    function () {
      return {};
    },
    [batchesRaw, raw],
  );
  function dupOf(f) {
    var b = duplicateOf(f, batchesRaw, P.big ? null : raw, dupCache);
    return b ? (batchLabelMap(batchesRaw)[b.id] || b.label || "scan " + b.id) + " (" + b.date + ")" : null;
  }
  /* MSF1: a CSV export of a scan already imported from a fuller file of the same scanner and date (the .nessus): the
     engine keeps that file's values; the upload dialog says so before import */
  function sameScanOf(f) {
    if (!/\.csv$/i.test(f.name || "") || !f.scanDate) return null;
    var b = batchesRaw.find(function (x) {
      return (
        x.date === f.scanDate &&
        String(x.tools || "").split(" + ").indexOf(f.tool) >= 0 &&
        (x.files || [x.file]).some(function (n) {
          return !/\.csv$/i.test(String(n || "").replace(/ \(.*$/, "")) && /\.\w+( \(|$)/.test(String(n || ""));
        })
      );
    });
    return b ? (batchLabelMap(batchesRaw)[b.id] || b.label || "scan " + b.id) + " (" + b.date + ")" : null;
  }
  /* Nessus (server/nessus.mjs; nothing unless the server has it set up for this workspace): new finished scans are
     fetched and opened in the upload dialog, which imports them unasked. Offered once per page load, so one left for a
     person to decide doesn't come back every few minutes */
  var nessus = useRef<any>({ offered: {}, busy: false, error: "" }),
    uploadBusy = useRef(false);
  uploadBusy.current = !!uploadOpen || !!importing;
  useEffect(
    function () {
      if (readOnly) return;
      var N = nessus.current;
      function failed(msg) {
        if (msg !== N.error) toast({ title: "Nessus scans not fetched", message: msg, tone: "danger", keep: true });
        N.error = msg;
      }
      function look() {
        if (N.busy || uploadBusy.current) return;
        N.busy = true;
        var base = "/api/ws/" + encodeURIComponent(WS.current()) + "/nessus";
        api(base)
          .then(function (r: any) {
            if (r.error) return failed(r.error);
            var fresh = (r.scans || []).filter(function (s: any) {
              return !N.offered[s.file];
            });
            if (!fresh.length) return;
            /* one at a time: an export is work for the scanner; one that fails doesn't hold back the others */
            var files: any = [],
              got: string[] = [];
            return fresh
              .reduce(function (chain: Promise<any>, s: any) {
                return chain.then(function () {
                  return api(base + "/" + s.id, { timeout: 600000 }).then(
                    function (x: any) {
                      files.push(new File([x.text], s.file));
                      got.push(s.file);
                    },
                    function (e: any) {
                      failed(s.name + ": " + e.message);
                    },
                  );
                });
              }, Promise.resolve())
              .then(function () {
                /* someone opened the dialog meanwhile: next time */
                if (!files.length || uploadBusy.current) return;
                got.forEach(function (f) {
                  N.offered[f] = true;
                });
                files.nessus = true;
                setUploadOpen(files);
              });
          })
          .catch(function (e: any) {
            failed(e.message);
          })
          .then(function () {
            N.busy = false;
          });
      }
      look();
      var t = setInterval(look, 5 * 60 * 1000);
      return function () {
        clearInterval(t);
      };
    },
    [readOnly],
  );
  function runImport(steps, dups?) {
    /* R1: files left out because they were imported before: said, never silent */
    if (dups && dups.length)
      toast({
        title: dups.length + (dups.length > 1 ? " files were" : " file was") + " already imported, so not added again",
        message: dups
          .map(function (d) {
            return d.name + " → " + d.of;
          })
          .join("; ")
          .slice(0, 800),
        tone: "info",
        keep: true,
      });
    if (!steps || !steps.length) return;
    /* scale design: a workspace shown from the server has no rows here to fold an import into (stage 4 moves imports
       to the server); refused before anything is changed */
    if (P.big) {
      bigImport(steps);
      return;
    }
    if (readOnly) {
      toast({
        title: "Security Auditors can't import",
        tone: "danger",
      });
      return;
    }
    if (importing || !steps || !steps.length) return;
    /* an import that takes the workspace past the size shown from the server goes up the server-mode way (in pieces,
       folded on the server), then the page reloads in server mode. Folded here it would hold every row twice and its one
       save would pass the 64 MB limit (36-lab run: refused after 279 s, the tab crashed two labs later) */
    var nIn = steps.reduce(function (n, st) {
      return n + (st.rows || []).length;
    }, 0);
    if (raw.length + nIn > bigRows()) {
      impB[1]("Saving to the server…");
      P.idle().then(function () {
        impB[1](false);
        bigImport(steps, true);
      });
      return;
    }
    var st0 = {
      raw: raw,
      batches: batchesRaw,
      seq: batchIds.current.seq,
      aliases: aliases,
      vexList: vexList,
      gov: gov,
      campaigns: campaigns,
      assets: assets,
      engagement: engagement,
      ticketSeq: ticketSeq.current,
    };
    /* each store as its save effect sends it, to tell our own queued saves from someone else's change */
    var v0 = P.versions(),
      dirty0 = dataDirty,
      expect = {
        scans: function () {
          return dirty0 ? { v: 2, keyV: 2, seq: st0.seq, batches: st0.batches, data: slimRows(st0.raw) } : null;
        },
        remediation: function () {
          return st0.gov;
        },
        vex: function () {
          return st0.vexList;
        },
        aliases: function () {
          return st0.aliases;
        },
        assets: function () {
          return st0.assets;
        },
        campaigns: function () {
          return st0.campaigns;
        },
        engagement: function () {
          return st0.engagement;
        },
      };
    impB[1](steps.length > 1 ? "Importing scan dates…" : true);
    /* saves already queued go first; then hold others' changes until this one is saved (store.ts hold) */
    var base = null;
    P.idle().then(function () {
      base = P.hold();
      var moved = P.movedSince(v0, expect);
      if (moved) throw { moved: moved };
      return foldImportAsync(
      st0,
      steps,
      {
        isAdmin: isAdmin,
        username: me.username,
        library: library,
        rules: rules,
        engine: { intel: intel, sla: sla, slaFor: slaFor, evKeys: P.evKeys },
        now: nowIso,
      },
      function (done, of) {
        impB[1]("Importing scan date " + done + " of " + of + "…");
      },
    );
    }).then(
      function (res) {
        return saveImport(steps, st0, res, base);
      },
      function (e) {
        impB[1](false);
        if (e && e.moved) {
          toast({
            title: "Not imported",
            message: "Someone else changed this workspace (" + e.moved + ") while the import was being prepared. Nothing from this upload was saved; the files are still in the dialog. Import again to add them to the current data.",
            tone: "danger",
            keep: true,
          });
          return;
        }
        toast({ title: "Not imported", message: "Something went wrong reading the scans (" + (e && e.message) + "). Nothing was changed.", tone: "danger", keep: true });
      },
    ).then(function () {
      if (base) P.release();
    });
  }
  /* scale design stage 4: a workspace shown from the server has no rows here to fold into: each new scan's rows go to
     the server in pieces and are saved there all or nothing (P.bigImport). What isn't done there yet is said, never
     dropped silently */
  function bigImport(steps, crossing?) {
    if (readOnly) {
      toast({ title: "Security Auditors can't import", tone: "danger" });
      return;
    }
    if (importing) return;
    /* merging into the latest scan, a project renamed in the dialog (prev* markers), a Windows folder written with \
       and /, host aliases and VEX are all done by the server in the commit, older stored findings included
       (server/fold.mjs) */
    var nRows = steps.reduce(function (n, st) {
        return n + (st.rows || []).length;
      }, 0),
      nVex = steps.reduce(function (n, st) {
        return n + (st.vex || []).length;
      }, 0);
    var audit = [];
    steps.forEach(function (st) {
      auditParts(nRows === 0 ? "Imported a clean scan" : nOf(st.rows.length, "finding") + " from " + st.batch.file + (st.mode === "merge" ? " (asked to merge into the latest scan)" : " as " + st.batch.label + " (" + st.batch.date + ")"), null).forEach(function (x) {
        audit.push({ action: "IMPORT", detail: x.detail });
      });
    });
    impB[1](steps.length > 1 ? "Saving " + nOf(steps.length, "scan") + " to the server…" : "Saving to the server…");
    P.bigImport(steps, audit).then(function (res) {
      impB[1](false);
      if (!res.ok) {
        toast({ title: "Not imported", message: (res.message || "The server didn't take it.") + " Nothing was changed; the files are still in the dialog.", tone: "danger", keep: true });
        return;
      }
      setBatches(res.head.batches);
      batchIds.current.seq = Math.max(batchIds.current.seq, res.head.seq || 0);
      if (res.entries && res.entries.length) {
        auditTotal.current += res.entries.length;
        setAudit(function (a) {
          return res.entries.slice().reverse().concat(a).slice(0, AUDIT_CAP);
        });
      }
      bt[1](function (n) {
        return n + 1;
      });
      var mv = res.moved,
        vx = res.vex;
      var note = {
        title: res.findings.toLocaleString() + " findings imported",
        message:
          "Saved on the server; its numbers update when the server has worked them in." +
          (res.notMerged.length ? " Not merged (dated differently from the latest scan, so imported as a new scan): " + res.notMerged.join(", ") + "." : "") +
          (mv && mv.findings
            ? " " + nOf(mv.findings, "stored finding") + " moved to new host names or projects, with " + nOf(mv.decisions, "decision") +
              (mv.met ? " (" + mv.met + " met a decision already there: that one was kept)" : "") +
              ". A safety copy of the workspace before the move is in Data → Safety copies."
            : "") +
          (vx ? " VEX: " + nOf(vx.set, "finding") + " marked not affected" + (isAdmin ? "" : " (sent for approval)") + (vx.lifted ? ", " + vx.lifted + " reopened" : "") + "." : nVex ? " VEX statements stored; none matched a finding." : "") +
          (crossing
            ? " The workspace is now past " + bigRows().toLocaleString() + " findings, so it is shown from the server." +
              (rules.some(function (r) {
                return r.enabled !== false && r.onImport !== false;
              })
                ? " Automation rules weren't run on this import: they don't run on imports into a workspace this large yet."
                : "")
            : ""),
        keep: !!((mv && mv.findings) || vx || res.notMerged.length || crossing),
      };
      /* past the size: the page reloads into server mode (rows out of the page), the result shown after it */
      if (crossing) {
        if (P.hasUnsaved()) {
          toast(Object.assign({}, note, { action: { label: "Reload", onClick: function () { location.reload(); } } }));
          return;
        }
        try {
          sessionStorage.setItem("vaptlens.importNote", JSON.stringify(note));
        } catch (e) {}
        location.reload();
        return;
      }
      toast(note);
      setUploadOpen(false);
    });
  }
  function saveImport(steps, st0, res, base) {
    /* the engine to show is worked out while the save is prepared and sent (PERF4) */
    var primeP = primeEngine(st0, res.st);
    return importPayloadAsync(st0, res, (window as any).__vlSaveLimit).then(function (pl) {
      return savePayload(steps, st0, res, base, pl, primeP);
    });
  }
  function savePayload(steps, st0, res, base, pl, primeP) {
    var S = res.st;
    var values = pl.values,
      audit = pl.audit,
      over = pl.over;
    var nFiles = steps.reduce(function (n, st) {
      return n + ((st.batch.files || []).length || 1);
    }, 0);
    var what = steps.length === 1 ? steps[0].batch.file || "this file" : "these " + nOf(nFiles, "file");
    if (over) {
      var sz = function (n) {
        return n >= 1048576 ? Math.ceil(n / 1048576) + " MB" : Math.ceil(n / 1024) + " KB";
      };
      toast({
        title: "Not imported: too much to save",
        message:
          "With " +
          what +
          " the workspace's findings would take " +
          sz(over) +
          "; the server saves up to " +
          sz(((window as any).__vlSaveLimit || MAX_SAVE_BYTES) - 65536) +
          " in one workspace. Nothing was changed. " +
          (st0.raw.length
            ? "Delete old scans under Data, or import into a new workspace."
            : steps.length > 1
              ? "Import fewer files at a time, or export from the scanner in parts (fewer targets or images per file)."
              : "The file is too big on its own: export it from the scanner in parts (fewer targets or images per file) and import each part."),
        tone: "danger",
        keep: true,
      });
      log("IMPORT_REFUSED", what + " · " + nOf(res.imported, "finding") + " · would take " + over + " bytes, over the save limit");
      impB[1](false);
      return;
    }
    impB[1]("Saving to the server…");
    /* after a turn: the size check above took a while (PERF4) */
    return new Promise(function (ok) {
      nextTask(ok);
    })
      .then(function () {
        return P.saveTogether(values, audit, base, pl.prep);
      })
      .then(function (r) {
        if (!r.ok) return r;
        return primeP.then(function (pr) {
          primed.current = pr;
          return r;
        });
      })
      .then(function (r) {
        impB[1](false);
        if (!r.ok) {
          toast({
            title: "Not imported",
            message:
              (r.message || "The server didn't save it.") +
              " Nothing from this upload was saved or changed; the files are still in the dialog, so you can try again.",
            tone: "danger",
            keep: true,
          });
          /* someone else saved meanwhile: show their change (after the hold is released) */
          if (r.status === 409) setTimeout(P.poll, 0);
          return;
        }
        /* saved: show it (the save effects then find the same values already stored and send nothing) */
        batchIds.current.seq = S.seq;
        ticketSeq.current = S.ticketSeq;
        if (values.scans) {
          setRaw(S.raw);
          setBatches(S.batches);
          setDataDirty(true);
        }
        if (values.remediation) setGov(S.gov);
        if (values.vex) setVexList(S.vexList);
        if (values.aliases) setAliases(S.aliases);
        if (values.assets) setAssets(S.assets);
        if (values.campaigns) setCampaigns(S.campaigns);
        if (S.engagement !== st0.engagement) setEngagement(S.engagement);
        if (r.entries && r.entries.length) {
          auditTotal.current += r.entries.length;
          setAudit(function (a) {
            return r.entries.slice().reverse().concat(a).slice(0, AUDIT_CAP);
          });
        }
        res.moves.forEach(moveEvidence);
        res.toasts.forEach(function (t) {
          toast(t);
        });
        if (steps.length > 1 && !res.vexOnly)
          toast({
            title: nOf(res.imported, "finding") + " imported",
            message: nOf(res.scans, "scan") + " from " + nOf(nFiles, "file") + ", one per scan date, oldest first",
          });
        setUploadOpen(false);
      });
  }
  function runVex(list, newRows) {
    if (list !== vexList) setVexList(list);
    var patch = applyVex(list, data.concat(newRows || []), gov),
      rv = vexCounts(patch);
    if (Object.keys(patch).length)
      setGov(function (o) {
        return vexPatchGov(o, patch, isAdmin, me.username, nowIso());
      });
    if (!isAdmin && rv.set)
      toast({
        title: rv.set + " VEX suppressions sent for approval",
        message:
          "An administrator approves false positives, including ones from VEX.",
        tone: "info",
      });
    return rv;
  }
  /* findings re-keyed (host alias, project named on import): evidence screenshots follow (governance and campaigns
     move with the state, importFold.moveKeys) */
  function moveEvidence(map) {
    Object.keys(map).forEach(function (k) {
      /* now, before the engine runs on the moved rows: the new key has evidence, so it isn't joined away (ownRecord) */
      if (P.evKeys[k]) P.evKeys[map[k]] = 1;
      P.evidence(k)
        .then(function (a0) {
          if (!a0 || !a0.length) return;
          return P.evidence(map[k])
            .then(function (b0) {
              return P.setEvidence(map[k], (b0 || []).concat(a0));
            })
            .then(function () {
              return P.setEvidence(k, []);
            });
        })
        .catch(function (e) {
          /* the copy runs before the clear, so a failure here never loses screenshots */
          toast({
            title: "Some evidence wasn't moved with its finding",
            message: e.message,
            tone: "danger",
          });
        });
    });
  }
  /* add alias → canonical pairs and fold existing findings, governance and scopes onto the canonical host */
  function addAliases(pairs, why) {
    /* server mode: the rows aren't here; the server moves the stored findings (after a safety copy) */
    if (P.big) {
      FINDINGS.alias(pairs).then(
        function (r) {
          if (!r.added) return;
          if (r.entries && r.entries.length) {
            auditTotal.current += r.entries.length;
            setAudit(function (a) {
              return r.entries.slice().reverse().concat(a).slice(0, AUDIT_CAP);
            });
          }
          setBatches(r.head.batches);
          bt[1](function (n) {
            return n + 1;
          });
          var mv = r.moved || {};
          toast({
            title: "Alias saved",
            message:
              nOf(mv.findings || 0, "stored finding") + " moved, with " + nOf(mv.decisions || 0, "decision") +
              (mv.met ? " (" + mv.met + " met a decision already on that host: that one was kept)" : "") +
              ". A safety copy from before the move is in Data → Safety copies.",
          });
        },
        function (e) {
          toast({ title: "Alias not saved", message: e.message + " Nothing was changed.", tone: "danger" });
        },
      );
      return Object.assign({}, aliases, Object.fromEntries(pairs.map(function (pq) { return [String(pq[0]).toLowerCase().trim(), String(pq[1]).toLowerCase().trim()]; })));
    }
    var S: any = { raw: raw, batches: batchesRaw, aliases: aliases, gov: gov, campaigns: campaigns, assets: assets },
      out = { logs: [], moves: [] };
    var n = addAliasesTo(S, pairs, why, out);
    if (!n) return null;
    setAliases(n);
    if (S.raw !== raw) {
      setRaw(S.raw);
      setDataDirty(true);
    }
    setBatches(S.batches);
    if (S.gov !== gov) setGov(S.gov);
    if (S.campaigns !== campaigns) setCampaigns(S.campaigns);
    if (S.assets !== assets) setAssets(S.assets);
    out.moves.forEach(moveEvidence);
    out.logs.forEach(function (l) {
      log(l.action, l.detail);
    });
    return n;
  }
  function clearVex() {
    setVexList([]);
    setGov(function (o) {
      var n = {};
      Object.keys(o).forEach(function (k) {
        var x = o[k];
        if (x.by === "VEX" && x.state === "fp") {
          x = Object.assign({}, x);
          delete x.state;
          delete x.reason;
          delete x.by;
          delete x.vexId;
        }
        n[k] = x;
      });
      return n;
    });
    log("VEX", "Stored VEX statements cleared; VEX suppressions lifted");
  }
  /* any change to the report after approval sends it back to review */
  function setReportGuarded(n, cosmetic) {
    setReport(n);
    if (!cosmetic && engagement && engagement.status === "Approved") {
      setEngagement(function (cur) {
        if (!cur || cur.status !== "Approved") return cur;
        return Object.assign({}, cur, {
          status: "In review",
          approvedAt: "",
          approvedBy: "",
        });
      });
      log(
        "REPORT",
        "Report edited after approval by " +
          me.username +
          " — status back to In review",
      );
      toast({
        title: "Report edited — approval withdrawn",
        message:
          "It's back to In review until an administrator approves it again.",
        tone: "info",
      });
    }
  }
  function removeAlias(a) {
    var n = Object.assign({}, aliases);
    delete n[a];
    setAliases(n);
    log(
      "ALIAS",
      "Removed " + a + " (already-merged findings stay on the canonical host)",
    );
  }
  function clearAll() {
    if (!isAdmin) return;
    setToasts([]);
    log("DATA", "All scan data cleared (" + nOf(batchesRaw.length, "scan") + ")");
    setRaw([]);
    setBatches([]);
    setDataDirty(true);
    setFilters(EMPTY_FILTERS);
    toast({
      title: "All scan data cleared",
      message: "Upload scans to continue.",
    });
  }
  function deleteBatch(id) {
    if (!isAdmin) {
      toast({
        title: "Only administrators can delete scans",
        tone: "danger",
      });
      return;
    }
    var bb = batchesRaw.find(function (x) {
      return x.id === id;
    });
    var bLbl =
      (bb && batchLabelMap(batchesRaw)[bb.id]) || (bb ? bb.label : id);
    log("DATA", "Deleted scan " + (bb ? bLbl + " (" + bb.date + ")" : id));
    setRaw(function (dd) {
      return dd.filter(function (f) {
        return f.batch !== id;
      });
    });
    setBatches(function (x) {
      return x.filter(function (y) {
        return y.id !== id;
      });
    });
    setDataDirty(true);
    /* server mode: the rows aren't here, so there is no undo (the Data drawer asked to hold to confirm) */
    if (P.big) {
      toast({ title: "Deleted scan " + (bb ? bLbl : id), message: "Its findings are removed on the server." });
      return;
    }
    var keepRows = raw.filter(function (f) {
        return f.batch === id;
      }),
      keepB = bb;
    var tid = toast({
      title: "Deleted scan " + (bb ? bLbl : id),
      message: keepRows.length + " finding rows removed.",
      action: {
        label: "Undo",
        onClick: function () {
          /* never reuse an id: if a newer import took it, the restored scan gets a fresh one; hosts follow any aliases learned since */
          var nid = batchesNow.current.some(function (x) {
            return x.id === id;
          })
            ? ++batchIds.current.seq
            : id;
          var rows2 = aliasRows(
            keepRows.map(function (f) {
              return nid === id
                ? f
                : Object.assign({}, f, {
                    batch: nid,
                    id: f.id + "r" + nid,
                  });
            }),
            aliasesNow.current,
          ).rows;
          setRaw(function (dd) {
            return dd.concat(rows2);
          });
          setBatches(function (x) {
            return x.concat([
              Object.assign({}, keepB, {
                id: nid,
              }),
            ]);
          });
          setDataDirty(true);
          log("DATA", "Restored scan " + (keepB ? keepB.label : id));
          dropToast(tid);
        },
      },
    });
  }
  function updateBatch(id, patch) {
    if (!isAdmin) return;
    setBatches(function (x) {
      return x.map(function (y) {
        return y.id === id ? Object.assign({}, y, patch) : y;
      });
    });
    setDataDirty(true);
  }

  /* governance per finding key */
  function g(f) {
    var x = gov[f.key] || {};
    return {
      team: x.team || f.team,
      raci: x.raci || "R",
      ticket: x.ticket || null,
      assigned: x.assigned != null ? x.assigned : f.lifecycle === "Open",
      /* W1: a finding nobody has touched is To Do (seen again by a scan isn't someone working on it); a status someone
         saved is kept as it is */
      status: x.status || "To Do",
      state: stateOf(f.key),
      requested: x.state === "requested",
      until: x.until,
      reason: x.reason,
      by: x.by,
      notes: x.notes || [],
      tags: x.tags || [],
      validation: x.validation || null,
      fixed: !!x.fixed,
      cvssVector: x.cvssVector || null,
    };
  }
  function patchGov(key, patch) {
    setGov(function (o) {
      var n = Object.assign({}, o);
      n[key] = Object.assign({}, o[key] || {}, patch);
      return n;
    });
  }
  /* one key, or every key of a bulk change (log sends more than 50 as parts, N14) */
  function refOf(keys) {
    return keys.length === 1 ? keys[0] : keys;
  }
  /* ref = the finding key an entry is about (hashed into the chain); it powers each finding's activity timeline */
  /* decisions on findings and policy are written by the server from what the save changed (S1/S2): here they only
     bring the log up to date once the save is through */
  var auditRefresh = useRef<any>(null);
  function refreshAudit() {
    if (auditRefresh.current) return;
    var ws = WS.current();
    auditRefresh.current = setTimeout(function () {
      P.idle()
        .then(function () {
          return AUDIT.list(ws);
        })
        .then(
          function (r) {
            auditRefresh.current = null;
            if (ws !== WS.current() || !r) return;
            auditTotal.current = r.total || r.entries.length;
            setAudit(r.entries);
          },
          function () {
            auditRefresh.current = null;
          },
        );
    }, 300);
  }
  function log(action, detail, ref?) {
    if (SERVER_LOGGED.indexOf(action) >= 0) {
      refreshAudit();
      return;
    }
    var parts = auditParts(detail, ref);
    if (parts.length > 1) {
      parts.forEach(function (x) {
        log(action, x.detail, x.ref);
      });
      return;
    }
    /* the server appends the entry, stamps who/when/role and chains its hash; the log can't be edited from here */
    /* while the server is unreachable (or answers 5xx) the entry waits and is re-sent in order, like a store
       save, instead of being dropped (BUG-P13-01); the queue blocks closing the tab until it's through */
    auditWaiting.current++;
    var ws = WS.current();
    function attempt(n) {
      return AUDIT.append(action, detail, ref, ws).then(
        function (e) {
          if (ws !== WS.current()) return;
          auditTotal.current++;
          setAudit(function (a) {
            return [e].concat(a).slice(0, AUDIT_CAP);
          });
        },
        function (err) {
          var retryable = err && (err.status === 0 || err.status >= 500 || err.status === 429);
          if (retryable && n < 40)
            return new Promise(function (r) {
              setTimeout(r, Math.min(2000 * Math.pow(2, n), 60000));
            }).then(function () {
              return attempt(n + 1);
            });
          if (err && err.status === 401) return;
          toast({
            title: "Couldn't record this in the audit log",
            message: action + ": " + (err && err.message),
            tone: "danger",
          });
        },
      );
    }
    auditChain.current = auditChain.current.then(function () {
      return attempt(0).then(function () {
        auditWaiting.current--;
      });
    });
  }
  /* toasts: the timer pauses while the pointer or focus is on them; an Undo gets 15 s and Ctrl/⌘+Z */
  var toastPaused = useRef(false),
    lastUndo = useRef(null);
  function toast(t) {
    var id = Math.random();
    if (t.action && /^undo$/i.test(t.action.label))
      lastUndo.current = {
        id: id,
        run: t.action.onClick,
      };
    setToasts(function (x) {
      return x
        .concat([
          Object.assign(
            {
              id: id,
            },
            t,
          ),
        ])
        .slice(-4);
    });
    if (t.tone !== "danger" && !t.sticky) expireToastLater(id, t.action ? 15000 : 6000, setToasts, toastPaused, lastUndo);
    return id;
  }
  useEffect(function () {
    function onKey(e) {
      if (
        !(e.ctrlKey || e.metaKey) ||
        e.shiftKey ||
        e.altKey ||
        e.key.toLowerCase() !== "z"
      )
        return;
      var el = document.activeElement as HTMLElement;
      if (
        el &&
        (/^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable)
      )
        return;
      var u = lastUndo.current;
      if (!u) return;
      e.preventDefault();
      lastUndo.current = null;
      u.run();
      dropToast(u.id);
    }
    window.addEventListener("keydown", onKey);
    return function () {
      window.removeEventListener("keydown", onKey);
    };
  }, []);
  /* list deletes (campaigns, goals, rules, library): toast with Undo that puts the previous list back */
  function listUndo(setFn, item, title) {
    var id = toast({
      title: title,
      action: {
        label: "Undo",
        onClick: function () {
          setFn(function (cur) {
            return cur.some(function (x) {
              return x.id === item.id;
            })
              ? cur
              : cur.concat([item]);
          });
          log("UNDELETE", "Restored: " + title);
          dropToast(id);
        },
      },
    });
  }
  function dropToast(id) {
    setToasts(function (x) {
      return x.filter(function (y) {
        return y.id !== id;
      });
    });
  }
  /* change governance with an Undo in the toast: restores exactly what the keys had before */
  /* Undo restores only the fields this change touched, and only where they still hold the value it set
     (a note added or a rule run in between survives the Undo) */
  function govUndoable(keys, patchFn, t, logA, logD) {
    var patches = {},
      before = {};
    keys.forEach(function (k) {
      var cur = gov[k] || {};
      patches[k] = patchFn(k, cur);
      /* a new request or a revoke starts a fresh cycle: don't carry the last approver along (BUG-P05-17) */
      if ((patches[k].state === "requested" || patches[k].state === null) && !("approvedBy" in patches[k])) {
        patches[k].approvedBy = null;
        patches[k].approvedAt = null;
      }
      before[k] = {};
      Object.keys(patches[k]).forEach(function (fld) {
        before[k][fld] = cur[fld];
      });
    });
    setGov(function (o) {
      var n = Object.assign({}, o);
      keys.forEach(function (k) {
        n[k] = Object.assign({}, o[k] || {}, patches[k]);
      });
      return n;
    });
    /* the audit entry and the success toast wait for the server: a refused or conflicting save (403/409) is put
       back on screen and never logged as done (N-02/N-03). Offline, the save is queued and retried, so it counts. */
    P.update("remediation", function (cur) {
      var n = Object.assign({}, cur || {});
      keys.forEach(function (k) {
        n[k] = Object.assign({}, (cur || {})[k] || {}, patches[k]);
      });
      return n;
    }).then(function (ok) {
      if (!ok && P._blocked.remediation) {
        revertFields(patches, before);
        return;
      }
      if (logA) log(logA, logD, refOf(keys));
      var id = toast(
        Object.assign({}, t, {
          action: {
            label: "Undo",
            onClick: function () {
              revertFields(patches, before);
              log("UNDO", "Reverted: " + t.title, refOf(keys));
              dropToast(id);
            },
          },
        }),
      );
    });
  }
  function revertFields(patches, before) {
    setGov(function (o) {
      var n = Object.assign({}, o);
      Object.keys(patches).forEach(function (k) {
        var cur = Object.assign({}, o[k] || {});
        Object.keys(patches[k]).forEach(function (fld) {
          if (JSON.stringify(cur[fld]) !== JSON.stringify(patches[k][fld]))
            return;
          if (before[k][fld] === undefined) delete cur[fld];
          else cur[fld] = before[k][fld];
        });
        n[k] = cur;
      });
      return n;
    });
  }
  /* approve or reject a pending exception / false-positive request (one path for the banner, the modal and bulk) */
  function decideRequest(keys0, ok, reason) {
    if (!isAdmin || readOnly) return;
    /* separation of duties: nobody approves their own request */
    function needs2(k) {
      var g1 = gov[k] || {},
        f1 = eng.findings[k] || {};
      return (
        policy.twoPerson &&
        (g1.requestedState || "accepted") === "accepted" &&
        (f1.sev === "critical" || f1.kev)
      );
    }
    var keys = keys0.filter(function (k) {
      return !(
        ok &&
        (gov[k] || {}).requestedBy === me.username &&
        (policy.sod !== false || needs2(k))
      );
    });
    if (keys.length < keys0.length)
      toast({
        title: nOf(keys0.length - keys.length, "request") + (keys0.length - keys.length === 1 ? " is" : " are") + " yours",
        message:
          policy.sod !== false
            ? "Another administrator has to approve them (separation of duties)."
            : "Critical and KEV acceptances need a second administrator (two-person rule).",
        tone: "info",
      });
    if (!keys.length) return;
    govUndoable(
      keys,
      function (k, g0) {
        if (ok) {
          var isRenewal = !!(g0.pendingRenewal || g0.requestedRenewal);
          return Object.assign(
            {
              state: g0.requestedState || "accepted",
              requestedState: null,
              pendingRenewal: null,
              requestedRenewal: null,
              requestedUntil: null,
              until: g0.requestedUntil || g0.until,
              approvedBy: me.username,
              approvedAt: nowIso(),
              rejectedBy: null,
              rejectedAt: null,
              rejectReason: null,
            },
            isRenewal ? { renewals: (g0.renewals || 0) + 1 } : {},
          );
        }
        if (
          (g0.pendingRenewal || g0.requestedRenewal) &&
          g0.until &&
          g0.until >= localDay()
        ) {
          return {
            pendingRenewal: null,
            requestedRenewal: null,
            requestedState: null,
            requestedUntil: null,
            rejectedBy: me.username,
            rejectedAt: nowIso(),
            rejectReason: reason || "",
          };
        }
        var p0: any = {
          state: null,
          requestedState: null,
          pendingRenewal: null,
          requestedRenewal: null,
          requestedUntil: null,
          until: null,
          rejectedBy: me.username,
          rejectedAt: nowIso(),
          rejectReason: reason || "",
        };
        if (g0.by === "VEX") {
          p0.by = me.username;
          p0.vexOverride = g0.vexId || "any";
          p0.vexId = null;
        }
        return p0;
      },
      {
        title:
          nOf(keys.length, "request") + (ok ? " approved" : " rejected"),
      },
      ok ? "ACCEPT-APPROVE" : "ACCEPT-REJECT",
      /* name what was decided, so the audit entry reads on its own (BUG-P05-09) */
      nOf(keys.length, "finding") +
        ": " +
        keys
          .slice(0, 5)
          .map(function (k) {
            var f = eng.findings[k];
            return f ? f.name + (f.host ? " on " + f.host : "") : k;
          })
          .join("; ") +
        (keys.length > 5 ? "; …" : "") +
        (reason ? " — " + reason : ""),
    );
  }
  var ticketSeq = useRef(
    Object.keys(gov).reduce(function (m, k) {
      var t = gov[k] && gov[k].ticket;
      var n = t ? parseInt(String(t).replace(/\D/g, ""), 10) : 0;
      return Math.max(m, n || 0);
    }, 140),
  );
  function nextTicket() {
    ticketSeq.current += 1;
    return ticketOf(ticketSeq.current);
  }
  function saveIntel(patch) {
    var n = Object.assign({}, intel, patch);
    setIntel(n);
    return IDB.set("intel", n);
  }
  var metrics = useMemo(
    function () {
      return metricsOf(eng, gov, sla, {
        slaFor: slaFor,
        assets: assets,
        isRegression: isRegression,
      });
    },
    [eng, gov, sla, slaTier, assets, batchesRaw],
  );
  /* regressions clear the manual "remediated" mark so the card leaves Resolved */
  useEffect(
    function () {
      var reg = Object.keys(gov).filter(function (k) {
        return gov[k] && gov[k].fixed && isRegression(gov[k], eng.findings[k]);
      });
      if (!reg.length) return;
      setGov(function (o) {
        var n = Object.assign({}, o);
        reg.forEach(function (k) {
          /* BRD1 (owner): the saved status is kept (the Board shows the card in To Do, marked reopened); it changes
             only when someone moves or edits the card */
          n[k] = Object.assign({}, o[k], {
            fixed: false,
            regressedAt: nowIso(),
            regressions: (o[k].regressions || 0) + 1,
          });
        });
        return n;
      });
      reg.forEach(function (k) {
        log(
          "REGRESSION",
          (eng.findings[k] || {}).name +
            " still present after being marked remediated",
          k,
        );
      });
      toast({
        title: reg.length + " regression" + (reg.length > 1 ? "s" : ""),
        message:
          "Marked remediated but a later scan still finds it. Moved back to To Do.",
        tone: "danger",
      });
    },
    [eng],
  );
  var attack = useMemo(
    function () {
      var pr = primed.current;
      if (pr && pr.active === active && pr.assets === assets && pr.attack) return pr.attack;
      return buildAttackGraph(active, assets);
    },
    [active, assets],
  );
  function runRules(list, quiet, rows?) {
    /* server mode: the rows aren't in the page until they are asked for */
    if (big && !rows)
      return loadAllRows(bigTick, batchesRaw).then(function (r) {
        runRules(list, quiet, activeOf(r.eng.data, r.eng.latest, gov, r.eng.findings, batchesRaw));
      });
    if (readOnly) {
      if (!quiet)
        toast({
          title: RO_REASON,
          tone: "info",
        });
      return;
    }
    var res = applyRules(list || rules, rows || active, gov, {
      buOf: function (hh) {
        return assetOf(hh, assets).bu;
      },
      campaignHas: function (cid, k) {
        var c = campaigns.find(function (x) {
          return x.id === cid;
        });
        return !c || c.keys.indexOf(k) >= 0;
      },
    });
    var keys = Object.keys(res.patches);
    if (!keys.length) {
      if (!quiet)
        toast({
          title: "Rules ran",
          message: "Nothing needed changing.",
        });
      return res;
    }
    setGov(function (o) {
      return rulePatchGov(o, res.patches, nextTicket);
    });
    setCampaigns(function (cs) {
      return ruleCampaigns(cs, res.patches);
    });
    log(
      "RULES",
      res.hits
        .filter(function (x) {
          return x.n;
        })
        .map(function (x) {
          return x.rule + " → " + x.n;
        })
        .join("; "),
      refOf(Object.keys(res.patches)),
    );
    if (!quiet)
      toast({
        title: "Automation rules applied",
        message: nOf(keys.length, "finding") + " updated",
      });
    return res;
  }
  /* server mode: after a decision is saved and the server has redone those findings, the screens load again */
  useEffect(
    function () {
      if (!big) return;
      var t = setTimeout(function () {
        P.idle()
          .then(function () {
            return FINDINGS.status(true);
          })
          .then(
            function () {
              bt[1](function (n) {
                return n + 1;
              });
            },
            function () {},
          );
      }, 800);
      return function () {
        clearTimeout(t);
      };
    },
    [gov],
  );
  var ctx: any = {
    big: big,
    bigTick: bigTick,
    route: route,
    data: data,
    raw: raw,
    batches: batches,
    latest: latest,
    active: active,
    parked: parked,
    fixedKeys: fixedKeys,
    filters: filters,
    setFilters: setFilters,
    eng: eng,
    metrics: metrics,
    role: role,
    readOnly: readOnly,
    me: me,
    isAdmin: isAdmin,
    auditTotal: auditTotal.current,
    g: g,
    patchGov: patchGov,
    log: log,
    toast: toast,
    nextTicket: nextTicket,
    audit: audit,
    openHost: openHost,
    go: go,
    dash: dash,
    setDash: setDash,
    setGov: setGov,
    gov: gov,
    assets: assets,
    setAssets: setAssets,
    sla: sla,
    setSla: setSla,
    library: library,
    setLibrary: setLibrary,
    slaTier: slaTier,
    setSlaTier: setSlaTier,
    slaFor: slaFor,
    isRegression: isRegression,
    campaigns: campaigns,
    setCampaigns: setCampaigns,
    goals: goals,
    setGoals: setGoals,
    rules: rules,
    setRules: setRules,
    runRules: runRules,
    attack: attack,
    openAssistant: function (o) {
      setAssistant(o || {});
    },
    engagement: engagement,
    setEngagement: setEngagement,
    report: report,
    setReport: setReportGuarded,
    intel: intel,
    saveIntel: saveIntel,
    clearAll: clearAll,
    deleteBatch: deleteBatch,
    updateBatch: updateBatch,
    /* optional files: dropped on an empty view, handed straight to the upload dialog */
    openUpload: function (files) {
      setUploadOpen(
        files && files.length ? Array.prototype.slice.call(files) : true,
      );
    },
    openFinding: openFinding,
    showFindings: showFindings,
    queue: qu[0],
    setQueue: qu[1],
    cols: cols[0],
    setCols: cols[1],
    sortPref: sortP[0],
    setSortPref: sortP[1],
    /* U08: the pages outside the rail and the account controls they share with the account menu */
    goPage: function (id) {
      go(id);
    },
    goPolicy: function () {
      store("vaptlens.govTab", "Policies");
      go("governance");
    },
    openMyPassword: function () {
      mp[1](true);
    },
    signOutNow: signOutNow,
    idleMinutes: AUTH.idleMinutes,
    theme: theme,
    setTheme: setTheme,
    inboxSeen: seen[0],
    openInbox: function () {
      inboxStore.set(true);
    },
    views: views,
    setViews: setViews,
    govUndoable: govUndoable,
    dropToast: dropToast,
    listUndo: listUndo,
    decideRequest: decideRequest,
    revertFields: revertFields,
    openData: function (tab) {
      setDataOpen(tab || true);
    },
    openUsers: function () {
      um[1](true);
    },
    stateOf: stateOf,
    isManFixed: isManFixed,
    vexList: vexList,
    setVexList: setVexList,
    runVex: runVex,
    clearVex: clearVex,
    aliases: aliases,
    addAliases: addAliases,
    removeAlias: removeAlias,
    policy: policy,
    setPolicy: setPolicy,
  };
  /* inbox items recomputed only when what they depend on changes */
  var inbox = useMemo(
    function () {
      return inboxItems(ctx);
    },
    [data, latest, gov, active, seen[0], me.username, isAdmin],
  );
  ctx.inbox = inbox;
  var unread = useUnreadNotices(WS.current(), (seen[0] || {}).Notifications, route);
  /* server mode: the screens that read the server's numbers; the rest still need every finding in the page */
  var PAGE_VIEWS = {
    account: Account,
    admin: Admin,
    audit: AuditLog,
    help: Help,
    notfound: function (c) {
      return <ErrorPage kind="notfound" ctx={c} />;
    },
  };
  var isPage = !!PAGE_VIEWS[route];
  /* server mode: these read the server's numbers; the other screens work on every finding, so its rows are loaded when
     one of them is opened */
  var BIG_VIEWS = { dashboard: BigDashboard, assets: Assets, sla: Sla, report: Report, remediation: Remediation };
  var needRows = !!big && !isPage && !BIG_VIEWS[route];
  var full = useAllRows(needRows, bigTick, batchesRaw);
  var fullCtx = useMemo(
    function () {
      var e = needRows && full.eng;
      if (!e) return null;
      var act = activeOf(e.data, e.latest, gov, e.findings, batchesRaw);
      return {
        eng: e,
        data: e.data,
        latest: e.latest,
        active: act,
        parked: e.data.filter(function (f) {
          var s = stateOf(f.key);
          return f.batch === e.latest && f.lifecycle !== "Fixed" && (s === "fp" || s === "accepted");
        }),
        metrics: metricsOf(e, gov, sla, { slaFor: slaFor, assets: assets, isRegression: isRegression }),
        attack: buildAttackGraph(act, assets),
        isManFixed: function (x) {
          var g0 = gov[x.key];
          return !!(g0 && g0.fixed && x.batch === e.latest && !isRegression(g0, e.findings[x.key]));
        },
        runRules: function (list, quiet) {
          return runRules(list, quiet, act);
        },
      };
    },
    [needRows, full.eng, gov, sla, slaTier, assets, rules, campaigns],
  );
  var View = isPage ? PAGE_VIEWS[route] : big && BIG_VIEWS[route] ? BIG_VIEWS[route] : {
    dashboard: Dashboard,
    assets: Assets,
    sla: Sla,
    metrics: Metrics,
    attack: AttackPaths,
    priority: Priority,
    remediation: Remediation,
    network: Network,
    retest: Retest,
    report: Report,
    governance: Governance,
  }[route];
  var threat = threatIndex(active);
  var breachedN = active.filter(function (x) {
    return x.breached;
  }).length;
  var critN = active.filter(function (x) {
    return x.sev === "critical";
  }).length;
  var activeN = active.length;
  /* server mode: the header counts what the server counted */
  if (big && bigSum.summary) {
    threat = bigSum.summary.threat;
    breachedN = bigSum.summary.breached;
    critN = bigSum.summary.bySev.critical;
    activeN = bigSum.summary.active;
  }
  /* SA4 (Choice): the phone bar's three screens. The spec's "Findings" tab is the Dashboard here (the findings table
     lives on it); the other eight are one tap away under More */
  var PHONE_TABS = ["dashboard", "remediation", "assets"];
  var ICON = {
    dashboard: "template",
    assets: "server",
    sla: "clock",
    metrics: "gauge",
    attack: "route",
    priority: "trend-up",
    remediation: "ticket",
    network: "router",
    retest: "shield-check",
    report: "file",
    governance: "briefcase",
  };
  var viewIdx = VIEWS.findIndex(function (v) {
    return v[0] === route;
  });
  ctx.viewNo = viewIdx + 1;
  return (
    <div className="console">
      {/* a button, not href="#main": the hash is the route */}
      <button
        type="button"
        className="skip-link"
        onClick={function () {
          var m = document.getElementById("main");
          if (m) m.focus();
        }}
      >
        Skip to main content
      </button>
      <aside className="rail">
        <a
          href="#dashboard"
          className="rail-brand"
          onClick={function (e) {
            e.preventDefault();
            go("dashboard");
          }}
        >
          <V.Logo size={22} />
        </a>
        <nav className="rail-nav" aria-label="Views">
          {VIEWS.map(function (v, i) {
            var on = v[0] === route;
            return (
              <a
                key={v[0]}
                href={"#" + v[0]}
                className={"rail-item" + (on ? " is-on" : "") + (PHONE_TABS.indexOf(v[0]) >= 0 ? " is-tab" : "")}
                aria-current={on ? "page" : undefined}
                onClick={function (e) {
                  e.preventDefault();
                  go(v[0]);
                }}
              >
                <V.Icon name={ICON[v[0]]} size={16} />
                <span className="rail-label">{v[1]}</span>
                {i < 10 ? (
                  <kbd className="rail-key">{i === 9 ? 0 : i + 1}</kbd>
                ) : null}
              </a>
            );
          })}
          {/* SA4: below 768 px the rail is a bottom bar with three screens and "More" (CSS shows it only there).
              Its own component, so opening the sheet doesn't re-render the app (4x CPU: 133 ms long tasks) */}
          <PhoneMore
            route={route}
            go={go}
            icons={ICON}
            tabs={PHONE_TABS}
            who={me.name || me.username}
            onAccount={function () {
              setSettingsOpen(true);
            }}
          />
        </nav>
        <div className="rail-foot">
          <div className="settings-wrap">
            <button
              type="button"
              className="rail-role"
              aria-label={"Account: " + (me.name || me.username) + ", " + role}
              title="Account, theme and sign out"
              aria-haspopup="dialog"
              aria-expanded={settingsOpen}
              onClick={function () {
                setSettingsOpen(!settingsOpen);
              }}
            >
              <V.Icon name="user" size={14} />
              <span className="rail-role-t">
                <span className="rail-role-k">{role.toUpperCase()}</span>
                {me.name}
              </span>
              <V.Icon name="chevron-up" size={14} />
            </button>
            {settingsOpen
              ? ReactDOM.createPortal(
                  <div
                    className="settings-pop settings-portal"
                    role="dialog"
                    aria-label="Account and appearance"
                    style={popPos()}
                  >
                    <div className="me-card">
                      <span className="me-av" aria-hidden="true">
                        {(me.name || me.username)
                          .split(/\s+/)
                          .map(function (w) {
                            return w[0];
                          })
                          .join("")
                          .slice(0, 2)
                          .toUpperCase()}
                      </span>
                      <div className="up-main">
                        <span className="up-name">{me.name}</span>
                        <span className="up-meta">
                          {me.username + " · " + role}
                        </span>
                      </div>
                      <span className="me-help up-help">{ROLE_HELP[role]}</span>
                    </div>
                    <div className="stack-tight">
                      <V.Button
                        size="sm"
                        icon="user"
                        onClick={function () {
                          setSettingsOpen(false);
                          go("account");
                        }}
                      >
                        Your account
                      </V.Button>
                      {isAdmin ? (
                        <V.Button
                          size="sm"
                          icon="settings"
                          onClick={function () {
                            setSettingsOpen(false);
                            go("admin");
                          }}
                        >
                          Administration
                        </V.Button>
                      ) : null}
                      {isAdmin ? (
                        <V.Button
                          size="sm"
                          icon="users"
                          onClick={function () {
                            setSettingsOpen(false);
                            um[1](true);
                          }}
                        >
                          Manage users
                        </V.Button>
                      ) : null}
                      <V.Button
                        size="sm"
                        icon="key"
                        onClick={function () {
                          setSettingsOpen(false);
                          mp[1](true);
                        }}
                      >
                        Change password
                      </V.Button>
                      <V.Button
                        size="sm"
                        variant="ghost"
                        icon="lock"
                        onClick={signOutNow}
                      >
                        Sign out
                      </V.Button>
                    </div>
                    <ThemePicker
                      value={theme}
                      onChange={function (x) {
                        setTheme(x);
                      }}
                    />
                    <V.Button
                      size="sm"
                      variant="ghost"
                      onClick={function () {
                        setSettingsOpen(false);
                      }}
                    >
                      Close
                    </V.Button>
                  </div>,
                  document.body,
                )
              : null}
          </div>
        </div>
      </aside>
      <div className="work">
        <header className="status" aria-label="Workspace status">
          <SaveChip username={me.username} role={role} />
          <button
            type="button"
            className="st-item st-btn"
            tabIndex={-1}
            onKeyDown={statArrows}
            title="Open the scan list"
            onClick={function () {
              setDataOpen("Scans");
            }}
          >
            <span className="st-k">SCANS</span>
            <b>
              <V.ValueRoll value={batches.length} />
            </b>
          </button>
          <button
            type="button"
            className="st-item st-btn"
            tabIndex={0}
            onKeyDown={statArrows}
            title="Show all active findings"
            onClick={function () {
              setFilters(EMPTY_FILTERS);
              showFindings();
            }}
          >
            <span className="st-k">ACTIVE</span>
            <b>
              <V.ValueRoll value={activeN} />
            </b>
          </button>
          <button
            type="button"
            className="st-item st-btn"
            tabIndex={-1}
            onKeyDown={statArrows}
            title="Show critical findings"
            onClick={function () {
              setFilters(
                Object.assign({}, EMPTY_FILTERS, {
                  cross: {
                    severity: "Critical",
                  },
                }),
              );
              showFindings();
            }}
          >
            <span className="st-k">CRITICAL</span>
            <b className={critN ? "st-crit" : undefined}>
              <V.ValueRoll value={critN} />
            </b>
          </button>
          <button
            type="button"
            className="st-item st-btn"
            tabIndex={-1}
            onKeyDown={statArrows}
            title="Show findings past their SLA"
            onClick={function () {
              setFilters(
                Object.assign({}, EMPTY_FILTERS, {
                  cross: {
                    slaStatus: "Breached",
                  },
                }),
              );
              showFindings();
            }}
          >
            <span className="st-k">SLA BREACHED</span>
            <b className={breachedN ? "st-crit" : undefined}>
              <V.ValueRoll value={breachedN} />
            </b>
          </button>
          <span
            className="st-item st-ti"
            title="Threat index = 1 − Π(1 − 0.35 × risk/100) over the top 10 active risks"
          >
            <span className="st-k">THREAT INDEX</span>
            <b>{threat}</b>
            <span className="ti-bar" aria-hidden="true">
              <span
                style={{
                  width: threat + "%",
                }}
              />
            </span>
          </span>
          <span
            className="st-item st-date"
            title="Ages and SLAs are measured to today"
          >
            <span className="st-k">AS OF</span>
            <b>{AS_OF}</b>
          </span>
          <span
            className="st-item st-intel"
            title={
              "Threat-intel feeds" +
              (srvIntel
                ? ": server KEV " +
                  srvIntel.kev +
                  " entries" +
                  (srvIntel.kevVer === "bundled"
                    ? " (the small bundled list, never synced: sync it in Data)"
                    : srvIntel.kevAt
                      ? " (synced " + String(srvIntel.kevAt).slice(0, 10) + ")"
                      : "") +
                  ", EPSS looked up live"
                : " loaded in this browser")
            }
          >
            <span className="st-k">INTEL</span>
            <b>
              {/* the bundled list (45 CVEs, never synced) or a feed over 14 days old says so (B8) */
              (intel.kevCount
                ? "KEV"
                : srvIntel && srvIntel.kev > 100 && srvIntel.kevVer !== "bundled" && !(srvIntel.kevAt && Date.now() - Date.parse(srvIntel.kevAt) > 14 * 864e5)
                  ? "KEV"
                  : "KEV (old)") +
                " " +
                (intel.epssCount || (srvIntel && srvIntel.epssAt) ? "EPSS" : "—")}
            </b>
          </span>
          {(function () {
            var n0 = inbox.badge + unread;
            return (
              <button
                type="button"
                className={"st-k-btn st-inbox" + (n0 ? " has-new" : "")}
                title="Inbox: approvals, notifications, mentions, your requests, SLA due soon"
                aria-label={"Inbox" + (n0 ? ", " + n0 + " new" : "")}
                onClick={function () {
                  inboxStore.set(true);
                }}
              >
                <V.Icon name="message" size={13} />
                {n0 ? <b className="inbox-n">{n0}</b> : null}
              </button>
            );
          })()}
          <button
            type="button"
            className="st-k-btn"
            title="Command palette (Ctrl/⌘ K)"
            onClick={function () {
              pal[1](true);
            }}
          >
            <V.Icon name="search" size={13} />
            <kbd>⌘K</kbd>
          </button>
          <button
            type="button"
            className="st-k-btn"
            title="Keyboard shortcuts (?)"
            aria-label="Keyboard shortcuts"
            onClick={function () {
              kh[1](true);
            }}
          >
            <b className="st-q" aria-hidden="true">
              ?
            </b>
          </button>
          {askOk ? (
            <V.Button
              variant="secondary"
              size="sm"
              icon="sparkles"
              className="st-ai"
              aria-label="Ask VAPTLens Agent AI"
              title="Ask VAPTLens Agent AI"
              onClick={function () {
                setAssistant({});
              }}
            >
              <span className="btn-t">Ask</span>
            </V.Button>
          ) : null}
          <V.Button
            variant="secondary"
            size="sm"
            icon="database"
            className="st-data"
            aria-label="Data"
            title={"Data & workspaces"}
            onClick={function () {
              setDataOpen(true);
            }}
          >
            <span className="btn-t">Data</span>
          </V.Button>
          <V.Button
            variant="primary"
            size="sm"
            icon="upload"
            restricted={readOnly}
            restrictedReason={RO_REASON}
            onClick={function () {
              setUploadOpen(true);
            }}
          >
            Upload scan
          </V.Button>
        </header>
        <main className="main" id="main" tabIndex={-1}>
          {refusals.length ? (
            <V.Banner
              tone="danger"
              title="That change wasn't saved"
              action={
                <V.Button
                  size="sm"
                  variant="primary"
                  onClick={function () {
                    location.reload();
                  }}
                >
                  Reload
                </V.Button>
              }
            >
              {refusals
                .map(function (r) {
                  return r.message;
                })
                .join(" ") +
                " Reload to see what's saved; nothing else in " +
                refusals
                  .map(function (r) {
                    return r.store;
                  })
                  .join(", ") +
                " is saved until you do."}
            </V.Banner>
          ) : null}
          {conflicts.length ? (
            <V.Banner
              tone="danger"
              title="Someone else changed this workspace"
              action={
                <V.Button
                  size="sm"
                  variant="primary"
                  onClick={function () {
                    location.reload();
                  }}
                >
                  Reload
                </V.Button>
              }
            >
              {"Their changes to " +
                conflicts.join(", ") +
                " were saved first, so yours there weren't. Reload to see the latest, then redo your change."}
            </V.Banner>
          ) : null}
          {route === "dashboard" && batches.length ? (
            <button type="button" className="skip-link" onClick={showFindings}>
              Skip to findings
            </button>
          ) : null}
          <ErrorBoundary
            fallback={
              <div
                className="view-crash"
                style={{ padding: "3rem", textAlign: "center" }}
              >
                <h3 style={{ marginBottom: "0.5rem" }}>
                  This view encountered an unexpected error
                </h3>
                <p
                  style={{
                    color: "var(--ink-muted)",
                    marginBottom: "1.5rem",
                    fontSize: "0.875rem",
                  }}
                >
                  Your workspace data remains intact on the server. You can
                  switch to another screen or reload this view.
                </p>
                <V.Button
                  size="sm"
                  variant="primary"
                  onClick={function () {
                    location.reload();
                  }}
                >
                  Reload view
                </V.Button>
              </div>
            }
          >
            {needRows && !fullCtx ? (
              <BigLoading route={route} big={big} err={full.err} />
            ) : batches.length || isPage ? (
              <View {...ctx} {...(needRows ? fullCtx : null)} />
            ) : (
              <NoData {...ctx} />
            )}
          </ErrorBoundary>
        </main>
      </div>
      {hostDrawer ? (
        <HostDrawer
          {...Object.assign(
            {
              key: hostDrawer,
              host: hostDrawer,
              onClose: function () {
                openHost(null);
              },
            },
            ctx,
            {
              assetsNow: assetsNow,
            },
          )}
        />
      ) : null}
      <FindingDrawerHost
        ctx={ctx}
        onClose={function () {
          openFinding(null);
        }}
      />
      {kh[0] ? (
        <ShortcutsHelp
          onClose={function () {
            kh[1](false);
          }}
          onHelp={function () {
            kh[1](false);
            go("help");
          }}
        />
      ) : null}
      <InboxHost
        ctx={ctx}
        items={inbox}
        unread={unread}
        onClose={function (viewed) {
          var n0 = Object.assign({}, seen[0]),
            t0 = nowIso();
          (viewed || []).forEach(function (t) {
            n0[t] = t0;
          });
          seen[1](n0);
        }}
      />
      <DataDrawerHost ctx={ctx} />
      {assistant ? (
        <Assistant
          ctx={ctx}
          init={assistant}
          onClose={function () {
            setAssistant(null);
          }}
        />
      ) : null}
      {pal[0] ? (
        <Palette
          ctx={ctx}
          views={VIEWS}
          pages={PAGES.filter(function (x) {
            return x[0] !== "admin" || isAdmin;
          })}
          onClose={function () {
            pal[1](false);
          }}
          actions={{
            upload: function () {
              if (readOnly) {
                toast({
                  title: "Security Auditors can't import",
                  tone: "info",
                });
                return;
              }
              setUploadOpen(true);
            },
            data: function () {
              setDataOpen(true);
            },
            ask: function () {
              setAssistant({});
            },
            signout: function () {
              signOut("Signed out.").then(function (ok) {
                if (!ok) toast(signOutFailed);
              });
            },
          }}
        />
      ) : null}
      {usersOpen ? (
        <UsersModal
          ctx={ctx}
          onClose={function () {
            um[1](false);
          }}
        />
      ) : null}
      {mp[0] ? (
        <MyPasswordModal
          ctx={ctx}
          me={me}
          onClose={function () {
            mp[1](false);
          }}
        />
      ) : null}
      {uploadOpen ? (
        <Upload
          initialFiles={Array.isArray(uploadOpen) ? uploadOpen : null}
          auto={!!(uploadOpen as any).nessus}
          latestLabel={
            batches.length
              ? batchLabelMap(batches)[batches[batches.length - 1].id] ||
                batches[batches.length - 1].label
              : ""
          }
          hasBatches={batches.length > 0}
          openKeys={(function () {
            /* open findings per host + scanner, so the dialog can warn before a weaker scan closes most of them (D4) */
            var m = {};
            data.forEach(function (f) {
              if (f.batch !== latest || f.lifecycle === "Fixed" || isStandInHost(f.host, f.tool) || isLoopbackHost(f.host)) return;
              sourcesOf(f.tool).forEach(function (src) {
                var ck = coverKey(f.host, f.port, src);
                (m[ck] = m[ck] || []).push(f.key);
              });
            });
            return m;
          })()}
          knownHosts={uniq(
            raw
              .filter(function (x) {
                return !isStandInHost(x.host, x.tool);
              })
              .map(function (x) {
                return x.host;
              }),
          )}
          library={library}
          onClose={function () {
            setUploadOpen(false);
          }}
          onImport={runImport}
          dupOf={dupOf}
          sameScanOf={sameScanOf}
          saving={importing}
        />
      ) : null}
      {/* each toast is its own status/alert region; the container isn't, so nothing is announced twice */}
      <div
        className="toasts"
        onMouseEnter={function () {
          toastPaused.current = true;
        }}
        onMouseLeave={function () {
          toastPaused.current = false;
        }}
        onFocus={function () {
          toastPaused.current = true;
        }}
        onBlur={function () {
          toastPaused.current = false;
        }}
      >
        {toasts.map(function (t) {
          return (
            <V.Toast
              key={t.id}
              title={t.title}
              message={t.message}
              tone={t.tone}
              action={t.action}
              onClose={function () {
                setToasts(function (x) {
                  return x.filter(function (y) {
                    return y.id !== t.id;
                  });
                });
              }}
            />
          );
        })}
      </div>
    </div>
  );
}
