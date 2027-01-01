import { normSev } from "@/lib/data";
import {
  PLUGIN_NS,
  canonTool,
  parseVector,
  sourceOf,
  uniqA,
  vectorScore,
} from "@/lib/engine";
import Papa from "papaparse";

/* ---------- Multi-format scan parsers (all in-browser) ---------- */
export var SCAN_ACCEPT =
  ".csv,.tsv,.txt,.nessus,.xml,.json,.jsonl,.ndjson,.sarif";

export var FORMATS_HELP =
  "Qualys XML · Rapid7 Nexpose XML · Grype JSON · OSV-Scanner JSON · Snyk JSON · CycloneDX SBOM/VEX · OpenVEX · CSV · .nessus · OpenVAS/Greenbone XML · Burp XML · ZAP JSON/XML · Nuclei JSON/JSONL · Nikto JSON/XML · Wapiti JSON · Acunetix XML/JSON/CSV · Dependency-Check JSON · Trivy JSON · SARIF (Semgrep, CodeQL, Snyk…) · Nmap XML";

export function sevFromNum5(n) {
  n = +n;
  return n >= 4
    ? "critical"
    : n === 3
      ? "high"
      : n === 2
        ? "medium"
        : n === 1
          ? "low"
          : "info";
}

export function num(x) {
  var t = String(x == null ? "" : x).trim();
  if (/^\d+,\d+$/.test(t)) t = t.replace(",", ".");
  var v = parseFloat(t);
  return isNaN(v) ? 0 : v;
}
/* direct child only: OpenVAS nests <severity> inside nvt>severities too */

/* direct child only: OpenVAS nests <severity> inside nvt>severities too */
export function kid(el, name) {
  if (!el) return "";
  for (var i = 0; i < el.children.length; i++)
    if (el.children[i].nodeName === name)
      return (el.children[i].textContent || "").trim();
  return "";
}

export function txt(el, sel) {
  if (!el) return "";
  var n = sel ? el.querySelector(sel) : el;
  return n ? (n.textContent || "").trim() : "";
}

export function cvesIn(s) {
  var m = String(s || "").match(/\bCVE-\d{4}-\d{4,}\b/gi);
  return m
    ? Array.from(
        new Set(
          m.map(function (x) {
            return x.toUpperCase();
          }),
        ),
      )
    : [];
}

/* host of a URL or bare host; IPv6 comes back without brackets, matching what the network parsers produce */
export function hostOf(u) {
  var str = String(u || "").trim();
  if (
    /^[0-9a-f:]+(%\w+)?$/i.test(str) &&
    str.indexOf(":") !== str.lastIndexOf(":")
  )
    return str.toLowerCase();
  var br = /^(?:[a-z][a-z0-9+.-]*:\/\/)?\[([0-9a-f:.]+(?:%[\w.-]+)?)\]/i.exec(
    str,
  );
  if (br) return br[1].toLowerCase();
  try {
    var h = new URL(
      /^[a-z][a-z0-9+.-]*:\/\//i.test(str) ? str : "http://" + str,
    ).hostname;
    if (h) return h.toLowerCase();
  } catch (e) {}
  return (
    str.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/:?#]/)[0] ||
    "unknown-host"
  );
}

export function portOf(u) {
  var str = String(u || "").trim();
  if (!str) return null;
  var isBareIpv6 =
    /^[0-9a-f:]+(%\w+)?$/i.test(str) &&
    str.indexOf(":") !== str.lastIndexOf(":");
  if (!isBareIpv6) {
    var m = /(?::(\d{1,5}))(?:[/?#]|$)/.exec(str);
    if (m) {
      var p = parseInt(m[1], 10);
      if (p >= 1 && p <= 65535) return p;
    }
  }
  try {
    var url = new URL(
      /^[a-z][a-z0-9+.-]*:\/\//i.test(str) ? str : "http://" + str,
    );
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(str)) {
      if (url.port) return +url.port;
      if (url.protocol === "https:") return 443;
      if (url.protocol === "http:") return 80;
    }
  } catch (e) {}
  return null;
}

export function pathOf(u) {
  try {
    var x = new URL(u, "http://localhost");
    return x.pathname + x.search;
  } catch (e) {
    return undefined;
  }
}

/* scanner text as plain text: HTML formatting tags go, other words in < > stay ("--workspace <value>", "<script>" in a
   payload: T10), then entities are decoded, so an escaped payload reads as written (T16) */
var FMT_TAGS =
  /<\/?(?:a|abbr|b|big|blockquote|br|center|cite|code|dd|del|div|dl|dt|em|font|h[1-6]|hr|i|img|ins|li|ol|p|pre|s|small|span|strike|strong|sub|sup|table|tbody|td|tfoot|th|thead|tr|tt|u|ul)(?:\s[^<>]*)?\/?>/gi;
var ENTS = { lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", amp: "&" };
/* keepLines: a description keeps its lines (the parsers' "Label: value" lines, a tool's own lists and reports); a line
   the report wrapped mid-sentence (it goes on in lower case) is joined again */
export function strip(s, keepLines?) {
  return String(s || "")
    .replace(FMT_TAGS, " ")
    .replace(/&(lt|gt|quot|apos|nbsp|amp|#\d{1,7}|#x[0-9a-f]{1,6});/gi, function (m, e) {
      if (e[0] !== "#") return ENTS[e.toLowerCase()];
      var c = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : m;
    })
    .replace(keepLines ? /[^\S\n]+/g : /\s+/g, " ")
    .replace(/ ?\n ?/g, "\n")
    .replace(/([^\n])\n(?=[a-z])/g, "$1 ")
    /* a long line that stops without punctuation was wrapped too, unless a list item or a "Label:" line follows */
    /* linear: as one regex ([^\n]{55,}…\n) a long line cost its length squared, and a 2 MB one hung the upload */
    .replace(/\n(?![-*#>\d\n]|[A-Z][A-Za-z ()\/-]{0,40}: )/g, function (m, at, all) {
      return /[A-Za-z0-9,;(-]/.test(all.charAt(at - 1)) && at - all.lastIndexOf("\n", at - 1) > 56 ? " " : m;
    })
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function cwesIn(s) {
  var str = String(s || "").trim();
  var m = str.match(/CWE[-_ ]?(\d{1,5})/gi);
  if (m && m.length) {
    return Array.from(
      new Set(
        m.map(function (x) {
          return "CWE-" + x.replace(/\D/g, "");
        }),
      ),
    );
  }
  if (/^[\d\s,;|]+$/.test(str)) {
    var nums = str.match(/\b\d{1,5}\b/g);
    if (nums && nums.length) {
      return Array.from(
        new Set(
          nums.map(function (x) {
            return "CWE-" + x;
          }),
        ),
      );
    }
  }
  return [];
}

export function row(o) {
  var cwe = []
    .concat(o.cwe || [])
    .map(function (x) {
      x = String(x).trim();
      return /^\d+$/.test(x) ? "CWE-" + x : x.toUpperCase();
    })
    .filter(function (x) {
      return /^CWE-\d+$/.test(x);
    });
  return {
    name: o.name || "Untitled finding",
    host: String(o.host || "unknown-host")
      .trim()
      .toLowerCase(),
    port: o.port ? parseInt(o.port, 10) || null : null,
    sev: o.sev || normSev("", o.cvss),
    cvss: num(o.cvss),
    vector: o.vector ? String(o.vector).trim() : undefined,
    /* a CVSS 4.0 rating given beside the v3 one (AG3): kept as written; the v3 score stays the one scored */
    vector4: /^CVSS:4\.0\//.test(String(o.vector4 || "")) ? String(o.vector4).trim() : undefined,
    cvss4: /^CVSS:4\.0\//.test(String(o.vector4 || "")) && num(o.cvss4) > 0 ? num(o.cvss4) : undefined,
    /* the scanner's own first-seen day (AG5): the finding's age and SLA count from it when it's before the scan */
    seenSince: isoDayOf(o.seenSince),
    cves: (o.cves || [])
      .map(function (c) {
        return String(c).trim().toUpperCase();
      })
      .filter(Boolean),
    cwe: Array.from(new Set(cwe)),
    pluginId: o.pluginId ? String(o.pluginId) : undefined,
    tool: o.tool,
    desc: strip(o.desc, true) || "No description in the export.",
    sol: strip(o.sol) || "See vendor guidance.",
    url: o.url,
    dateHint: o.dateHint || undefined,
    /* the host older imports used for this finding, when the parser now names it better (see migrateKeys) */
    prevHost: o.prevHost ? String(o.prevHost).trim().toLowerCase() : undefined,
    prevPluginId: o.prevPluginId ? String(o.prevPluginId) : undefined,
    prevName: o.prevName ? String(o.prevName) : undefined,
    /* what has no field of its own (I18): the scanner's proof as written (requests, plugin output), its reference
       links, and its own known-exploited / exploit-available / unsupported flags */
    evidence: evidenceOf(o.evidence),
    refs: linksIn(o.refs),
    scanKev: o.scanKev ? true : undefined,
    /* D2: the KEV due date the scanner gives (Nessus cisa-known-exploited "2022/03/17", Grype knownExploited dueDate) */
    scanKevDue: o.scanKev ? isoDayOf(String(o.scanKevDue || "").trim().replace(/\//g, "-")) : undefined,
    scanExploit: o.scanExploit ? true : undefined,
    /* the scanner itself marks it a false positive: imported, then dismissed with this reason (not dropped) */
    scanFp: o.scanFp || undefined,
    eol: o.eol ? true : undefined,
  };
}
function isoDayOf(v) {
  var m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(v || "").trim());
  return m && ymd(m[1], m[2], m[3]) ? m[1] + "-" + m[2] + "-" + m[3] : undefined;
}
function evidenceOf(e) {
  var t = []
    .concat(e || [])
    .map(function (x) {
      return x == null ? "" : String(x).trim();
    })
    .filter(Boolean)
    .join("\n\n");
  return t || undefined;
}
/* every http(s) link in a list or text, once */
export function linksIn(v) {
  var l = (String([].concat(v || []).join("\n")).match(/https?:\/\/[^\s"'<>|]+/gi) || []).map(function (u) {
    return u.replace(/[).,;\]]+$/, "");
  });
  return l.length ? uniqA(l) : undefined;
}
/* labelled lines for facts without a field ("Service: www (tcp)"), skipping empty ones. A description shows line
   breaks as spaces, so there each line ends a sentence; evidence (raw) keeps the value as written */
export function lines(pairs, raw?) {
  return pairs
    .map(function (p) {
      var v = [].concat(p[1] == null ? [] : p[1]).filter(Boolean).join(", ");
      return v ? p[0] + ": " + v + (raw || /[.!?]$/.test(v) ? "" : ".") : "";
    })
    .filter(Boolean)
    .join("\n");
}
function joinText(a, b) {
  return a && b ? a + "\n" + b : a || b || "";
}
/* folding one row into another keeps both rows' proof, links and flags */
export function addExtra(o, r) {
  if (r.evidence && (o.evidence || "").indexOf(r.evidence) < 0)
    o.evidence = o.evidence ? o.evidence + "\n\n" + r.evidence : r.evidence;
  if (r.refs) o.refs = uniqA((o.refs || []).concat(r.refs));
  ["scanKev", "scanExploit", "eol"].forEach(function (k) {
    if (r[k]) o[k] = true;
  });
  if (r.scanKevDue && (!o.scanKevDue || r.scanKevDue < o.scanKevDue)) o.scanKevDue = r.scanKevDue;
  if (!r.scanFp) delete o.scanFp; /* one live result keeps the merged finding open */
}
/* a real calendar date between 1995 and 2100 as yyyy-mm-dd, else null (2026-13-45 and Feb 30 are rejected) */
function ymd(y, m, d) {
  var Y = +y,
    M = +m,
    D = +d;
  if (!(Y >= 1995 && Y <= 2100 && M >= 1 && M <= 12 && D >= 1)) return null;
  var t = new Date(Date.UTC(Y, M - 1, D));
  if (t.getUTCMonth() !== M - 1 || t.getUTCDate() !== D) return null;
  return (
    Y + "-" + String(M).padStart(2, "0") + "-" + String(D).padStart(2, "0")
  );
}

/* ISO date (yyyy-mm-dd) from many timestamp shapes; null when unusable */
export function isoDay(v) {
  if (v == null || v === "") return null;
  if (/^\d{9,11}$/.test(String(v))) v = +v * 1000;
  else if (/^\d{12,14}$/.test(String(v))) v = +v;
  /* a timestamp without a zone is local time: keep its calendar day instead of converting to UTC */
  var sv = String(v);
  /* a bare small number is a count ("Times Detected": 3), not a date: new Date("3") is 2001 (I3) */
  if (/^\d{1,7}$/.test(sv.trim())) return null;
  var m0 =
      /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?)?$/.exec(
        sv,
      );
  if (m0) return ymd(m0[1], m0[2], m0[3]);
  var mc = /^(\d{4})(\d{2})(\d{2})(T\d|$)/.exec(sv);
  if (mc) return ymd(mc[1], mc[2], mc[3]);
  /* day-first vs month-first: dots and dashes are day-first (04.03.2026 = 4 March); slashes are month-first
     (US scanner exports) unless the numbers rule it out (25/03/2026) */
  var dm = /^(\d{1,2})([./-])(\d{1,2})\2(\d{4})(?:[T ,]|$)/.exec(sv);
  if (dm) {
    var a1 = +dm[1],
      a2 = +dm[3],
      dayFirst = dm[2] !== "/" || a1 > 12;
    if (dm[2] === "/" && a2 > 12) dayFirst = false;
    return dayFirst ? ymd(dm[4], a2, a1) : ymd(dm[4], a1, a2);
  }
  var d = new Date(v);
  if (isNaN(d as any)) {
    var m = /(\d{4})(\d{2})(\d{2})T?/.exec(String(v));
    if (m) return ymd(m[1], m[2], m[3]);
  }
  if (isNaN(d as any) || d.getFullYear() < 1995 || d.getFullYear() > 2100)
    return null;
  function p2(n) {
    return String(n).padStart(2, "0");
  }
  return d.getFullYear() + "-" + p2(d.getMonth() + 1) + "-" + p2(d.getDate());
}

/* --- XML --- */

/* --- XML --- */
/* ReportItem fields parseNessus reads itself; any other is kept as a labelled line */
var NESSUS_SHOWN = ["synopsis", "description", "solution", "plugin_output", "see_also", "cve", "cwe", "xref", "attachment",
  "cvss3_base_score", "cvss_base_score", "cvss3_vector", "cvss_vector", "potential_vulnerability", "cisa-known-exploited",
  "cisa_known_exploited", "exploit_available", "exploitability_ease", "metasploit_name", "exploited_by_malware",
  "unsupported_by_vendor", "plugin_name", "snoozed", "cvss4_base_score", "cvss4_vector"];
/* NS3: what Nessus's own triage did to a result, said first in its description: snoozed until a date, or re-rated
   by a rule (the severity attribute differs from the plugin's own risk factor). A result hidden in Nessus carries
   no mark in the export, so it can't be told apart. Nessus also sets severity from its CVSS severity basis (v3/v4)
   while risk_factor stays on v2, so a severity that matches one of the item's own scores is not a rule; a rule
   that sets exactly such a level goes unmarked. */
var NESSUS_RISK = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
var NESSUS_SCORES: any = [["cvss_base_score", 10], ["cvss3_base_score", 9], ["cvss4_base_score", 9]];
function nessusScoreLevel(it, sv) {
  return NESSUS_SCORES.some(function (p) {
    var t = txt(it, p[0]),
      s = +t;
    return t !== "" && !isNaN(s) && (s >= p[1] ? 4 : s >= 7 ? 3 : s >= 4 ? 2 : s > 0 ? 1 : 0) === sv;
  });
}
function nessusTriage(it) {
  var out = [],
    sn = +txt(it, "snoozed");
  if (sn > 0) {
    var until = new Date(sn * 1000);
    out.push("Snoozed in Nessus" + (isNaN(until.getTime()) ? "" : " until " + until.toISOString().slice(0, 10)) + ".");
  }
  var rf = txt(it, "risk_factor").toLowerCase(),
    sv = it.getAttribute("severity");
  if (rf in NESSUS_RISK && /^[0-4]$/.test(sv || "") && NESSUS_RISK[rf] !== +sv && !nessusScoreLevel(it, +sv))
    out.push("Re-rated in Nessus: the plugin rates it " + txt(it, "risk_factor") + ", a severity rule made it " + ["Info", "Low", "Medium", "High", "Critical"][+sv] + ".");
  return out.join(" ");
}
export function parseNessus(doc) {
  var out: any = [],
    uncred = 0,
    snoozedN = 0,
    reratedN = 0,
    feed = "",
    authFail = [];
  /* the scan's own name (N11) */
  var rep = doc.querySelector("Report");
  out.scanName =
    (rep && String(rep.getAttribute("name") || "").trim()) || undefined;
  out.scope = [];
  out.dates = [];
  out.aliases = [];
  doc.querySelectorAll("ReportHost").forEach(function (rh) {
    var host = rh.getAttribute("name");
    var ipTag = rh.querySelector('HostProperties tag[name="host-ip"]');
    if (ipTag) host = ipTag.textContent.trim() || host;
    if (!host) host = "unknown";
    ["host-fqdn", "hostname", "netbios-name"].forEach(function (t) {
      var e = rh.querySelector('HostProperties tag[name="' + t + '"]');
      var v = e && e.textContent.trim().toLowerCase();
      if (v && v !== host.toLowerCase())
        out.aliases.push([v, host.toLowerCase()]);
    });
    var rn = String(rh.getAttribute("name") || "").toLowerCase();
    if (rn && rn !== host.toLowerCase())
      out.aliases.push([rn, host.toLowerCase()]);
    out.scope.push(host);
    var st =
      rh.querySelector('HostProperties tag[name="HOST_START_TIMESTAMP"]') ||
      rh.querySelector('HostProperties tag[name="HOST_START"]');
    if (st) out.dates.push(isoDay(st.textContent.trim()));
    function hp(n) {
      var e = rh.querySelector('HostProperties tag[name="' + n + '"]');
      return e ? e.textContent.trim() : "";
    }
    var cred = hp("Credentialed_Scan");
    if (/^false$/i.test(cred)) uncred++;
    var hostInfo = lines([
      ["Host OS", hp("operating-system")],
      ["MAC address", hp("mac-address").split(/\s+/)],
      ["Credentialed scan", cred ? (/^true$/i.test(cred) ? "yes" : "no") : ""],
    ]);
    rh.querySelectorAll("ReportItem").forEach(function (it) {
      var cv = txt(it, "cvss3_base_score") || txt(it, "cvss_base_score"),
        /* Nessus couldn't confirm it (version check only, N12): labelled as Qualys potential findings are; the name
           isn't part of a Nessus finding's identity */
        pot = /^true$/i.test(txt(it, "potential_vulnerability"));
      out.push(
        row({
          tool: "Tenable Nessus",
          host: host,
          port: it.getAttribute("port"),
          name: it.getAttribute("pluginName") + (pot ? " (potential)" : ""),
          pluginId: "nessus:" + it.getAttribute("pluginID"),
          sev: sevFromNum5(it.getAttribute("severity")),
          cvss: cv,
          vector: txt(it, "cvss3_vector") || txt(it, "cvss_vector") || undefined,
          cvss4: txt(it, "cvss4_base_score"),
          vector4: txt(it, "cvss4_vector"),
          cwe: Array.prototype.map.call(
            it.querySelectorAll("cwe"),
            function (c) {
              return c.textContent;
            },
          ),
          cves: Array.prototype.map.call(
            it.querySelectorAll("cve"),
            function (c) {
              return c.textContent.trim();
            },
          ),
          desc:
            (nessusTriage(it) ? nessusTriage(it) + " " : "") +
            (pot
              ? "Potential vulnerability, not confirmed by Nessus (for example, it matched a version only). "
              : "") +
            /* the synopsis, the full description and the facts the plugin adds (I18) */
            [
              txt(it, "synopsis"),
              txt(it, "description") !== txt(it, "synopsis") ? txt(it, "description") : "",
              lines([
                ["Service", it.getAttribute("svc_name") ? it.getAttribute("svc_name") + " (" + (it.getAttribute("protocol") || "tcp") + "/" + it.getAttribute("port") + ")" : ""],
                ["CISA known exploited", txt(it, "cisa-known-exploited") || (/true/i.test(txt(it, "cisa_known_exploited")) ? "yes" : "")],
                ["Exploit available", /^true$/i.test(txt(it, "exploit_available")) ? "yes" + (txt(it, "exploitability_ease") ? " (" + txt(it, "exploitability_ease") + ")" : "") : ""],
                ["Metasploit module", txt(it, "metasploit_name")],
                ["Used by malware", /^true$/i.test(txt(it, "exploited_by_malware")) ? "yes" : ""],
                ["No longer supported by the vendor", /^true$/i.test(txt(it, "unsupported_by_vendor")) ? "yes" : ""],
                ["Other IDs", Array.prototype.map.call(it.querySelectorAll("xref"), function (x) { return x.textContent.trim(); })],
                ["Plugin family", it.getAttribute("pluginFamily")],
                ["Attachment", Array.prototype.map.call(it.querySelectorAll("attachment"), function (a) {
                  return a.getAttribute("name") + " (" + a.getAttribute("type") + ", " + (a.textContent || "").trim() + ")";
                })],
              ]),
              /* every other field of the item (dates, CPE, temporal scores, VPR, EPSS, IAVA, STIG…), labelled (A9–A15) */
              lines(
                [].filter
                  .call(it.children, function (c) {
                    return NESSUS_SHOWN.indexOf(c.nodeName) < 0 && (c.textContent || "").trim();
                  })
                  .map(function (c) {
                    return [c.nodeName.charAt(0).toUpperCase() + c.nodeName.slice(1).replace(/[_-]+/g, " "), c.textContent.trim()];
                  }),
              ),
              hostInfo,
            ]
              .filter(Boolean)
              .join("\n"),
          sol: txt(it, "solution"),
          evidence: txt(it, "plugin_output"),
          refs: txt(it, "see_also"),
          scanKev: !!(txt(it, "cisa-known-exploited") || /true/i.test(txt(it, "cisa_known_exploited"))),
          scanKevDue: txt(it, "cisa-known-exploited"),
          /* exploit available or exploited by Nessus, a framework module, malware, a default account, or a backdoor
             (A6: a root bind shell showed "no exploit signal") */
          scanExploit:
            !!txt(it, "metasploit_name") ||
            /^backdoors$/i.test(it.getAttribute("pluginFamily") || "") ||
            [].some.call(it.children, function (c) {
              return /exploit|malware|default_account|backdoor/i.test(c.nodeName) && /^true$/i.test((c.textContent || "").trim());
            }),
          eol: /^true$/i.test(txt(it, "unsupported_by_vendor")),
        }),
      );
      out[out.length - 1]._udp = /^udp$/i.test(it.getAttribute("protocol") || "");
      if (+txt(it, "snoozed") > 0) snoozedN++;
      if (/Re-rated in Nessus/.test(nessusTriage(it))) reratedN++;
      /* scan health for the upload card (B1, B2): the plugin feed date, and failed logins */
      var po = txt(it, "plugin_output");
      if (it.getAttribute("pluginID") === "19506") feed = feed || (/Plugin feed version\s*:\s*(\d{8})/.exec(po) || [])[1] || "";
      if (/^(21745|104410|110385|117885)$/.test(it.getAttribute("pluginID") || "") && authFail.indexOf(host) < 0) authFail.push(host);
    });
  });
  var feedDay = feed ? feed.slice(0, 4) + "-" + feed.slice(4, 6) + "-" + feed.slice(6, 8) : "",
    last = out.dates.filter(Boolean).sort().slice(-1)[0],
    age = feedDay && last ? Math.round((Date.parse(last) - Date.parse(feedDay)) / 864e5) : 0;
  out.notes = [
    authFail.length ? "login failed on " + authFail.length + " host" + (authFail.length > 1 ? "s" : "") : "",
    uncred ? "not a credentialed scan on " + uncred + " host" + (uncred > 1 ? "s" : "") + " (local checks not run)" : "",
    age > 30 ? "plugins were " + age + " days old at scan time (feed " + feedDay + ")" : "",
    snoozedN ? snoozedN + " result" + (snoozedN > 1 ? "s" : "") + " snoozed in Nessus (imported, marked)" : "",
    reratedN ? reratedN + " result" + (reratedN > 1 ? "s" : "") + " re-rated by a Nessus rule (marked)" : "",
  ]
    .filter(Boolean)
    .join(" · ") || undefined;
  return udpApart(out);
}

/* the UDP result of a plugin on a port is its own finding, not merged with the TCP one (T15): its rule ID gets
   "/udp". A finding saved under the old shared ID follows it only when the file has no TCP twin; with one, the
   saved notes stay on the TCP finding they were shown with */
export function udpApart(out) {
  var tcp = {};
  out.forEach(function (x) {
    if (!x._udp && x.pluginId) tcp[x.host + "|" + x.port + "|" + x.pluginId] = 1;
  });
  out.forEach(function (x) {
    if (x._udp && x.pluginId) {
      if (!tcp[x.host + "|" + x.port + "|" + x.pluginId]) x.prevPluginId = x.pluginId;
      x.pluginId += "/udp";
    }
    delete x._udp;
  });
  return out;
}

var SEV_ORDER = ["critical", "high", "medium", "low", "info"];
export function parseOpenVAS(doc) {
  var out: any = [];
  out.aliases = [];
  var vh = {};
  /* a stopped or interrupted task reports only part of what it would have found (D4) */
  var run = txt(doc, "scan_run_status");
  if (run && !/^done$/i.test(run))
    out.partial = "OpenVAS says the scan ended as \u201c" + run + "\u201d";
  doc.querySelectorAll("result").forEach(function (r) {
    if (!r.querySelector("nvt")) return;
    var sc = kid(r, "severity"),
      th = kid(r, "threat");
    /* a result overridden as a false positive is kept, marked so (it was dropped) */
    var scanFp = /^false positive$/i.test(th) || +sc === -1 ? "OpenVAS override: false positive" : undefined;
    if (!scanFp && +sc < 0) return;
    if (/^alarm$/i.test(th)) th = "High";
    if (/^debug$/i.test(th)) th = "Log";
    var port = txt(r, "port").split("/")[0] || null;
    var cves = Array.prototype.map
      .call(r.querySelectorAll('ref[type="cve"]'), function (x) {
        return x.getAttribute("id");
      })
      .concat(cvesIn(txt(r, "nvt > cve")));
    var nvt = r.querySelector("nvt");
    /* <host> holds the address as its own text plus <asset/> and <hostname> children: the address alone is the
       host (T2: "172.31.1.88pma46.lab" was a different asset from the same machine in Nmap or Nessus) */
    var he = null,
      host = "";
    for (var i = 0; i < r.children.length; i++)
      if (r.children[i].nodeName === "host") he = r.children[i];
    var hk = he ? he.childNodes || he.children : [];
    for (var j = 0; j < hk.length; j++)
      if (hk[j].nodeName === "#text") host += hk[j].textContent || "";
    host = host.trim().split(/\s/)[0];
    var hn = kid(he, "hostname").toLowerCase();
    if (
      hn &&
      host &&
      hn !== host.toLowerCase() &&
      !out.aliases.some(function (a) {
        return a[0] === hn;
      })
    )
      /* the hostname, and the glued spelling older versions stored, so findings saved under it fold onto this host */
      out.aliases.push(
        [hn, host.toLowerCase()],
        [host.toLowerCase() + hn, host.toLowerCase()],
      );
    /* the NVT's advisory text lives in <tags> as key=value|key=value: summary, insight, impact, affected, detection
       method and often the only fix (T8, I1). The result's own <description> is the test output */
    var tg = {};
    String(txt(r, "nvt > tags") || "")
      .split(/\|(?=[a-z_]+=)/)
      .forEach(function (kv) {
        var i = kv.indexOf("=");
        if (i > 0) tg[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
      });
    function tv(k) {
      var v = tg[k];
      return v && !/^(n\/a|none)$/i.test(v) ? v : "";
    }
    var head = tv("summary"),
      tail = [
        ["Insight", "insight"],
        ["Impact", "impact"],
        ["Affected", "affected"],
        ["Detection method", "vuldetect"],
      ]
        .map(function (x) {
          return tv(x[1]) ? x[0] + ": " + tv(x[1]) : "";
        })
        .filter(Boolean)
        .join("\n");
    function ovDesc(res) {
      return head || tail ? [head, res ? "Detection result: " + res : "", tail].filter(Boolean).join("\n") : res;
    }
    /* Greenbone hides results below 70% detection quality by default: label them, keep them and their QoD (T14) */
    var qod = parseInt(txt(r, "qod > value"), 10),
      qodLow = qod >= 0 && qod < 70,
      qodNote = qodLow
        ? "Detection quality (QoD) " +
          qod +
          "%" +
          (txt(r, "qod > type") ? " (" + txt(r, "qod > type") + ")" : "") +
          ", below Greenbone's 70% default: a likely guess, not a confirmed result. "
        : "";
    var solEl = r.querySelector("nvt > solution"),
      solT = txt(r, "nvt > solution") || tv("solution"),
      solType = tv("solution_type") || (solEl && solEl.getAttribute("type")) || "",
      rawDesc = strip(txt(r, "description"), true);
    var r1 = row({
      tool: "OpenVAS / Greenbone",
      host: host || hn,
      port: port,
      pluginId:
        nvt && nvt.getAttribute("oid")
          ? "oid:" + nvt.getAttribute("oid")
          : undefined,
      vector:
        (txt(r, "nvt > severities > severity > value") || "").indexOf(
          "CVSS:",
        ) === 0
          ? txt(r, "nvt > severities > severity > value")
          : undefined,
      cwe: cwesIn(txt(r, "nvt > tags")),
      name: (txt(r, "nvt > name") || txt(r, "name")) + (qodLow ? " (low detection quality)" : ""),
      /* an overridden result's severity is -1: the NVT's own score stands */
      sev: scanFp ? normSev("", +txt(r, "nvt > cvss_base") || 0) : normSev(th === "Log" ? "info" : th, sc),
      cvss: scanFp ? +txt(r, "nvt > cvss_base") || 0 : sc,
      scanFp: scanFp,
      cves: Array.from(new Set(cves.filter(Boolean))),
      desc: joinText(
        qodNote + ovDesc(rawDesc),
        lines([
          ["Other IDs", Array.prototype.map.call(r.querySelectorAll("nvt > refs > ref"), function (x) {
            var t = x.getAttribute("type") || "";
            return /^(url|cve)$/i.test(t) ? "" : t + " " + x.getAttribute("id");
          })],
        ]),
      ),
      sol: solT ? solT + (solType ? "\nSolution type: " + solType + "." : "") : "",
      refs: Array.prototype.map.call(r.querySelectorAll('nvt > refs > ref[type="url"]'), function (x) {
        return x.getAttribute("id");
      }),
    });
    /* one IP scanned under several virtual hosts reports the same NVT once per hostname, often with different
       pages in the text: one finding per IP, port and NVT that keeps every hostname and each one's text (T2) */
    var gk = r1.host + "|" + (r1.port || "") + "|" + (r1.pluginId || r1.name),
      g = vh[gk];
    if (!g) {
      vh[gk] = {
        row: r1,
        fmt: ovDesc,
        qod: qodNote,
        parts: [{ hn: hn || r1.host, desc: rawDesc, sol: r1.sol }],
      };
      out.push(r1);
      return;
    }
    var e = g.row;
    if (SEV_ORDER.indexOf(r1.sev) < SEV_ORDER.indexOf(e.sev)) e.sev = r1.sev;
    if ((r1.cvss || 0) > (e.cvss || 0)) {
      e.cvss = r1.cvss;
      e.vector = r1.vector || e.vector;
    }
    e.cves = Array.from(new Set(e.cves.concat(r1.cves)));
    e.cwe = Array.from(new Set(e.cwe.concat(r1.cwe)));
    if (!r1.scanFp) delete e.scanFp;
    g.parts.push({ hn: hn || r1.host, desc: rawDesc, sol: r1.sol });
  });
  Object.keys(vh).forEach(function (k) {
    var g = vh[k];
    if (g.parts.length < 2) return;
    var names = Array.from(
      new Set(
        g.parts.map(function (p) {
          return p.hn;
        }),
      ),
    );
    function joined(f) {
      var by = {};
      g.parts.forEach(function (p) {
        (by[p[f]] = by[p[f]] || []).indexOf(p.hn) < 0 && by[p[f]].push(p.hn);
      });
      var ts = Object.keys(by);
      if (ts.length === 1) return ts[0];
      /* several results under one hostname (e.g. the same library at two paths): number them */
      return ts
        .map(function (t, i) {
          return "[" + (names.length > 1 ? by[t].join(", ") : i + 1) + "] " + t;
        })
        .join(" ");
    }
    /* the advisory text once; each hostname's own test output under it */
    if (names.length > 1)
      g.row.desc =
        "Reported for virtual hosts " +
        names.join(", ") +
        ". " +
        g.fmt(joined("desc"));
    else g.row.desc = g.fmt(joined("desc"));
    if (g.qod) g.row.desc = g.qod + g.row.desc;
    if (!g.row.desc) g.row.desc = "No description in the export.";
    g.row.sol = joined("sol");
  });
  /* checks that didn't finish (timed out) never tested their flaw: say so (81 in 12 real files were ignored) */
  var errs = [].filter.call(doc.querySelectorAll("errors > error"), function (e) {
    return e.querySelector("nvt");
  });
  if (errs.length)
    out.notes = (out.notes ? out.notes + " · " : "") +
      errs.length + " checks did not finish (" +
      uniqA(errs.map(function (e) {
        return txt(e, "description").replace(/\.$/, "");
      })).slice(0, 2).join("; ") + "): " +
      uniqA(errs.map(function (e) {
        return kid(e.querySelector("nvt"), "name") + " on " + txt(e, "host");
      })).slice(0, 5).join(", ") + (errs.length > 5 ? "…" : "");
  return out;
}

/* ---- Acunetix: XML (<ScanGroup>), JSON (export.scans) and the Vulnerabilities CSV, one row builder so the three
   exports of one scan give the same findings (AX1-AX9) ---- */
function acxSev(v) {
  var t = String(v == null ? "" : v)
    .trim()
    .toLowerCase();
  /* the CSV and JSON number severities 0 info, 1 low, 2 medium, 3 high, 4 critical (AX1: not a 1-5 scale) */
  if (/^\d$/.test(t))
    return ["info", "low", "medium", "high", "critical"][+t] || "info";
  return t ? normSev(t) : "info";
}
function acxRow(o) {
  var name = String(o.name || "").trim(),
    verified = /\s*\(verified\)$/i.test(name);
  name = name.replace(/\s*\(verified\)$/i, "");
  var target = String(o.target || "").trim();
  if (target && !/^[a-z][a-z0-9+.-]*:\/\//i.test(target))
    target = "http://" + target;
  var aff = String(o.affects || "").trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(aff)) aff = pathOf(aff) || aff;
  var listed = Array.from(new Set(cvesIn(String(o.cveList || "")))).sort(),
    param = String(o.param || "").trim(),
    v3 = String(o.cvss3 || "").trim(),
    s3 = parseFloat(o.cvss3Score),
    s2 = parseFloat(o.cvss2Score);
  var details = strip(o.details);
  return row({
    scanFp: o.fp ? "Acunetix: marked false positive" : undefined,
    tool: "Acunetix",
    host: hostOf(target),
    port: portOf(target),
    url: aff || "/",
    /* the check, its own CVEs (three Bootstrap XSS alerts on one page differ only by CVE) and the parameter */
    pluginId:
      "acunetix:" +
      name.toLowerCase() +
      (listed.length ? ":" + listed.join(",") : "") +
      (param ? "@" + param : ""),
    name: name,
    sev: acxSev(o.sev),
    cvss: s3 > 0 ? s3 : s2 > 0 ? s2 : undefined,
    vector: /^CVSS:3/.test(v3) ? v3 : o.cvss2 ? String(o.cvss2) : undefined,
    vector4: String(o.cvss4 || "").trim() || undefined,
    cvss4: parseFloat(o.cvss4Score),
    seenSince: o.firstSeen || undefined,
    cves: Array.from(new Set(listed.concat(cvesIn(details)))),
    cwe: cwesIn(String(o.cweList || "")),
    dateHint: o.date || undefined,
    desc: [
      strip(o.description, true),
      o.impact ? "Impact: " + strip(o.impact) : "",
      details ? "Details: " + details : "",
      o.detailed ? strip(o.detailed) : "",
      param ? "Parameter: " + param : "",
      o.request ? "Request: " + String(o.request).trim() : "",
      verified ? "Verified by Acunetix." : "",
    ]
      .filter(Boolean)
      .join(" "),
    sol: o.recommendation,
    refs: o.refs,
    evidence: o.response ? "Response:\n" + String(o.response).trim() : undefined,
  });
}
/* AG1/AG2/AG6: no Acunetix export can say a scan was complete. A scan that failed on network errors exports as
   progress 100, not aborted, responsive; and findings marked Fixed or Ignored in Acunetix are left out of the JSON,
   XML and CSV. So every Acunetix import starts as partial: what it found is imported, what's missing is not taken as
   fixed. The user can untick it after checking the scan in Acunetix. */
var ACX_UNSURE =
  "an Acunetix export can't show whether the scan finished (a failed scan exports as complete) and leaves out findings marked Fixed or Ignored in Acunetix, so a finding missing from it isn't proof of a fix. Untick only if Acunetix shows this scan completed and nothing in it is Ignored";
function acxFp(v) {
  return /^(true|1|yes)$/i.test(String(v || "").trim());
}
export function parseAcunetixXml(doc) {
  var out: any = [];
  doc.querySelectorAll("Scan").forEach(function (sc) {
    if (/^true$/i.test(kid(sc, "Aborted")))
      out.partial = "Acunetix says the scan was aborted";
    /* AG4: the target stopped answering (or never did): what wasn't reached isn't fixed */
    else if (/^false$/i.test(kid(sc, "Responsive")) && !out.partial)
      out.partial = "Acunetix says the target wasn't responsive";
    var target = kid(sc, "StartURL"),
      date = kid(sc, "StartTime");
    sc.querySelectorAll("ReportItem").forEach(function (it) {
      var isFp = acxFp(kid(it, "IsFalsePositive"));
      function sub(sel) {
        var e = it.querySelector(sel);
        return e ? (e.textContent || "").trim() : "";
      }
      var cves = Array.prototype.map
        .call(it.querySelectorAll("CVEList > CVE"), function (e) {
          return e.textContent;
        })
        .join(" ");
      var cwes =
        Array.prototype.map
          .call(it.querySelectorAll("CWEList > CWE"), function (e) {
            return e.textContent;
          })
          .join(" ") || kid(it, "CWE");
      out.push(
        acxRow({
          fp: isFp,
          target: target,
          date: date,
          name: kid(it, "Name"),
          affects: kid(it, "Affects"),
          param: kid(it, "Parameter"),
          sev: kid(it, "Severity"),
          details: kid(it, "Details"),
          impact: kid(it, "Impact"),
          description: kid(it, "Description"),
          detailed: kid(it, "DetailedInformation"),
          recommendation: kid(it, "Recommendation"),
          request: sub("TechnicalDetails > Request"),
          refs: txt(it, "References"),
          response: sub("TechnicalDetails > Response"),
          cveList: cves,
          cweList: cwes,
          cvss3: sub("CVSS3 > Descriptor"),
          cvss3Score: sub("CVSS3 > Score"),
          cvss2: sub("CVSS > Descriptor"),
          cvss2Score: sub("CVSS > Score"),
          cvss4: sub("CVSS4 > Descriptor"),
          cvss4Score: sub("CVSS4 > Score"),
        }),
      );
    });
  });
  out.partial = out.partial || ACX_UNSURE;
  return out;
}
export function parseAcunetixJson(j) {
  var out: any = [];
  (j.export.scans || []).forEach(function (sc) {
    var info = sc.info || {},
      types = {};
    if (info.progress != null && +info.progress < 100)
      out.partial = "Acunetix says the scan stopped at " + info.progress + "%";
    else if (info.responsive === false && !out.partial) out.partial = "Acunetix says the target wasn't responsive";
    (sc.vulnerability_types || []).forEach(function (t) {
      if (t && t.vt_id) types[t.vt_id] = t;
    });
    (sc.vulnerabilities || []).forEach(function (v) {
      var vi = (v && v.info) || {},
        t = types[vi.vt_id] || {};
      var isFp = /^false.?positive$/i.test(String(vi.status || ""));
      var tags = [].concat(t.tags || []).join(" ");
      out.push(
        acxRow({
          fp: isFp,
          target: vi.host || info.start_url || info.host,
          date: info.start_date,
          name: vi.name || t.name,
          affects: vi.url || vi.loc_url,
          param: vi.loc_detail,
          sev: t.severity != null ? t.severity : vi.severity,
          details: vi.details,
          impact: t.impact,
          description: t.description,
          detailed: t.long_description,
          recommendation: t.recommendation,
          request: vi.request,
          refs: [].concat(t.references || vi.references || []).map(function (x) {
            return x && (x.href || x.url || x);
          }),
          response: vi.response,
          cveList: tags,
          cweList: tags,
          cvss3: t.cvss3,
          cvss3Score: t.cvss3 ? t.cvss_score : "",
          cvss2: t.cvss2,
          cvss2Score: !t.cvss3 && t.cvss2 ? t.cvss_score : "",
          cvss4: t.cvss4,
          cvss4Score: t.cvss4_score,
          firstSeen: vi.first_seen,
        }),
      );
    });
  });
  out.partial = out.partial || ACX_UNSURE;
  return out;
}
export function parseAcunetixCsv(data) {
  var out: any = [];
  data.forEach(function (r) {
    if (!r || !r.Name) return;
    out.push(
      acxRow({
        fp: acxFp(r.IsFalsePositive),
        target: r.Target,
        name: r.Name,
        affects: r.Affects,
        param: r.Parameter,
        sev: r.Severity,
        details: r["Raw text Details"] || r.Details,
        impact: r.Impact,
        description: r.Description,
        detailed: r["Detailed Information"],
        recommendation: r.Recommendation,
        request: r.Request,
        cveList: r.CVEList,
        cweList: r.CWEList,
        cvss3: r["CVSS3 Descriptor"],
        cvss3Score: r["CVSS3 Score"],
        cvss2: r["CVSS Descriptor"],
        cvss2Score: r["CVSS Score"],
        cvss4: r["CVSS4 Descriptor"],
        cvss4Score: r["CVSS4 Score"],
      }),
    );
  });
  out.partial = ACX_UNSURE;
  return out;
}

export function parseBurp(doc) {
  var out = [];
  doc.querySelectorAll("issue").forEach(function (i) {
    var h = txt(i, "host"),
      sev = txt(i, "severity");
    var isFp = /^false positive$/i.test(sev);
    if (isFp) sev = "Information"; /* Burp gives no other severity for it */
    /* 134217728 is Burp's "extension generated issue": every extension's issues share it, so the name tells them
       apart (N1: an XSS and four others on one page were one "Private IP addresses disclosed") */
    var ty = txt(i, "type"),
      ext = ty === "134217728",
      /* the input Burp names ("The value of the <b>name</b> request parameter / cookie …"): one issue type on two
         inputs of a page is two findings (a High XSS in txtName and a Medium one in a cookie were one) */
      inp =
        /The value of (?:the )?(?:<b>)?([^<\s]{1,100})(?:<\/b>)?\s+(request parameter|cookie|URL path|HTTP header|request header|parameter)/i.exec(
          txt(i, "issueDetail"),
        ),
      at = inp
        ? "@" +
          inp[2].toLowerCase().replace(/^request /, "") +
          ":" +
          inp[1].trim()
        : "";
    out.push(
      row({
        scanFp: isFp ? "Burp: marked false positive" : undefined,
        tool: "Burp Suite",
        host: hostOf(h),
        port: portOf(h),
        url: txt(i, "path"),
        name: txt(i, "name"),
        pluginId: ty
          ? "burp:" +
            ty +
            (ext ? ":" + txt(i, "name").trim().toLowerCase() : "") +
            at
          : undefined,
        prevPluginId: ty && (ext || at) ? "burp:" + ty : undefined,
        cwe: cwesIn(txt(i, "vulnerabilityClassifications")),
        sev: normSev(sev === "Information" ? "info" : sev),
        /* detail and background both, the confidence and the IP; the requests and responses are the proof (I18) */
        desc: [
          txt(i, "issueDetail"),
          txt(i, "issueBackground"),
          lines([["Confidence", txt(i, "confidence")], ["IP address", (i.querySelector("host") || { getAttribute: function () { return ""; } }).getAttribute("ip")]]),
        ]
          .filter(Boolean)
          .join("\n"),
        sol: txt(i, "remediationDetail") || txt(i, "remediationBackground"),
        cves: cvesIn(txt(i, "issueDetail")),
        refs: txt(i, "references") + " " + txt(i, "vulnerabilityClassifications"),
        evidence: Array.prototype.map.call(i.querySelectorAll("requestresponse"), function (rr) {
          return kp(rr, "request")
            .concat(kp(rr, "response"))
            .map(function (e) {
              var t = e.textContent || "";
              return (e.localName === "request" ? "Request" : "Response") + ":\n" + (e.getAttribute("base64") === "true" ? b64Text(t) : t);
            })
            .join("\n\n");
        }),
      }),
    );
  });
  return out;
}

function b64Text(t) {
  try {
    return new TextDecoder().decode(
      Uint8Array.from(atob(String(t).replace(/\s+/g, "")), function (c) {
        return c.charCodeAt(0);
      }),
    );
  } catch (e) {
    return t;
  }
}

/* ZAP rule ID: the alert reference (10049-1, 10049-3…) tells apart alerts of one plugin (D2). Older exports have no
   alertRef (or repeat the plugin ID in it), so there the alert name does (N2: Storable / Non-Storable content, Client / Server error were one) */
function zapRule(ref, pid, name) {
  ref = String(ref || "").trim();
  pid = String(pid || "").trim();
  /* some versions write alertRef = the bare plugin ID, which tells nothing apart */
  if (ref && ref !== pid) return "zap:" + ref;
  if (!pid) return undefined;
  return "zap:" + pid + (name ? ":" + String(name).trim().toLowerCase() : "");
}
/* one ZAP finding per rule, keeping every instance: the alert's own instance list and the URLs of other alert items
   of the same rule (older reports give one item per URL), which the engine would otherwise merge away (I9) */
function zapInst(o) {
  var u = String(o.uri || "").trim();
  if (!u) return "";
  return (
    (o.method ? o.method + " " : "") +
    u +
    (o.param ? " (parameter " + o.param + ")" : "") +
    (o.attack ? " attack: " + String(o.attack).slice(0, 300) : "") +
    (o.evidence ? " evidence: " + String(o.evidence).slice(0, 300) : "")
  );
}
function zapFold(seen, out, r, insts, others) {
  var k = r.host + "|" + (r.port || "") + "|" + r.pluginId,
    g = seen[k];
  if (!g) {
    seen[k] = g = { row: r, insts: [], descs: [r.desc], others: [] };
    out.push(r);
  } else {
    if (SEV_ORDER.indexOf(r.sev) < SEV_ORDER.indexOf(g.row.sev)) g.row.sev = r.sev;
    g.row.cves = Array.from(new Set(g.row.cves.concat(r.cves)));
    if (g.descs.indexOf(r.desc) < 0) g.descs.push(r.desc);
    addExtra(g.row, r);
  }
  insts.forEach(function (x) {
    x = strip(x);
    if (x && g.insts.indexOf(x) < 0) g.insts.push(x);
  });
  /* "other info" (often what was seen on the page), each distinct text once */
  (others || []).forEach(function (x) {
    x = strip(x);
    if (x && g.others.indexOf(x) < 0) g.others.push(x);
  });
}
function zapDone(seen) {
  Object.keys(seen).forEach(function (k) {
    var g = seen[k];
    g.row.desc =
      g.descs.join("\n") +
      (g.others.length ? "\nOther info: " + g.others.join("\n") : "") +
      (g.insts.length ? "\nAffected (" + g.insts.length + "):\n" + g.insts.join("\n") : "");
  });
}

export function parseZapXml(doc) {
  var out = [],
    seen = {};
  doc.querySelectorAll("site").forEach(function (s) {
    var host = s.getAttribute("host") || hostOf(s.getAttribute("name")),
      port = s.getAttribute("port");
    s.querySelectorAll("alertitem").forEach(function (a) {
      var isFp = txt(a, "confidence") === "0";
      var ins = a.querySelectorAll("instances > instance");
      zapFold(
        seen,
        out,
        row({
          scanFp: isFp ? "OWASP ZAP: confidence False Positive" : undefined,
          tool: "OWASP ZAP",
          host: host,
          port: port,
          name: txt(a, "alert") || txt(a, "name"),
          /* the alert reference tells apart alerts that share a plugin (10049-1 Non-Storable, 10049-3 Storable…);
             the page list is not part of the identity (D2). prevPluginId finds findings saved before */
          pluginId: zapRule(
            txt(a, "alertRef"),
            txt(a, "pluginid"),
            txt(a, "alert") || txt(a, "name"),
          ),
          prevPluginId: txt(a, "pluginid")
            ? "zap:" + txt(a, "pluginid")
            : undefined,
          cwe:
            txt(a, "cweid") && txt(a, "cweid") !== "-1"
              ? [txt(a, "cweid")]
              : [],
          sev: ["info", "low", "medium", "high"][+txt(a, "riskcode")] || "info",
          /* ZAP names the CVE in its references (Vulnerable JS Library), T12 */
          cves: cvesIn(txt(a, "reference") + " " + txt(a, "otherinfo")),
          desc: txt(a, "desc"),
          sol: txt(a, "solution"),
          url: pathOf(txt(a, "uri")),
          refs: txt(a, "reference"),
          /* request and response, when the report includes them (I18) */
          evidence: (ins.length ? Array.prototype.slice.call(ins) : [a]).map(function (e) {
            return ["requestheader", "requestbody", "responseheader", "responsebody"]
              .map(function (n) {
                return txt(e, n);
              })
              .filter(Boolean)
              .join("\n");
          }),
        }),
        (ins.length ? Array.prototype.slice.call(ins) : [a]).map(function (e) {
          return zapInst({ uri: txt(e, "uri"), method: txt(e, "method"), param: txt(e, "param"), attack: txt(e, "attack"), evidence: txt(e, "evidence") });
        }),
        [txt(a, "otherinfo")].concat(
          Array.prototype.map.call(ins, function (e) {
            return txt(e, "otherinfo");
          }),
        ),
      );
    });
  });
  zapDone(seen);
  return out;
}

export function parseNiktoXml(doc) {
  var out = [];
  doc.querySelectorAll("scandetails").forEach(function (sd) {
    var host = sd.getAttribute("targethostname") || sd.getAttribute("targetip"),
      port = sd.getAttribute("targetport"),
      ssl = sd.querySelector("ssl"),
      /* test ID, OSVDB, method, the server banner and certificate (I18) */
      hostInfo = lines([
        ["Server banner", sd.getAttribute("targetbanner")],
        ["SSL", ssl ? [ssl.getAttribute("ciphers"), ssl.getAttribute("issuers"), ssl.getAttribute("info")] : ""],
      ]);
    sd.querySelectorAll("item").forEach(function (it) {
      out.push(
        row({
          tool: "Nikto",
          host: host,
          port: port,
          name: txt(it, "description").slice(0, 120),
          sev: "low",
          desc: [
            txt(it, "description"),
            lines([
              ["Nikto test", it.getAttribute("id")],
              ["OSVDB", it.getAttribute("osvdbid") && it.getAttribute("osvdbid") !== "0" ? it.getAttribute("osvdbid") : ""],
              ["Method", it.getAttribute("method")],
            ]),
            hostInfo,
          ]
            .filter(Boolean)
            .join("\n"),
          url: txt(it, "uri"),
          refs: txt(it, "references") + " " + txt(it, "namelink"),
        }),
      );
    });
  });
  return out;
}

export function parseNmap(doc) {
  var out: any = [];
  out.scope = [];
  out.aliases = [];
  var fin = doc.querySelector("runstats > finished");
  if (fin && fin.getAttribute("exit") && fin.getAttribute("exit") !== "success")
    out.partial =
      "Nmap ended with " +
      fin.getAttribute("exit") +
      (fin.getAttribute("errormsg") ? ": " + fin.getAttribute("errormsg") : "");
  doc.querySelectorAll("host").forEach(function (hh) {
    var addr =
      hh.querySelector('address[addrtype="ipv4"]') ||
      hh.querySelector("address");
    var host = addr ? addr.getAttribute("addr") : "unknown-host";
    hh.querySelectorAll("hostnames > hostname").forEach(function (hn) {
      var v = String(hn.getAttribute("name") || "").toLowerCase();
      if (v && v !== host) out.aliases.push([v, host]);
    });
    var hs = hh.querySelector("status");
    if (!hs || hs.getAttribute("state") === "up") out.scope.push(host);
    /* OS detection and the MAC address (I18) */
    var mac = hh.querySelector('address[addrtype="mac"]'),
      osm = hh.querySelector("os > osmatch"),
      hostInfo = lines([
        ["Host OS (Nmap guess)", osm ? osm.getAttribute("name") + " (" + osm.getAttribute("accuracy") + "%)" : ""],
        ["MAC address", mac ? mac.getAttribute("addr") + (mac.getAttribute("vendor") ? " (" + mac.getAttribute("vendor") + ")" : "") : ""],
      ]);
    hh.querySelectorAll("port").forEach(function (p) {
      var st = p.querySelector("state");
      if (!st || st.getAttribute("state") !== "open") return;
      var svc = p.querySelector("service"),
        name = svc
          ? (svc.getAttribute("name") || "") +
            (svc.getAttribute("product")
              ? " (" +
                svc.getAttribute("product") +
                " " +
                (svc.getAttribute("version") || "") +
                ")"
              : "")
          : "";
      var vul = Array.prototype.map
        .call(p.querySelectorAll("script"), function (s) {
          return s.getAttribute("output") || "";
        })
        .join(" ");
      /* vulners lists each CVE with its CVSS score, and *EXPLOIT* where a public exploit exists: the top CVE score
         sets the port's score and severity, instead of every CVE'd port being High with no score (T6) */
      var top = null,
        nEx = (vul.match(/\*EXPLOIT\*/g) || []).length;
      vul.replace(/(CVE-\d{4}-\d{4,})(?:\s|&#x9;)+(\d{1,2}\.\d)\b/gi, function (m, id, sc) {
        if (!top || +sc > top[1]) top = [id.toUpperCase(), +sc];
        return m;
      });
      var cves = cvesIn(vul),
        proto = p.getAttribute("protocol") || "tcp",
        sname = svc ? svc.getAttribute("name") || "" : "";
      var ver = svc
        ? [
            svc.getAttribute("product"),
            svc.getAttribute("version"),
            svc.getAttribute("extrainfo"),
          ]
            .filter(Boolean)
            .join(" ")
        : "";
      /* stable rule ID: port/protocol/service (+ CVEs). The product version lives in the text, so an upgrade
         from OpenSSH 8.2 to 9.6 is the same open port, not a fix plus a new finding */
      out.push(
        row({
          tool: "Nmap",
          host: host,
          port: p.getAttribute("portid"),
          pluginId:
            "nmap:" +
            p.getAttribute("portid") +
            "/" +
            proto +
            ":" +
            (sname || "unknown") +
            (cves.length ? ":" + cves.slice().sort().join(",") : ""),
          name: cves.length
            ? "Vulnerable service: " + name.trim()
            : "Open port " +
              p.getAttribute("portid") +
              "/" +
              p.getAttribute("protocol") +
              " " +
              name.trim(),
          sev: top ? undefined : cves.length ? "high" : "info",
          cvss: top ? top[1] : undefined,
          cves: cves,
          desc:
            (top
              ? "Highest CVSS listed by vulners: " +
                top[1] +
                " (" +
                top[0] +
                ")" +
                (nEx ? "; " + nEx + " public exploit" + (nEx > 1 ? "s" : "") + " listed (*EXPLOIT*)" : "") +
                ". "
              : "") +
            (vul || "Open port found by Nmap service detection.") +
            (ver ? " Service: " + ver + "." : "") +
            "\n" +
            lines([
              ["CPE", svc ? Array.prototype.map.call(svc.querySelectorAll("cpe"), function (c) { return c.textContent.trim(); }) : []],
            ]) +
            (hostInfo ? "\n" + hostInfo : ""),
          scanExploit: nEx > 0,
        }),
      );
    });
    /* host scripts (smb-vuln-ms17-010, smb-vuln-ms08-067, …) aren't tied to a port: each one that reports the
       host VULNERABLE (or likely) is a finding of its own (T3). "false", errors and NOT VULNERABLE are not */
    hh.querySelectorAll("hostscript > script").forEach(function (sc) {
      vulnScript(sc, null);
    });
    /* a port script that says VULNERABLE but names no CVE left only an Info "Open port" (N6: Java RMI remote code
       execution). One with a CVE already makes the port a "Vulnerable service" */
    hh.querySelectorAll("port").forEach(function (p) {
      var st = p.querySelector("state");
      if (!st || st.getAttribute("state") !== "open") return;
      p.querySelectorAll("script").forEach(function (sc) {
        if (!cvesIn(sc.getAttribute("output") || "").length)
          vulnScript(sc, p.getAttribute("portid"));
      });
    });
    function vulnScript(sc, port) {
      var o = String(sc.getAttribute("output") || "").replace(/&#xa;/gi, "\n");
      if (!/State:\s*(LIKELY\s+)?VULNERABLE/i.test(o)) return;
      var id = sc.getAttribute("id") || "script",
        lines = o
          .split("\n")
          .map(function (l) {
            return l.trim();
          })
          .filter(Boolean),
        at = lines.findIndex(function (l) {
          return /VULNERABLE:$/i.test(l);
        }),
        title =
          at >= 0 && lines[at + 1] && !/^State:/i.test(lines[at + 1])
            ? lines[at + 1]
            : id,
        risk = (o.match(/Risk factor:\s*(\w+)/i) || [])[1],
        cv = cvesIn(o);
      out.push(
        row({
          tool: "Nmap",
          host: host,
          port: port,
          pluginId: "nmap-script:" + id,
          name: title,
          /* the script's own risk factor; else a CVE'd flaw or remote code execution is high, others medium */
          sev: risk
            ? normSev(risk)
            : cv.length || /remote code execution|\bRCE\b/i.test(o)
              ? "high"
              : "medium",
          cves: cv,
          desc: lines.join("\n") + "\n(Nmap script " + id + ")" + (hostInfo ? "\n" + hostInfo : ""),
        }),
      );
    }
  });
  return out;
}

/* --- JSON --- */

/* --- JSON --- */
export function parseNucleiObj(o) {
  var info = o.info || {},
    cl = info.classification || {};
  var cve = []
    .concat(cl["cve-id"] || [])
    .filter(Boolean)
    .map(function (x) {
      return String(x).toUpperCase();
    });
  var at = o["matched-at"] || o.matched || o.host || "",
    /* one template, several checks (N16: six missing headers were one "HTTP Missing Security Headers"): the matcher
       is part of the identity and the name; prevPluginId/prevName find findings saved before */
    mn = String(o["matcher-name"] || "").trim(),
    nm = info.name || o["template-id"];
  return row({
    tool: "Nuclei",
    pluginId: o["template-id"]
      ? "nuclei:" + o["template-id"] + (mn ? ":" + mn : "")
      : undefined,
    prevPluginId:
      mn && o["template-id"] ? "nuclei:" + o["template-id"] : undefined,
    prevName: mn ? nm : undefined,
    vector: cl["cvss-metrics"],
    cwe: [].concat(cl["cwe-id"] || []),
    dateHint: o.timestamp,
    host: o.host
      ? hostOf(
          String(o.host).indexOf("://") > 0
            ? String(o.host)
            : "http://" + o.host,
        )
      : hostOf(at),
    port: o.port || portOf(at),
    url: pathOf(at),
    name: mn ? nm + " · " + mn : nm,
    sev: normSev(info.severity),
    cvss: cl["cvss-score"],
    cves: cve,
    desc: info.description || o["matcher-name"],
    sol: info.remediation,
    /* what matched and how to replay it (I18) */
    evidence: [
      lines([["Matched at", at], ["Extracted", o["extracted-results"]]], true),
      o.request ? "Request:\n" + o.request : "",
      o.response ? "Response:\n" + o.response : "",
      o["curl-command"] ? "curl: " + o["curl-command"] : "",
    ],
    refs: info.reference,
  });
}

export function parseZapJson(j) {
  var out: any = [],
    seen = {};
  [].concat(j.site || []).forEach(function (s) {
    var host = s["@host"] || hostOf(s["@name"]),
      port = s["@port"];
    [].concat(s.alerts || []).forEach(function (a) {
      var isFp = String(a.confidence) === "0";
      zapFold(
        seen,
        out,
        row({
          scanFp: isFp ? "OWASP ZAP: confidence False Positive" : undefined,
          tool: "OWASP ZAP",
          host: host,
          port: port,
          name: a.alert || a.name,
          /* see parseZapXml (D2) */
          pluginId: zapRule(a.alertRef, a.pluginid, a.alert || a.name),
          prevPluginId: a.pluginid ? "zap:" + a.pluginid : undefined,
          cwe: a.cweid && a.cweid !== "-1" ? [a.cweid] : [],
          sev: ["info", "low", "medium", "high"][+a.riskcode] || "info",
          cves: cvesIn(String(a.reference || "") + " " + String(a.otherinfo || "")),
          desc: a.desc,
          sol: a.solution,
          refs: a.reference,
          evidence: [].concat(a.instances || []).map(function (e) {
            return [e["request-header"], e["request-body"], e["response-header"], e["response-body"]].filter(Boolean).join("\n");
          }),
          url:
            a.instances && a.instances[0]
              ? pathOf(a.instances[0].uri)
              : undefined,
        }),
        [].concat(a.instances || []).map(zapInst),
        [a.otherinfo].concat(
          [].concat(a.instances || []).map(function (e) {
            return e && e.otherinfo;
          }),
        ),
      );
    });
  });
  zapDone(seen);
  /* ZAP 2.16+ "insights": scan health past its thresholds (92% server errors, network failures, errors logged)
     says how far the results can be trusted; the informational statistics are left out */
  var ins = [].concat(j.insights || []).filter(function (x) {
    return x && x.reason && !/^informational$/i.test(x.reason);
  });
  if (ins.length)
    out.notes = "ZAP scan health: " + ins.map(function (x) {
      return String(x.description || x.key).replace(/ - see the zap\.log file for details$/, "") + ": " + x.statistic +
        (/^percentage/i.test(x.description || "") ? "%" : "") + (x.site ? " on " + x.site : "") +
        (/^exceeded/i.test(x.reason) ? " (" + x.reason.toLowerCase() + " threshold)" : "");
    }).join("; ");
  return out;
}

export function parseNiktoJson(j) {
  var out = [];
  [].concat(j).forEach(function (t) {
    (t.vulnerabilities || []).forEach(function (v) {
      out.push(
        row({
          tool: "Nikto",
          host: t.host || t.ip,
          port: t.port,
          name: String(v.msg || v.id).slice(0, 120),
          sev: "low",
          desc: joinText(
            v.msg,
            lines([
              ["Nikto test", v.id],
              ["OSVDB", v.OSVDB && String(v.OSVDB) !== "0" ? v.OSVDB : ""],
              ["Method", v.method],
              ["Server banner", t.banner],
            ]),
          ),
          url: v.url,
          refs: v.references,
        }),
      );
    });
  });
  return out;
}

export function parseWapiti(j) {
  var out: any = [],
    seen = {},
    target = (j.infos && j.infos.target) || "";
  /* anomalies (server errors, resource consumption) have the same entries as vulnerabilities (N13); so do additionals
     (fingerprinted software, HTTP methods: level 0, Info), which were left out */
  [j.vulnerabilities || {}, j.anomalies || {}, j.additionals || {}].forEach(function (secs) {
    Object.keys(secs).forEach(function (cat) {
      (secs[cat] || []).forEach(function (v) {
        /* the parameter is part of what was found (T7: injection points p and pp on one page were one finding);
         prevName finds findings saved before, when Wapiti rows had no rule ID */
        var prm = String(v.parameter || "").trim(),
          r = row({
            tool: "Wapiti",
            host: hostOf(target) || "unknown-host",
            port: portOf(target),
            name: prm ? cat + " · " + prm : cat,
            pluginId: "wapiti:" + cat.toLowerCase() + (prm ? "@" + prm : ""),
            prevName: cat,
            sev:
              v.level >= 4
                ? "critical"
                : v.level === 3
                  ? "high"
                  : v.level === 2
                    ? "medium"
                    : v.level === 1
                      ? "low"
                      : "info",
            desc: (v.info || "") + (prm ? " Parameter: " + prm + "." : ""),
            /* the request whole (it was cut at 2,000 characters), with its method and curl command (I18) */
            evidence: [
              lines([["Method", v.method], ["Path", v.path]], true),
              v.http_request ? "Request:\n" + v.http_request : "",
              v.curl_command ? "curl: " + v.curl_command : "",
            ],
            refs: ((j.classifications || {})[cat] || {}).ref ? Object.values((j.classifications || {})[cat].ref) : undefined,
            cves: cvesIn(v.info),
            /* the fix and references are per category, in "classifications" (I5) */
            sol: (function (c) {
              var refs = c && c.ref && typeof c.ref === "object" ? Object.keys(c.ref).map(function (k) {
                return k + ": " + c.ref[k];
              }) : [];
              return ((c && c.sol) || "") + (refs.length ? " References: " + refs.join("; ") : "");
            })((j.classifications || {})[cat]),
            url: v.path,
          }),
          /* one check repeated on one page (other cookies, CVEs, CSP directives): one finding keeping every text */
          k =
            r.pluginId +
            "|" +
            String(r.url || "")
              .split("?")[0]
              .replace(/\/+$/, ""),
          o = seen[k];
        if (!o) {
          seen[k] = r;
          return out.push(r);
        }
        if (SEV_ORDER.indexOf(r.sev) < SEV_ORDER.indexOf(o.sev)) o.sev = r.sev;
        o.cves = Array.from(new Set(o.cves.concat(r.cves)));
        if (o.desc.indexOf(r.desc) < 0) o.desc += "\n" + r.desc;
        addExtra(o, r);
      });
    });
  });
  /* Wapiti 3.2+ leaves out repeats beyond its limit and gives only their number per category: say so */
  var sup = j.suppressed_findings && typeof j.suppressed_findings === "object" ? j.suppressed_findings : {},
    supN = Object.keys(sup).reduce(function (t, k) {
      return t + (+sup[k] || 0);
    }, 0);
  if (supN)
    out.notes = "Wapiti left out " + supN + " repeated results (" + Object.keys(sup).map(function (k) {
      return k + " " + sup[k];
    }).join(", ") + "); only their number is in the file";
  return out;
}

/* Dependency-Check gives the CVSS v3 metrics one by one (attackVector "NETWORK"…); each value's first letter is the vector's */
function dcVector(c) {
  var m = [["AV", "attackVector"], ["AC", "attackComplexity"], ["PR", "privilegesRequired"], ["UI", "userInteraction"],
    ["S", "scope"], ["C", "confidentialityImpact"], ["I", "integrityImpact"], ["A", "availabilityImpact"]];
  if (!m.every(function (x) { return c[x[1]]; })) return undefined;
  return "CVSS:" + (/^3\.[01]$/.test(c.version) ? c.version : "3.1") + "/" + m.map(function (x) {
    return x[0] + ":" + String(c[x[1]]).charAt(0).toUpperCase();
  }).join("/");
}
export function parseDepCheck(j) {
  var out = [],
    proj = (j.projectInfo && j.projectInfo.name) || "application";
  (j.dependencies || []).forEach(function (d) {
    (d.vulnerabilities || []).forEach(function (v) {
      var sc = (v.cvssv3 && v.cvssv3.baseScore) || (v.cvssv2 && v.cvssv2.score);
      out.push(
        row({
          tool: "Dependency-Check",
          host: proj,
          pluginId: "dc:" + d.fileName + ":" + v.name,
          name: d.fileName + " · " + v.name,
          sev: normSev(v.severity, sc),
          cvss: sc,
          vector: v.cvssv3 ? v.cvssv3.vectorString || dcVector(v.cvssv3) : undefined,
          cwe: [].concat(v.cwes || []).map(function (c) {
            return String(c).replace(/^CWE-?/i, "");
          }),
          cves: cvesIn(v.name),
          desc: joinText(
            v.description,
            lines([
              ["Vulnerable software", [].concat(v.vulnerableSoftware || []).map(function (x) {
                return (x && x.software && (x.software.id || x.software)) || x;
              }).filter(function (x) { return typeof x === "string"; })],
            ]),
          ),
          sol: "Upgrade " + d.fileName + " to a fixed version.",
          /* where the file is (two copies of one jar are one finding, I18) and the references */
          evidence: lines([["File", d.filePath], ["Package", [].concat(d.packages || []).map(function (x) { return x && x.id; })]], true),
          refs: [].concat(v.references || []).map(function (x) {
            return x && x.url;
          }),
        }),
      );
    });
  });
  return out;
}

export function parseTrivy(j) {
  var byPid = {};
  var out = [],
    artFull = j.ArtifactName || "image",
    art = imageName(artFull);
  (j.Results || []).forEach(function (r) {
    (r.Vulnerabilities || []).forEach(function (v) {
      /* score and vector from the same source (NVD first, then the vendor), never mixed */
      /* newest CVSS version first, then the source Trivy took the severity from, then NVD */
      var srcs = v.CVSS
        ? Object.keys(v.CVSS)
            .map(function (k) {
              var c = v.CVSS[k];
              if (!c || typeof c !== "object") return null;
              var o: any = c.V40Score
                ? {
                    s: c.V40Score,
                    v: c.V40Vector,
                    ver: 4,
                  }
                : c.V3Score
                  ? {
                      s: c.V3Score,
                      v: c.V3Vector,
                      ver: 3,
                    }
                  : c.V2Score
                    ? {
                        s: c.V2Score,
                        v: c.V2Vector,
                        ver: 2,
                      }
                    : null;
              if (o)
                o.rank =
                  o.ver * 10 +
                  (k === v.SeveritySource ? 2 : k === "nvd" ? 1 : 0);
              return o;
            })
            .filter(Boolean)
            .sort(function (a, b) {
              return (b as any).rank - (a as any).rank;
            })
        : [];
      var sc = srcs.length ? srcs[0].s : 0,
        vec = srcs.length ? srcs[0].v : undefined;
      out.push(
        row({
          tool: "Trivy",
          host: art,
          name:
            v.PkgName +
            " " +
            v.InstalledVersion +
            " · " +
            (v.Title || v.VulnerabilityID),
          sev: normSev(v.Severity, sc),
          cvss: sc,
          vector: vec,
          cwe: v.CweIDs || [],
          pluginId: "trivy:" + v.VulnerabilityID + ":" + v.PkgName,
          cves: cvesIn(v.VulnerabilityID),
          desc: joinText(
            (v.Description || v.VulnerabilityID) + (artFull !== art ? " Image: " + artFull + "." : ""),
            lines([["Published", v.PublishedDate], ["Data source", v.DataSource && (v.DataSource.Name || v.DataSource.ID)]]),
          ),
          sol: v.FixedVersion
            ? "Upgrade " + v.PkgName + " to " + v.FixedVersion + "."
            : "No fixed version yet.",
          /* which target and file it is in (one image can hold a package in several places, I18) */
          evidence: lines([["Found in", [r.Target, v.PkgPath].filter(Boolean).join(" › ")], ["Package", v.PkgIdentifier && v.PkgIdentifier.PURL]], true),
          refs: [v.PrimaryURL].concat(v.References || []),
        }),
      );
    });
    /* secrets and failed configuration checks are findings too (I8). One per rule and file, every line kept, so a
       moved line isn't a "fix" plus a new finding; Trivy masks the secret itself in Match */
    var tgt = r.Target || "";
    function fold(pid, o, line) {
      var e = byPid[pid];
      if (!e) {
        e = byPid[pid] = row(Object.assign({ tool: "Trivy", host: art, pluginId: pid }, o, { desc: line }));
        out.push(e);
        return;
      }
      if (SEV_ORDER.indexOf(e.sev) > SEV_ORDER.indexOf(o.sev)) e.sev = o.sev;
      e.desc += "\n" + strip(line);
    }
    (r.Secrets || []).forEach(function (sc) {
      fold(
        "trivy-secret:" + (sc.RuleID || sc.Title) + ":" + tgt,
        { name: "Secret: " + (sc.Title || sc.RuleID) + " in " + tgt, sev: normSev(sc.Severity), sol: "Remove the secret from " + tgt + ", rotate it, and keep secrets out of the code." },
        (sc.Category ? sc.Category + " secret" : "Secret") + " in " + tgt + " line " + sc.StartLine + (sc.Match ? ": " + String(sc.Match).slice(0, 300) : ""),
      );
    });
    (r.Misconfigurations || []).forEach(function (m) {
      if (m.Status && m.Status !== "FAIL") return;
      var cm = m.CauseMetadata || {};
      fold(
        "trivy-config:" + (m.AVDID || m.ID) + ":" + tgt,
        { name: (m.ID ? m.ID + " " : "") + (m.Title || "Misconfiguration") + " in " + tgt, sev: normSev(m.Severity), sol: m.Resolution || "", url: (m.References || [])[0] },
        (m.Description || "") + (m.Message ? " " + m.Message : "") + (cm.StartLine ? " (" + tgt + " line " + cm.StartLine + (cm.EndLine && cm.EndLine !== cm.StartLine ? "-" + cm.EndLine : "") + ")" : ""),
      );
    });
  });
  return foldVersions(out);
}

export function parseSarif(j) {
  var out: any = [],
    seen = Object.create(null),
    supOf = Object.create(null);
  (j.runs || []).forEach(function (run) {
    var tool = canonTool((run.tool && run.tool.driver && run.tool.driver.name) || "SARIF");
    var rules = Object.create(null);
    ((run.tool && run.tool.driver && run.tool.driver.rules) || []).forEach(
      function (r) {
        rules[r.id] = r;
      },
    );
    var repo = String(
      (run.versionControlProvenance &&
        run.versionControlProvenance[0] &&
        run.versionControlProvenance[0].repositoryUri) ||
        "",
    );
    /* the repository with its owner (acme/shop and other/shop are two projects); before, only the last part was kept
       (prevHost lets the import move saved findings over); no repository → the source root, else the tool name,
       a stand-in the upload dialog asks a project name for */
    var repoPath = repo
      .replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "")
      .replace(/^[^@/]+@[^:/]+:/, "")
      .replace(/[?#].*$/, "")
      .replace(/\/+$/, "")
      .replace(/\.git$/, "")
      .replace(/^\/+/, "");
    var legacy = repo
      ? hostOf(repo) +
        (repo.split("/").slice(-1)[0]
          ? "/" +
            repo
              .replace(/\.git$/, "")
              .split("/")
              .slice(-1)[0]
          : "")
      : (tool || "repository").toLowerCase();
    var srcRoot = String(
      (run.originalUriBaseIds &&
        run.originalUriBaseIds.SRCROOT &&
        run.originalUriBaseIds.SRCROOT.uri) ||
        "",
    )
      .replace(/^file:\/\//i, "")
      .replace(/\/+$/, "");
    var host = repo
      ? hostOf(repo) + (repoPath ? "/" + repoPath : "")
      : srcRoot || (tool || "repository").toLowerCase();
    (run.results || []).forEach(function (res) {
      if (res.baselineState === "absent") return;
      /* a result suppressed in the source is kept, marked not affected with its reason, instead of dropped
         (all 10 results of 3 real Semgrep files vanished with no message); a rejected suppression is no suppression */
      var sup = (res.suppressions || []).filter(function (x) {
        return x && x.status !== "rejected";
      })[0];
      var rule = rules[res.ruleId] || {},
        props = rule.properties || {};
      var rawSs =
        props["security-severity"] != null
          ? props["security-severity"]
          : (res.properties || {})["security-severity"];
      var ss = rawSs != null && String(rawSs).trim() !== "" ? num(rawSs) : null;
      var loc =
        res.locations && res.locations[0] && res.locations[0].physicalLocation;
      var file = loc && loc.artifactLocation ? loc.artifactLocation.uri : "";
      var line = loc && loc.region ? loc.region.startLine : null;
      var lvl =
        res.level ||
        (rule.defaultConfiguration && rule.defaultConfiguration.level) ||
        "warning";
      var fpr = res.partialFingerprints || res.fingerprints || null,
        fpv = fpr ? fpr[Object.keys(fpr)[0]] : null,
        col = loc && loc.region ? loc.region.startColumn : null,
        msg = (res.message && (res.message.text || res.message.markdown)) || "",
        at = file + (line ? ":" + line + (col ? ":" + col : "") : ""),
        r = row({
          tool: tool,
          host: host,
          prevHost:
            legacy.toLowerCase() !== host.toLowerCase() ? legacy : undefined,
          name:
            (rule.shortDescription && rule.shortDescription.text) || res.ruleId,
          pluginId:
            "sarif:" + res.ruleId + ":" + file + ":" + (fpv || line || ""),
          cwe: cwesIn(
            JSON.stringify(props.tags || []) +
              " " +
              JSON.stringify(props.cwe || ""),
          ),
          sev:
            ss !== null
              ? normSev("", ss)
              : lvl === "error"
                ? "high"
                : lvl === "warning"
                  ? "medium"
                  : lvl === "none"
                    ? "info"
                    : "low",
          cvss: ss !== null ? ss : 0,
          cves: cvesIn(
            JSON.stringify(props.tags || []) +
              " " +
              (res.ruleId || "") +
              " " +
              ((res.message && (res.message.text || res.message.markdown)) || ""),
          ),
          desc: joinText(
            (msg ||
              (rule.shortDescription && rule.shortDescription.text) ||
              (rule.fullDescription && rule.fullDescription.text) ||
              "") + (file ? " (" + at + ")" : ""),
            /* the rule's full description too (I18) */
            msg && rule.fullDescription && rule.fullDescription.text !== msg ? rule.fullDescription.text : "",
          ),
          refs: [rule.helpUri].concat(props.references || []),
          /* the code, other locations and the data-flow steps (I18) */
          evidence: (function () {
            function where(l) {
              var pl = (l && l.physicalLocation) || {},
                u = (pl.artifactLocation && pl.artifactLocation.uri) || "",
                ln = pl.region && pl.region.startLine;
              return u + (ln ? ":" + ln : "") + (l && l.message && l.message.text ? " " + l.message.text : "");
            }
            var snip = loc && loc.region && loc.region.snippet && loc.region.snippet.text;
            return [
              snip ? at + ":\n" + snip : "",
              lines([["Other locations", (res.locations || []).slice(1).concat(res.relatedLocations || []).map(where)]], true),
              (res.codeFlows || [])
                .map(function (cf) {
                  return (cf.threadFlows || [])
                    .map(function (tf) {
                      return (tf.locations || [])
                        .map(function (x, i) {
                          return i + 1 + ". " + where(x.location);
                        })
                        .join("\n");
                    })
                    .join("\n");
                })
                .filter(Boolean)
                .map(function (t) {
                  return "Data flow:\n" + t;
                })
                .join("\n\n"),
            ];
          })(),
          /* the fix: help text; ZAP puts it in properties.solution (text or {text}); Snyk Code and Dependency-Check
             give help only as markdown (N4) */
          sol:
            (rule.help && rule.help.text) ||
            (props.solution &&
              (props.solution.text ||
                (typeof props.solution === "string" ? props.solution : ""))) ||
            (rule.help && rule.help.markdown
              ? String(rule.help.markdown)
                  .replace(/^#{1,6}\s*/gm, "")
                  .replace(/\[([^\]]*)\]\(([^)\s]*)\)/g, "$1 ($2)")
              : ""),
          url: file || undefined,
          /* imported, then dismissed for this finding alone; "under review" isn't a decision yet */
          scanFp:
            sup && sup.status !== "underReview"
              ? "Suppressed in the source" + (sup.kind ? " (" + sup.kind + ")" : "") + (sup.justification ? ": " + sup.justification : "")
              : undefined,
        }),
        /* one rule on one line at several columns (minified code) is one finding: keep every column and message
           (N7: 94 CodeQL results showed as 46, 19 of the lost ones with their own text) */
        k = r.host + "|" + r.pluginId,
        o = seen[k];
      if (!o) {
        seen[k] = r;
        return out.push(r);
      }
      if (SEV_ORDER.indexOf(r.sev) < SEV_ORDER.indexOf(o.sev)) o.sev = r.sev;
      if ((r.cvss || 0) > (o.cvss || 0)) o.cvss = r.cvss;
      o.cves = Array.from(new Set(o.cves.concat(r.cves)));
      o.desc += "\n" + (msg || r.name) + " (" + at + ")";
      addExtra(o, r);
    });
  });
  return out;
}
/* CycloneDX 1.4+ (SBOM with vulnerabilities, or a VEX document) */

/* CycloneDX 1.4+ (SBOM with vulnerabilities, or a VEX document) */
export function parseCycloneDx(j) {
  var mc = (j.metadata && j.metadata.component) || null;
  var out: any = [],
    comps = Object.create(null),
    cpath = Object.create(null),
    cinfo = Object.create(null),
    app0 = (mc && mc.name + (mc.version ? "@" + mc.version : "")) || "sbom",
    /* UX1: a container image is named as Trivy and Grype name it (imageName: no tag, no digest), so one image is one
       asset whichever scanner reported it (the labs showed "dolevf/dvga" and "dolevf/dvga:latest"); findings saved
       under the old name move over (prevHost) */
    app = mc && mc.type === "container" && mc.name ? imageName(mc.name) : app0,
    prevApp = app !== app0 ? app0 : undefined;
  (function walk(list) {
    (list || []).forEach(function (c) {
      comps[c["bom-ref"] || c.purl || c.name] =
        c.name + (c.version ? " " + c.version : "");
      /* where the package was found (Trivy FilePath/PkgPath, Syft location paths): copies of one package differ here */
      cpath[c["bom-ref"] || c.purl || c.name] = (c.properties || [])
        .filter(function (p) {
          return p && /(^|:)(FilePath|PkgPath)$|:location:\d+:path$/i.test(p.name || "") && p.value;
        })
        .map(function (p) {
          return String(p.value);
        });
      cinfo[c["bom-ref"] || c.purl || c.name] = lines([
        ["Package", c.purl],
        ["Licence", [].concat(c.licenses || []).map(function (l) {
          return (l && (l.expression || (l.license && (l.license.id || l.license.name)))) || "";
        })],
      ]);
      walk(c.components);
    });
  })(j.components);
  out.vex = [];
  (j.vulnerabilities || []).forEach(function (v) {
    var rt =
      (v.ratings || []).slice().sort(function (a, b) {
        return (b.score || 0) - (a.score || 0);
      })[0] || {};
    var an = v.analysis || {},
      id = v.id || "";
    var affects = (v.affects || []).map(function (a) {
      return comps[a.ref] || a.ref;
    });
    /* one finding per package version, listing every place it was found (two copies of one jar were two identical
       rows, merged later with the path that told them apart lost) */
    var pathsOf = function (aff) {
      return uniqA(
        [].concat.apply(
          [],
          (v.affects || [])
            .filter(function (a) {
              return (comps[a.ref] || a.ref) === aff;
            })
            .map(function (a) {
              return cpath[a.ref] || [];
            }),
        ),
      );
    };
    var st = an.state || "";
    if (st)
      (affects.length ? affects : [app]).forEach(function (pr) {
        out.vex.push({
          cve: id.toUpperCase(),
          status: st,
          justification: an.justification || "",
          detail: an.detail || "",
          product: pr,
        });
      });
    if (/not_affected|false_positive|resolved/.test(st)) return;
    (affects.length ? uniqA(affects) : [null]).forEach(function (aff) {
      out.push(
        row({
          tool: "CycloneDX",
          evidence: aff ? lines([["Found in", pathsOf(aff)]], true) : undefined,
          host: app,
          prevHost: prevApp,
          name:
            (aff ? aff + " · " : "") +
            (v.description ? v.description.split(/\.(?=\s|$)|\n/)[0].slice(0, 80) : id),
          pluginId: "cdx:" + id + ":" + (aff || ""),
          sev: normSev(rt.severity, rt.score),
          cvss: rt.score,
          vector: rt.vector,
          cves: cvesIn(id + " " + JSON.stringify(v.references || [])),
          cwe: (v.cwes || []).map(String),
          desc: [
            v.detail || v.description || id,
            v.detail && v.description && v.detail !== v.description ? v.description : "",
            lines([["Source", v.source && v.source.name]]),
            aff ? cinfo[(v.affects || []).filter(function (a) { return (comps[a.ref] || a.ref) === aff; }).map(function (a) { return a.ref; })[0]] : "",
          ]
            .filter(Boolean)
            .join("\n"),
          refs: [v.source && v.source.url]
            .concat((v.references || []).map(function (r) { return r && r.source && r.source.url; }))
            .concat((v.advisories || []).map(function (a) { return a && a.url; })),
          sol:
            v.recommendation ||
            (an.response
              ? "Response: " + [].concat(an.response).join(", ")
              : "Upgrade the affected component."),
        }),
      );
    });
  });
  return out;
}

export function parseOpenVex(j) {
  var out = [],
    at = j.timestamp || null;
  (j.statements || []).forEach(function (s) {
    /* the flaw by any advisory ID (CVE, GHSA, GO, RUSTSEC, PYSEC…) plus its aliases (N17: only CVE names were read) */
    var vul = s.vulnerability,
      ids = []
        .concat(
          vul && typeof vul === "object" ? [vul.name, vul["@id"]].concat(vul.aliases || []) : [vul],
        )
        .map(function (x) {
          var m = /\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|[A-Z]{2,10}-\d{4}-\d{2,})\b/i.exec(String(x || ""));
          return m ? m[1].toUpperCase() : "";
        })
        .filter(function (x, i, a) {
          return x && a.indexOf(x) === i;
        }),
      cve = ids[0];
    if (!cve) return;
    /* one statement per product (and per subcomponent, which is where the vulnerable package usually is) */
    var prods = [];
    (s.products || []).forEach(function (pr) {
      var id =
        typeof pr === "string"
          ? pr
          : pr["@id"] ||
            (pr.identifiers && (pr.identifiers.purl || pr.identifiers.cpe23)) ||
            "";
      var subs = (pr && pr.subcomponents) || [];
      if (subs.length)
        subs.forEach(function (sc) {
          prods.push(
            typeof sc === "string"
              ? sc
              : sc["@id"] || (sc.identifiers && sc.identifiers.purl) || id,
          );
        });
      else prods.push(id);
    });
    if (!prods.length) prods.push("");
    prods.forEach(function (pid) {
      out.push({
        cve: cve,
        ids: ids.length > 1 ? ids : undefined,
        status: s.status,
        justification: s.justification || s.impact_statement || "",
        /* the impact statement is kept beside a justification, with the notes and the author (I18) */
        detail: [s.justification ? s.impact_statement : "", s.status_notes, s.action_statement, j.author ? "Author: " + j.author : ""]
          .filter(Boolean)
          .join(" "),
        product: pid,
        at: s.timestamp || at,
      });
    });
  });
  return out;
}
/* --- Qualys VM: scan-results XML (<SCAN>) and Asset Data Report (<ASSET_DATA_REPORT>) --- */

/* --- Qualys VM: scan-results XML (<SCAN>) and Asset Data Report (<ASSET_DATA_REPORT>) --- */
export var QUALYS_SEV = {
  5: "critical",
  4: "high",
  3: "medium",
  2: "low",
  1: "info",
};

export function qualysCvss(el) {
  var c = [
    "CVSS3_FINAL",
    "CVSS3_BASE",
    "CVSS_V3 > BASE",
    "CVSS_SCORE > CVSS3_BASE",
    "CVSS_FINAL",
    "CVSS_BASE",
    "CVSS_SCORE > CVSS_BASE",
  ];
  for (var i = 0; i < c.length; i++) {
    var v = num(String(txt(el, c[i])).split(/\s/)[0]);
    if (v > 0) return v;
  }
  return 0;
}

export function parseQualysScan(doc) {
  var out: any = [];
  out.scope = [];
  out.aliases = [];
  doc.querySelectorAll("IP").forEach(function (ipEl) {
    var host = ipEl.getAttribute("value");
    if (!host) return;
    out.scope.push(host);
    var nm = ipEl.getAttribute("name");
    if (nm && nm !== "No registered hostname" && nm.toLowerCase() !== host)
      out.aliases.push([nm.toLowerCase(), host]);
    /* VULNS = confirmed; PRACTICES = potential. INFOS and SERVICES are informational */
    ipEl
      .querySelectorAll("VULNS > CAT, PRACTICES > CAT")
      .forEach(function (cat) {
        var potential =
          cat.parentNode && cat.parentNode.nodeName === "PRACTICES";
        cat.querySelectorAll("VULN").forEach(function (v) {
          var qid = v.getAttribute("number"),
            sv = +v.getAttribute("severity");
          var cves = Array.prototype.map
            .call(v.querySelectorAll("CVE_ID_LIST ID, CVE_ID"), function (x) {
              return (x.textContent || "").trim();
            })
            .filter(function (x) {
              return /^CVE-/i.test(x);
            });
          out.push(
            row({
              tool: "Qualys VM",
              host: host,
              port: cat.getAttribute("port"),
              pluginId: "qid:" + qid,
              name: strip(txt(v, "TITLE")) + (potential ? " (potential)" : ""),
              sev: QUALYS_SEV[sv] || "info",
              cvss: qualysCvss(v),
              cves: cvesIn(cves.join(" ")),
              /* diagnosis and threat both, impact, protocol, service and OS; the whole result is the proof (I18: it
                 was cut at 400 characters) */
              desc: [
                strip(txt(v, "DIAGNOSIS")),
                strip(txt(v, "THREAT")) !== strip(txt(v, "DIAGNOSIS")) ? strip(txt(v, "THREAT")) : "",
                lines([
                  ["Impact", strip(txt(v, "IMPACT"))],
                  ["Service", [cat.getAttribute("value"), cat.getAttribute("protocol")].filter(Boolean).join(" / ")],
                  ["Host OS", txt(ipEl, "OS")],
                ]),
              ]
                .filter(Boolean)
                .join("\n"),
              sol: strip(txt(v, "SOLUTION")),
              evidence: txt(v, "RESULT"),
              refs: txt(v, "VENDOR_REFERENCE_LIST") + " " + txt(v, "CORRELATION"),
            }),
          );
        });
      });
  });
  return out;
}

export function parseQualysAssetReport(doc) {
  var out: any = [];
  out.scope = [];
  out.aliases = [];
  var gl = Object.create(null);
  doc.querySelectorAll("GLOSSARY VULN_DETAILS").forEach(function (d) {
    gl[
      txt(d, "QID") || String(d.getAttribute("id") || "").replace(/^qid_/, "")
    ] = d;
  });
  doc.querySelectorAll("HOST_LIST > HOST").forEach(function (hEl) {
    var host = txt(hEl, "IP");
    if (!host) return;
    out.scope.push(host);
    var dns = (txt(hEl, "DNS") || txt(hEl, "NETBIOS")).toLowerCase();
    if (dns && dns !== host) out.aliases.push([dns, host]);
    hEl.querySelectorAll("VULN_INFO_LIST > VULN_INFO").forEach(function (vi) {
      var type = txt(vi, "TYPE");
      if (/^(info|ig)$/i.test(type) || /^information/i.test(type)) return;
      var qid = txt(vi, "QID"),
        d = gl[qid];
      if (/fixed/i.test(txt(vi, "VULN_STATUS"))) return;
      var sv = +(d ? txt(d, "SEVERITY") : 0);
      out.push(
        row({
          tool: "Qualys VM",
          host: host,
          port: txt(vi, "PORT"),
          pluginId: "qid:" + qid,
          name:
            (d ? strip(txt(d, "TITLE")) : "QID " + qid) +
            (/practice|potential/i.test(type) ? " (potential)" : ""),
          sev: QUALYS_SEV[sv] || "info",
          cvss: d ? qualysCvss(d) : 0,
          cves: d
            ? cvesIn(
                Array.prototype.map
                  .call(
                    d.querySelectorAll("CVE_ID_LIST ID, CVE_ID"),
                    function (x) {
                      return x.textContent;
                    },
                  )
                  .join(" "),
              )
            : [],
          dateHint: txt(vi, "LAST_FOUND"),
          desc: joinText(
            d ? strip(txt(d, "THREAT")) : "",
            lines([
              ["Impact", d ? strip(txt(d, "IMPACT")) : ""],
              ["Service", [txt(vi, "SERVICE"), txt(vi, "PROTOCOL")].filter(Boolean).join(" / ")],
              ["First found", txt(vi, "FIRST_FOUND")],
              ["Host OS", txt(hEl, "OPERATING_SYSTEM")],
            ]),
          ),
          sol: d ? strip(txt(d, "SOLUTION")) : "",
          /* the proof (I18) */
          evidence: txt(vi, "RESULT"),
          refs: d ? txt(d, "VENDOR_REFERENCE_LIST") + " " + txt(d, "CORRELATION") : "",
        }),
      );
    });
  });
  return out;
}
/* --- Rapid7 Nexpose / InsightVM XML Export 2.0 --- */

/* --- Rapid7 Nexpose / InsightVM XML Export 2.0 --- */
export function parseNexpose(doc) {
  var out: any = [];
  out.scope = [];
  out.aliases = [];
  var defs = Object.create(null),
    seen = Object.create(null);
  doc
    .querySelectorAll("VulnerabilityDefinitions > vulnerability")
    .forEach(function (v) {
      defs[String(v.getAttribute("id")).toLowerCase()] = v;
    });
  doc.querySelectorAll("nodes > node").forEach(function (n) {
    var host = n.getAttribute("address");
    if (!host) return;
    out.scope.push(host);
    n.querySelectorAll("names > name").forEach(function (nm) {
      var v = (nm.textContent || "").trim().toLowerCase();
      if (v && v !== host) out.aliases.push([v, host]);
    });
    /* the OS fingerprint and each port's service (I18) */
    var os0 = n.querySelector("fingerprints > os"),
      hostInfo = lines([["Host OS", os0 ? [os0.getAttribute("vendor"), os0.getAttribute("product"), os0.getAttribute("version")].filter(Boolean).join(" ") : ""]]),
      svcOf = {};
    n.querySelectorAll("endpoints > endpoint").forEach(function (ep) {
      var sv = ep.querySelector("services > service");
      if (sv) svcOf[ep.getAttribute("port")] = sv.getAttribute("name") + " (" + (ep.getAttribute("protocol") || "tcp") + ")";
    });
    function take(test, port) {
      var st = test.getAttribute("status") || "";
      if (!/^vulnerable/.test(st)) return;
      var id = String(test.getAttribute("id")).toLowerCase(),
        d = defs[id],
        cv = d ? num(d.getAttribute("cvssScore")) : 0,
        sv = d ? +d.getAttribute("severity") : 0,
        /* a web check names its page in key; the proof is the test's own text (N5: 134 pages were one finding with
           no page). One finding per host, port and check, as for ZAP (D2), listing every page with its proof */
        key = String(test.getAttribute("key") || "").trim(),
        proof = strip(test.textContent || ""),
        page = /^\//.test(key)
          ? key
          : /^https?:\/\//i.test(key)
            ? pathOf(key)
            : "",
        ev = (key ? key + ": " : "") + proof,
        sk = host + "|" + (port || "") + "|" + id,
        o = seen[sk];
      if (o) {
        if (ev && o._ev.indexOf(ev) < 0) o._ev.push(ev);
        return;
      }
      var refs = d
        ? Array.prototype.map
            .call(
              d.querySelectorAll('references > reference[source="CVE"]'),
              function (r) {
                return r.textContent;
              },
            )
            .join(" ")
        : "";
      out.push(
        row({
          tool: "Rapid7 Nexpose",
          host: host,
          port: port,
          pluginId: "nexpose:" + id,
          name: d ? d.getAttribute("title") : id,
          sev: cv
            ? normSev("", cv)
            : sv >= 8
              ? "critical"
              : sv >= 6
                ? "high"
                : sv >= 4
                  ? "medium"
                  : "low",
          cvss: cv,
          vector:
            d && d.getAttribute("cvssVector")
              ? String(d.getAttribute("cvssVector")).replace(/^\(|\)$/g, "")
              : undefined,
          cves: cvesIn(refs),
          desc: joinText(d ? strip(txt(d, "description"), true) : "", hostInfo + (port && svcOf[port] ? (hostInfo ? "\n" : "") + "Service: " + svcOf[port] : "")),
          sol: d ? strip(txt(d, "solution")) : "",
          url: page || undefined,
          refs: d
            ? Array.prototype.map.call(d.querySelectorAll("references > reference"), function (r) {
                return r.textContent;
              })
            : undefined,
          dateHint: test.getAttribute("vulnerable-since"),
        }),
      );
      seen[sk] = out[out.length - 1];
      seen[sk]._ev = ev ? [ev] : [];
    }
    n.querySelectorAll(":scope > tests > test").forEach(function (t) {
      take(t, null);
    });
    n.querySelectorAll("endpoints > endpoint").forEach(function (ep) {
      ep.querySelectorAll("test").forEach(function (t) {
        take(t, ep.getAttribute("port"));
      });
    });
  });
  out.forEach(function (r) {
    var ev = r._ev || [];
    delete r._ev;
    if (!ev.length) return;
    r.desc =
      (r.desc ? r.desc + " " : "") +
      (ev.length > 1 ? "Affected (" + ev.length + "):\n" : "Proof: ") +
      ev.join("\n");
  });
  return out;
}

/* --- Anchore Grype JSON --- */
/* container image without its tag or digest, so shop:2.0 → shop:2.1 is the same asset re-scanned */
export function imageName(s) {
  s = String(s || "");
  if (/^sha(256|512):/i.test(s)) return s;
  s = s.replace(/@sha(256|512):[a-f0-9]+$/i, "");
  if (/[\\/]package-lock|\.json$|\.lock$|\.txt$/i.test(s)) return s;
  return s
    .replace(/@sha256:[a-f0-9]+$/i, "")
    .replace(/:([\w][\w.-]{0,127})$/, function (m0, tag) {
      return /^\d+$/.test(tag) &&
        s.indexOf("/") < 0 &&
        s.split(":").length === 2 &&
        /\./.test(s.split(":")[0])
        ? m0
        : "";
    });
}

export function parseGrype(j) {
  var tgt = j.source && j.source.target,
    hostFull =
      (tgt &&
        (tgt.userInput || tgt.name || (typeof tgt === "string" ? tgt : ""))) ||
      "image",
    host =
      (j.source && j.source.type === "image") || /:/.test(hostFull)
        ? imageName(hostFull)
        : hostFull;
  var res: any = foldVersions(
    (j.matches || []).map(function (mt) {
      var v = mt.vulnerability || {},
        a = mt.artifact || {};
      var cvssList = Array.isArray(v.cvss) ? v.cvss : v.cvss ? [v.cvss] : [];
      var relList = (mt.relatedVulnerabilities || []).reduce(function (t, r) {
        var rcvss = Array.isArray(r.cvss) ? r.cvss : r.cvss ? [r.cvss] : [];
        return t.concat(rcvss);
      }, []);
      var c =
        cvssList.concat(relList).sort(function (x, y) {
          return (
            ((y.metrics && y.metrics.baseScore) || 0) -
            ((x.metrics && x.metrics.baseScore) || 0)
          );
        })[0] || {};
      var ids = [v.id]
        .concat(
          (mt.relatedVulnerabilities || []).map(function (r) {
            return r.id;
          }),
        )
        .join(" ");
      var fix =
        v.fix && v.fix.versions
          ? Array.isArray(v.fix.versions)
            ? v.fix.versions.join(", ")
            : String(v.fix.versions)
          : "";
      return row({
        tool: "Grype",
        host: host,
        pluginId: "grype:" + v.id + ":" + a.name,
        name: a.name + " " + a.version + " · " + (v.id || ""),
        sev: normSev(v.severity, c.metrics && c.metrics.baseScore),
        cvss: c.metrics && c.metrics.baseScore,
        vector: c.vector,
        cves: cvesIn(ids),
        /* weakness codes: the match's and its related CVEs' (T9) */
        cwe: [v]
          .concat(mt.relatedVulnerabilities || [])
          .reduce(function (a, x) {
            return a.concat(
              ((x && x.cwes) || []).map(function (w) {
                return w && w.cwe;
              }),
            );
          }, []),
        desc: joinText(
          (v.description ||
            ((mt.relatedVulnerabilities || [])[0] || {}).description ||
            v.id) + (hostFull !== host ? " Image: " + hostFull + "." : ""),
          lines([
            ["EPSS", [].concat(v.epss || []).map(function (e) { return e && e.epss != null ? e.epss + (e.percentile != null ? " (percentile " + e.percentile + ")" : "") : ""; })],
            ["CISA known exploited", [].concat(v.knownExploited || []).length ? "yes" : ""],
          ]),
        ),
        /* where the package is, its package URL, and the advisory links (I18) */
        evidence: lines([["Found in", [].concat(a.locations || []).map(function (l) { return l && l.path; })], ["Package", a.purl]], true),
        refs: [v.dataSource].concat(v.urls || []).concat((mt.relatedVulnerabilities || []).map(function (r) {
          return [r.dataSource].concat(r.urls || []).join(" ");
        })),
        scanKev: [].concat(v.knownExploited || []).length > 0,
        scanKevDue: [].concat(v.knownExploited || []).map(function (k) { return (k && k.dueDate) || ""; }).filter(Boolean).sort()[0],
        sol: fix
          ? "Upgrade " + a.name + " to " + fix + "."
          : "No fixed version yet (" +
            ((v.fix && v.fix.state) || "unknown") +
            ").",
      });
    }),
  );
  /* matches Grype's own ignore rules left out (by default kernel CVEs matched through the kernel headers package,
     linux-libc-dev): not imported (tens of thousands in one image), counted with the package they name */
  var ign = j.ignoredMatches || [];
  if (ign.length) {
    var pk = {};
    ign.forEach(function (m) {
      var n = (m.artifact && m.artifact.name) || "?";
      pk[n] = (pk[n] || 0) + 1;
    });
    res.notes = "Grype's ignore rules left out " + ign.length + " matches (" + Object.keys(pk).sort(function (a, b) {
      return pk[b] - pk[a];
    }).slice(0, 5).map(function (n) {
      return n + " " + pk[n];
    }).join(", ") + "); not imported";
  }
  return res;
}
/* one advisory in several installed versions of one package (N3: Werkzeug 2.0.1, 2.0.3, 2.1.2, 2.2.2 showed as "2.0.1").
   Still one finding per package and advisory (the identity, and so saved notes, don't change with an upgrade), now
   naming every version and fix, with the worst severity. Names are "package version · title" in all four parsers */
function foldVersions(out) {
  var by = {},
    res = [];
  out.forEach(function (r) {
    var k = r.host + "|" + (r.port || "") + "|" + r.pluginId,
      i = r.name.indexOf(" · "),
      head = i < 0 ? r.name : r.name.slice(0, i),
      ver = head.slice(head.lastIndexOf(" ") + 1),
      g = by[k];
    if (!r.pluginId) return res.push(r);
    if (!g) {
      by[k] = {
        r: r,
        head: head,
        ver: ver,
        vers: [ver],
        sols: [r.sol],
        descs: [r.desc],
      };
      return res.push(r);
    }
    if (g.vers.indexOf(ver) < 0) g.vers.push(ver);
    if (g.sols.indexOf(r.sol) < 0) g.sols.push(r.sol);
    if (g.descs.indexOf(r.desc) < 0) g.descs.push(r.desc);
    var o = g.r;
    if (SEV_ORDER.indexOf(r.sev) < SEV_ORDER.indexOf(o.sev)) o.sev = r.sev;
    if ((r.cvss || 0) > (o.cvss || 0)) {
      o.cvss = r.cvss;
      o.vector = r.vector;
    }
    o.cves = Array.from(new Set(o.cves.concat(r.cves)));
    o.cwe = Array.from(new Set(o.cwe.concat(r.cwe)));
    addExtra(o, r);
  });
  Object.keys(by).forEach(function (k) {
    var g = by[k],
      o = g.r;
    if (g.vers.length < 2 && g.sols.length < 2 && g.descs.length < 2) return;
    if (g.vers.length > 1) {
      o.name =
        g.head.slice(0, g.head.length - g.ver.length) +
        g.vers.join(", ") +
        o.name.slice(g.head.length);
      o.desc =
        "Installed versions: " + g.vers.join(", ") + ". " + g.descs.join(" ");
    } else o.desc = g.descs.join(" ");
    o.sol = g.sols.join(" ");
  });
  return res;
}
/* --- Google OSV-Scanner JSON --- */
export function parseOsv(j) {
  var out = [];
  (j.results || []).forEach(function (r) {
    /* the whole lockfile path: its last two parts ("server/go.mod") are the same in many projects (prevHost moves
       findings saved under that name) */
    var src = String((r.source && r.source.path) || "lockfile").replace(
        /\\/g,
        "/",
      ),
      prev = String((r.source && r.source.path) || "lockfile")
        .split(/[\\/]/)
        .slice(-2)
        .join("/"),
      host = src;
    (r.packages || []).forEach(function (pk) {
      var p0 = pk.package || {},
        grp = Object.create(null);
      (pk.groups || []).forEach(function (g) {
        (g.ids || []).forEach(function (id) {
          grp[id] = g;
        });
      });
      (pk.vulnerabilities || []).forEach(function (v) {
        var g = grp[v.id] || {},
          sevArr = Array.isArray(v.severity)
            ? v.severity
            : v.severity
              ? [v.severity]
              : [],
          vec = (
            sevArr.filter(function (x) {
              return x && typeof x === "object" && /CVSS_V[34]/.test(x.type);
            })[0] || {}
          ).score;
        var maxSev = g.max_severity;
        var sc = 0;
        if (maxSev === "CRITICAL") sc = 9.5;
        else if (maxSev === "HIGH") sc = 8.0;
        else if (maxSev === "MEDIUM") sc = 5.0;
        else if (maxSev === "LOW") sc = 2.0;
        else sc = num(maxSev);
        if (!sc && vec) {
          var pvx = parseVector(vec);
          sc = pvx ? vectorScore(pvx) || 0 : 0;
        }
        var fixed = [];
        (v.affected || []).forEach(function (af) {
          (af.ranges || []).forEach(function (rg) {
            (rg.events || []).forEach(function (ev) {
              if (ev.fixed) fixed.push(ev.fixed);
            });
          });
        });
        out.push(
          row({
            tool: "OSV-Scanner",
            host: host,
            prevHost: prev !== host ? prev : undefined,
            pluginId: "osv:" + v.id + ":" + p0.name,
            name: p0.name + " " + p0.version + " · " + (v.summary || v.id),
            /* no severity or score: Medium, as Trivy and Grype show it, so a real flaw isn't filed as Info; an
               informational advisory (unmaintained, notice) stays Info (T13) */
            sev:
              (v.database_specific || {}).severity || sc
                ? normSev((v.database_specific || {}).severity, sc)
                : (v.database_specific || {}).informational ||
                    /\b(unmaintained|no longer maintained|deprecated)\b/i.test(v.summary || "")
                  ? "info"
                  : "medium",
            cvss: sc,
            vector: vec,
            cves: cvesIn([v.id].concat(v.aliases || []).join(" ")),
            cwe: cwesIn(
              JSON.stringify((v.database_specific || {}).cwe_ids || []),
            ),
            desc:
              ((v.database_specific || {}).severity ||
              sc ||
              (v.database_specific || {}).informational ||
              /\b(unmaintained|no longer maintained|deprecated)\b/i.test(v.summary || "")
                ? ""
                : "No severity in the file; shown as Medium until it's rated. ") + (v.details || v.summary || v.id),
            sol: fixed.length
              ? "Upgrade " + p0.name + " to " + uniqA(fixed).join(" or ") + "."
              : "No fixed version published.",
            /* published date, ecosystem, affected ranges and the reference links (I18) */
            evidence: lines([
              ["Published", v.published],
              ["Ecosystem", p0.ecosystem],
              ["Affected", [].concat(v.affected || []).map(function (af) {
                return [].concat(af.ranges || []).map(function (rg) {
                  return [].concat(rg.events || []).map(function (ev) {
                    return Object.keys(ev).map(function (k) { return k + " " + ev[k]; }).join("");
                  }).join(" → ");
                }).join("; ");
              })],
            ], true),
            refs: [].concat(v.references || []).map(function (x) {
              return x && x.url;
            }),
          }),
        );
      });
    });
  });
  return foldVersions(out);
}
/* --- Snyk CLI (snyk test --json), single project or an array of projects --- */

/* --- Snyk CLI (snyk test --json), single project or an array of projects --- */
export function parseSnyk(j) {
  var out = [];
  [].concat(j).forEach(function (pr) {
    var host = pr.projectName || pr.displayTargetFile || pr.path || "project",
      seen = Object.create(null);
    (pr.vulnerabilities || []).forEach(function (v) {
      /* a licence policy issue is kept, labelled as one, at the severity the policy gives it (22 in a real file were dropped) */
      var lic = v.type === "license" || /^snyk:lic:/.test(v.id || "");
      var k = v.id + ":" + v.packageName + "@" + v.version,
        path = v.from ? "Path: " + (Array.isArray(v.from) ? v.from.join(" › ") : String(v.from)) : "";
      /* Snyk repeats a vuln once per dependency path: one finding listing every path (I18: only the first was kept) */
      if (seen[k]) return addExtra(seen[k], { evidence: path });
      var ids = v.identifiers || {};
      out.push(
        row({
          tool: "Snyk",
          host: host,
          pluginId: "snyk:" + v.id + ":" + v.packageName,
          name: v.packageName + " " + v.version + " · " + (v.title || v.id),
          sev: normSev(v.severity, v.cvssScore),
          cvss: v.cvssScore,
          vector: v.CVSSv3 || undefined,
          cves: cvesIn(
            Array.isArray(ids.CVE) ? ids.CVE.join(" ") : String(ids.CVE || ""),
          ),
          cwe: ids.CWE || [],
          desc: joinText(
            strip(v.description || "", true),
            lines([
              ["Issue type", lic ? "licence policy" + (v.license ? " (" + v.license + ")" : "") + ", not a vulnerability" : ""],
              ["Exploit maturity", v.exploit],
              ["Upgrade path", [].concat(v.upgradePath || []).filter(Boolean).join(" › ")],
            ]),
          ),
          evidence: path,
          refs: [].concat(v.references || []).map(function (x) {
            return x && x.url;
          }),
          scanExploit: !!v.exploit && !/not defined|no known/i.test(v.exploit),
          sol: lic
            ? "Check " + v.packageName + "'s licence against your policy: replace the package or record an exception."
            : v.fixedIn &&
            (Array.isArray(v.fixedIn) ? v.fixedIn.length : v.fixedIn)
              ? "Upgrade " +
                v.packageName +
                " to " +
                (Array.isArray(v.fixedIn)
                  ? v.fixedIn.join(" or ")
                  : String(v.fixedIn)) +
                "."
              : v.isUpgradable || v.isPatchable
                ? "Run snyk wizard / apply the suggested upgrade."
                : "No fix available yet.",
        }),
      );
      seen[k] = out[out.length - 1];
    });
  });
  return foldVersions(out);
}

/* XML exports of formats read as JSON (I17): child elements by local name along a path ("a/b"), and their text.
   Each one is turned into its JSON layout so the JSON parser reads both the same way */
function kp(el, path) {
  return path.split("/").reduce(function (list, n) {
    return [].concat.apply([], list.map(function (e) {
      return [].filter.call(e.children || [], function (c) {
        return String(c.localName || c.nodeName).replace(/^.*:/, "") === n;
      });
    }));
  }, [el]);
}
function kv(el, path) {
  var k = kp(el, path)[0];
  return k ? (k.textContent || "").trim() : "";
}
function kvs(el, path) {
  return kp(el, path).map(function (k) {
    return (k.textContent || "").trim();
  });
}
function cdxXml(de) {
  function comp(c) {
    return {
      "bom-ref": c.getAttribute("bom-ref") || undefined,
      name: kv(c, "name"),
      version: kv(c, "version"),
      purl: kv(c, "purl") || undefined,
      licenses: kp(c, "licenses/license").map(function (l) {
        return { license: { id: kv(l, "id") || undefined, name: kv(l, "name") || undefined } };
      }).concat(kvs(c, "licenses/expression").map(function (e) {
        return { expression: e };
      })),
      components: kp(c, "components/component").map(comp),
    };
  }
  var mc = kp(de, "metadata/component")[0];
  return {
    metadata: { timestamp: kv(de, "metadata/timestamp"), component: mc ? comp(mc) : undefined },
    components: kp(de, "components/component").map(comp),
    vulnerabilities: kp(de, "vulnerabilities/vulnerability").map(function (v) {
      var rs = kvs(v, "analysis/responses/response");
      return {
        id: kv(v, "id"),
        source: kp(v, "source").length ? { name: kv(v, "source/name"), url: kv(v, "source/url") } : undefined,
        advisories: kp(v, "advisories/advisory").map(function (a) {
          return { url: kv(a, "url") };
        }),
        ratings: kp(v, "ratings/rating").map(function (r) {
          return { score: num(kv(r, "score")) || undefined, severity: kv(r, "severity"), vector: kv(r, "vector") || undefined };
        }),
        cwes: kvs(v, "cwes/cwe"),
        description: kv(v, "description"),
        detail: kv(v, "detail"),
        recommendation: kv(v, "recommendation"),
        references: kp(v, "references/reference").map(function (r) {
          return { id: kv(r, "id"), source: { name: kv(r, "source/name"), url: kv(r, "source/url") } };
        }),
        analysis: {
          state: kv(v, "analysis/state"),
          justification: kv(v, "analysis/justification"),
          detail: kv(v, "analysis/detail"),
          response: rs.length ? rs : undefined,
        },
        affects: kvs(v, "affects/target/ref").map(function (r) {
          return { ref: r };
        }),
      };
    }),
  };
}
function wapitiXml(de) {
  var info: any = {},
    j: any = { infos: info, classifications: {}, vulnerabilities: {}, anomalies: {} };
  kp(de, "reportInfos/info").forEach(function (i) {
    info[i.getAttribute("name")] = (i.textContent || "").trim();
  });
  info.date = info.dateOfScan;
  [["vulnerabilities", "vulnerability"], ["anomalies", "anomaly"]].forEach(function (s) {
    kp(de, s[0] + "/" + s[1]).forEach(function (v) {
      var cat = v.getAttribute("name"),
        ref = {};
      kp(v, "references/reference").forEach(function (r) {
        ref[kv(r, "title")] = kv(r, "url");
      });
      j.classifications[cat] = { desc: kv(v, "description"), sol: kv(v, "solution"), ref: ref };
      j[s[0]][cat] = kp(v, "entries/entry").map(function (e) {
        return {
          method: kv(e, "method"),
          path: kv(e, "path"),
          level: num(kv(e, "level")),
          parameter: kv(e, "parameter"),
          info: kv(e, "info"),
          http_request: kv(e, "http_request"),
        };
      });
    });
  });
  return j;
}
function dcXml(de) {
  return {
    projectInfo: { name: kv(de, "projectInfo/name"), reportDate: kv(de, "projectInfo/reportDate") },
    dependencies: kp(de, "dependencies/dependency").map(function (d) {
      return {
        fileName: kv(d, "fileName"),
        filePath: kv(d, "filePath"),
        packages: kvs(d, "identifiers/package/id").map(function (x) {
          return { id: x };
        }),
        vulnerabilities: kp(d, "vulnerabilities/vulnerability").map(function (v) {
          var v3 = kp(v, "cvssV3")[0],
            v2 = kp(v, "cvssV2")[0];
          return {
            name: kv(v, "name"),
            severity: kv(v, "severity"),
            cvssv3: v3 && {
              baseScore: num(kv(v3, "baseScore")),
              vectorString: kv(v3, "vectorString") || undefined,
              version: kv(v3, "version"),
              attackVector: kv(v3, "attackVector"),
              attackComplexity: kv(v3, "attackComplexity"),
              privilegesRequired: kv(v3, "privilegesRequired"),
              userInteraction: kv(v3, "userInteraction"),
              scope: kv(v3, "scope"),
              confidentialityImpact: kv(v3, "confidentialityImpact"),
              integrityImpact: kv(v3, "integrityImpact"),
              availabilityImpact: kv(v3, "availabilityImpact"),
            },
            cvssv2: v2 && { score: num(kv(v2, "score")) },
            cwes: kvs(v, "cwes/cwe"),
            description: kv(v, "description"),
            references: kp(v, "references/reference").map(function (r) {
              return { source: kv(r, "source"), url: kv(r, "url"), name: kv(r, "name") };
            }),
            vulnerableSoftware: kvs(v, "vulnerableSoftware/software").map(function (x) {
              return { software: { id: x } };
            }),
          };
        }),
      };
    }),
  };
}

export function flatten(o, pre?, acc?) {
  acc = acc || {};
  Object.keys(o || {}).forEach(function (k) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") return;
    var v = o[k],
      key = pre ? pre + "." + k : k;
    if (v && typeof v === "object" && !Array.isArray(v)) flatten(v, key, acc);
    else acc[key] = Array.isArray(v) ? v.join(", ") : v;
  });
  return acc;
}

/* --- dispatcher: returns { format, tool, rows } or { format:'csv-unknown', headers, data } --- */

/* --- dispatcher: returns { format, tool, rows } or { format:'csv-unknown', headers, data } --- */
/* L1: lines of a JSON Lines file that couldn't be read in the last parse (set by parseScanTextRaw) */
var jsonlSkipped = { lines: 0, of: 0 };
export function parseScanText(name, text) {
  var r;
  jsonlSkipped = { lines: 0, of: 0 };
  try {
    r = parseScanTextRaw(name, text);
  } catch (e) {
    /* a known format with fields of the wrong type (or nested absurdly deep) gets a plain message, not a raw
       TypeError / RangeError (BUG-P04-02, BUG-P04-19, B-10) */
    if (e instanceof RangeError && /call stack/i.test(e.message))
      throw new Error("this file is nested too deeply to read (thousands of levels), so it isn't a normal scan export");
    if (e instanceof TypeError || e instanceof RangeError)
      throw new Error(
        "this file looks like a supported format, but some fields are missing or of the wrong type, so it can't be read",
      );
    throw e;
  }
  if (r.rows) {
    r.rows.forEach(function (x) {
      if (x && x.name != null && typeof x.name !== "string")
        x.name = JSON.stringify(x.name).slice(0, 300);
    });
    var hosts = r.rows
      .map(function (x) {
        return x.host;
      })
      .concat(r.rows.scope || []);
    r.scope = Array.from(new Set(hosts.filter(Boolean)));
    var ds = (r.rows.dates || [])
      .concat(
        r.rows.map(function (x) {
          return isoDay(x.dateHint);
        }),
      )
      .concat([r.docDate])
      .filter(Boolean)
      .sort();
    r.scanDate = ds.length ? ds[ds.length - 1] : null;
    r.rows.forEach(function (x) {
      delete x.dateHint;
    });
    r.vex = (r.vex || []).concat(r.rows.vex || []);
    r.aliases = r.rows.aliases || [];
    r.partial = r.partial || r.rows.partial || null;
    /* L1: a JSON Lines file with lines that couldn't be read is usually cut short (a download that stopped): the results
       after the cut are missing, so the scan must not prove them fixed. (A file cut exactly between two lines reads as
       complete: nothing in it shows the cut.) */
    if (jsonlSkipped.lines && !r.partial)
      r.partial =
        jsonlSkipped.lines + " of " + jsonlSkipped.of + " line" + (jsonlSkipped.of > 1 ? "s" : "") + " couldn't be read: the file looks cut short or damaged, so results may be missing";
    r.scanName = r.scanName || r.rows.scanName || null;
    r.notes = r.rows.notes || null;
  }
  return r;
}

export function parseScanTextRaw(name, text) {
  if (typeof text !== "string" && typeof name === "string") {
    text = name;
    name = "scan.txt";
  } else if (typeof name === "string" && typeof text === "string") {
    if (/\n/.test(name) || /^[<{]/.test(name.trim())) {
      var tmp = name;
      name = text;
      text = tmp;
    }
  }
  var t = text.replace(/^﻿/, "").trim(),
    low = name.toLowerCase();
  /* an image or archive renamed to .nessus/.csv: say so instead of showing its bytes as CSV columns (B-11) */
  var head = t.slice(0, 4096),
    junk = (head.match(/[\u0000-\u0008\u000E-\u001F\uFFFD]/g) || []).length;
  if (head.length && junk / head.length > 0.02)
    throw new Error("this isn't a scan export: it looks like binary data (an image, archive or other non-text file)");
  if (t[0] === "<") {
    /* a prolog DOCTYPE that only names an external DTD (Nikto: <!DOCTYPE niktoscan SYSTEM "/usr/share/doc/nikto/nikto.dtd">)
       declares nothing and is never loaded: drop it and read the file (I7). Entities and internal subsets stay forbidden */
    t = t.replace(
      /^(\s*<\?xml[^>]*\?>)?(\s*)<!DOCTYPE\s+[\w:.-]+\s+(?:SYSTEM|PUBLIC)(?:\s+(?:"[^"]*"|'[^']*'))+\s*>/i,
      "$1$2",
    );
    /* markup inside CDATA and comments is text (scanner output quoting an XXE probe), not a declaration (BUG-P00-01) */
    /* one left-to-right pass, as an XML parser reads it: a comment can't hide a declaration behind a CDATA opener */
    var markup = t.replace(/<!\[CDATA\[[\s\S]*?\]\]>|<!--[\s\S]*?-->/g, "");
    if (/<!ENTITY/i.test(markup) || /<!DOCTYPE[^>]+(SYSTEM|PUBLIC)/i.test(markup)) {
      throw new Error(
        "XML entity declarations (DTD entities) and external DTDs are forbidden",
      );
    }
    var doc = new DOMParser().parseFromString(t, "application/xml");
    if (!doc.documentElement) throw new Error("the XML is malformed");
    var pe = doc.querySelector("parsererror");
    if (
      pe &&
      (pe === doc.documentElement ||
        pe.namespaceURI === "http://www.w3.org/1999/xhtml" ||
        pe.namespaceURI ===
          "http://www.mozilla.org/newlayout/xml/parsererror.xml" ||
        doc.documentElement.nodeName === "parsererror")
    ) {
      throw new Error("the XML is malformed");
    }
    var root = (
        doc.documentElement.localName || doc.documentElement.nodeName
      ).replace(/^.*:/, ""),
      de = doc.documentElement;
    var docDate =
      isoDay(
        de.getAttribute("exportTime") ||
          de.getAttribute("start") ||
          de.getAttribute("generated"),
      ) ||
      /* OpenVAS: the first scan start or creation time that isn't empty (an outer <report> can carry an empty
         <creation_time/> with the dates on the inner one, T5) */
      isoDay(
        [].slice
          .call(doc.querySelectorAll("scan_start"))
          .concat([].slice.call(doc.querySelectorAll("creation_time")))
          .map(function (e) {
            return e.textContent.trim();
          })
          .filter(Boolean)[0],
      ) ||
      isoDay(de.getAttribute("scanstart"));
    function W(o) {
      if (!o.docDate) o.docDate = docDate;
      return o;
    }
    if (/NessusClientData/i.test(root) || low.endsWith(".nessus"))
      return W({
        format: ".nessus XML",
        tool: "Tenable Nessus",
        rows: parseNessus(doc),
      });
    if (root === "issues")
      return W({
        format: "Burp XML",
        tool: "Burp Suite",
        rows: parseBurp(doc),
      });
    if (root === "OWASPZAPReport")
      return W({
        format: "ZAP XML",
        tool: "OWASP ZAP",
        rows: parseZapXml(doc),
      });
    if (root === "nmaprun")
      return W({
        format: "Nmap XML",
        tool: "Nmap",
        rows: parseNmap(doc),
      });
    if (root === "niktoscan" || doc.querySelector("niktoscan"))
      return W({
        format: "Nikto XML",
        tool: "Nikto",
        rows: parseNiktoXml(doc),
      });
    if (root === "SCAN" && doc.querySelector("IP")) {
      var qd = Array.prototype.filter.call(
        doc.querySelectorAll("HEADER > KEY"),
        function (k) {
          return k.getAttribute("value") === "DATE";
        },
      )[0];
      return W({
        format: "Qualys scan XML",
        tool: "Qualys VM",
        rows: parseQualysScan(doc),
        docDate: qd ? isoDay(qd.textContent.trim()) : null,
      });
    }
    if (root === "ASSET_DATA_REPORT")
      return W({
        format: "Qualys asset report XML",
        tool: "Qualys VM",
        rows: parseQualysAssetReport(doc),
        docDate: isoDay(txt(doc, "HEADER > GENERATION_DATETIME")),
      });
    if (/^NexposeReport$/i.test(root)) {
      var ns = doc.querySelector("scans > scan");
      return W({
        format: "Nexpose XML 2.0",
        tool: "Rapid7 Nexpose",
        rows: parseNexpose(doc),
        docDate: ns
          ? isoDay(ns.getAttribute("endTime") || ns.getAttribute("startTime"))
          : null,
      });
    }
    if (root === "ScanGroup")
      return W({
        format: "Acunetix XML",
        tool: "Acunetix",
        rows: parseAcunetixXml(doc),
      });
    if (root === "bom" && /cyclonedx/i.test(de.getAttribute("xmlns") || de.namespaceURI || "")) {
      var cj = cdxXml(de);
      return W({ format: "CycloneDX XML", tool: "CycloneDX", rows: parseCycloneDx(cj), docDate: isoDay(cj.metadata.timestamp) });
    }
    if (root === "analysis" && kp(de, "dependencies").length) {
      var dj = dcXml(de);
      return W({ format: "Dependency-Check XML", tool: "Dependency-Check", rows: parseDepCheck(dj), docDate: isoDay(dj.projectInfo.reportDate) });
    }
    if (root === "report" && kp(de, "reportInfos").length) {
      var wj = wapitiXml(de);
      return W({ format: "Wapiti XML", tool: "Wapiti", rows: parseWapiti(wj), docDate: isoDay(wj.infos.date) });
    }
    if (doc.querySelector("result > nvt"))
      return W({
        format: "OpenVAS XML",
        tool: "OpenVAS / Greenbone",
        rows: parseOpenVAS(doc),
      });
    throw new Error("this XML format isn't recognised (root <" + root + ">)");
  }
  if (t[0] === "{" || t[0] === "[") {
    var j = null;
    try {
      j = JSON.parse(t);
    } catch (e) {
      /* JSON Lines: one object per line. Only object lines count, so a truncated pretty-printed file is
         "malformed" (not "unrecognised", BUG-P04-01), and lines that don't parse are reported (B-12) */
      var lines = t.split(/\r?\n/).filter(function (l) {
          return l.trim();
        }),
        objs = [];
      lines.forEach(function (l) {
        try {
          var o = JSON.parse(l);
          if (o && typeof o === "object" && !Array.isArray(o)) objs.push(o);
        } catch (e2) {}
      });
      if (!objs.length || objs.length < lines.length / 2) {
        throw new Error("the JSON is malformed (cut short or not valid JSON)");
      }
      var skipped = lines.length - objs.length;
      jsonlSkipped = { lines: skipped, of: lines.length };
      var skipNote = skipped ? " · " + skipped + " unreadable line" + (skipped > 1 ? "s" : "") + " skipped" : "";
      if (objs[0]["template-id"] || objs[0].info)
        return {
          format: "Nuclei JSON" + skipNote,
          tool: "Nuclei",
          rows: objs.map(parseNucleiObj),
        };
      j = objs;
    }
    if (j && j.export && Array.isArray(j.export.scans))
      return {
        format: "Acunetix JSON",
        tool: "Acunetix",
        rows: parseAcunetixJson(j),
      };
    if (j && j.bomFormat === "CycloneDX")
      return {
        format: "CycloneDX SBOM/VEX",
        tool: "CycloneDX",
        rows: parseCycloneDx(j),
        docDate: isoDay(j.metadata && j.metadata.timestamp),
      };
    if (
      j &&
      (/openvex/i.test(String(j["@context"] || "")) ||
        (j.statements && j["@id"]))
    )
      return {
        format: "OpenVEX",
        tool: "OpenVEX",
        rows: [],
        vex: parseOpenVex(j),
      };
    if (
      j &&
      j.runs &&
      (j.$schema || j.version) &&
      /sarif/i.test(JSON.stringify(j.$schema || "") + low + (j.version || ""))
    )
      return {
        format: "SARIF",
        tool: canonTool(
          (j.runs[0] &&
            j.runs[0].tool &&
            j.runs[0].tool.driver &&
            j.runs[0].tool.driver.name) ||
            "SARIF",
        ),
        rows: parseSarif(j),
      };
    if (j && j.runs)
      return {
        format: "SARIF",
        tool: "SARIF",
        rows: parseSarif(j),
      };
    if (j && j.site && (j["@programName"] || j["@version"] || j.site))
      return {
        format: "ZAP JSON",
        tool: "OWASP ZAP",
        rows: parseZapJson(j),
        docDate: isoDay(j["@generated"]),
      };
    if (
      j &&
      j.matches &&
      ((j.descriptor && /grype/i.test(j.descriptor.name || "")) || j.source)
    )
      return {
        format: "Grype JSON",
        tool: "Grype",
        rows: parseGrype(j),
        docDate: isoDay(j.descriptor && j.descriptor.timestamp),
      };
    if (
      j &&
      Array.isArray(j.results) &&
      j.results.some(function (r) {
        return r.packages;
      })
    )
      return {
        format: "OSV-Scanner JSON",
        tool: "OSV-Scanner",
        rows: parseOsv(j),
      };
    if (
      [].concat(j)[0] &&
      [].concat(j)[0].vulnerabilities &&
      ([].concat(j)[0].packageManager || [].concat(j)[0].projectName) &&
      [].concat(j)[0].ok !== undefined
    )
      return {
        format: "Snyk JSON",
        tool: "Snyk",
        rows: parseSnyk(j),
      };
    /* Trivy's older layout (a bare array of results) and its Kubernetes report (resources, each with results) are
       read as the normal one, one asset per resource, instead of as junk generic JSON (I14) */
    if (Array.isArray(j) && j[0] && j[0].Target && (j[0].Vulnerabilities !== undefined || j[0].Type))
      return { format: "Trivy JSON (old layout)", tool: "Trivy", rows: parseTrivy({ ArtifactName: String(j[0].Target).replace(/\s*\(.*\)$/, ""), Results: j }) };
    if (j && j.ClusterName && (j.Resources || j.Vulnerabilities || j.Misconfigurations)) {
      var kr = [];
      [].concat(j.Resources || [], j.Vulnerabilities || [], j.Misconfigurations || []).forEach(function (rs) {
        if (rs && rs.Results)
          kr = kr.concat(parseTrivy({ ArtifactName: [j.ClusterName, rs.Namespace, rs.Kind, rs.Name].filter(Boolean).join("/"), Results: rs.Results }));
      });
      return { format: "Trivy Kubernetes JSON", tool: "Trivy", rows: kr };
    }
    if (j && j.Results && (j.ArtifactName || j.SchemaVersion))
      return {
        format: "Trivy JSON",
        tool: "Trivy",
        rows: parseTrivy(j),
        docDate: isoDay(j.CreatedAt),
      };
    if (j && j.dependencies && (j.reportSchema || j.scanInfo))
      return {
        format: "Dependency-Check JSON",
        tool: "Dependency-Check",
        rows: parseDepCheck(j),
        docDate: isoDay(j.projectInfo && j.projectInfo.reportDate),
      };
    if (j && j.vulnerabilities && j.infos)
      return {
        format: "Wapiti JSON",
        tool: "Wapiti",
        rows: parseWapiti(j),
        docDate: isoDay(j.infos.date),
      };
    var arr = [].concat(j);
    if (
      arr[0] &&
      (arr[0]["template-id"] || (arr[0].info && arr[0].info.severity))
    )
      return {
        format: "Nuclei JSON",
        tool: "Nuclei",
        rows: arr.map(parseNucleiObj),
      };
    if (arr[0] && arr[0].vulnerabilities && (arr[0].host || arr[0].ip))
      return {
        format: "Nikto JSON",
        tool: "Nikto",
        rows: parseNiktoJson(arr),
        docDate: isoDay(arr[0].start_time || arr[0].end_time),
      };
    if (arr.length && typeof arr[0] === "object") {
      var flat = arr.map(function (o) {
        return flatten(o);
      });
      return {
        format: "Generic JSON",
        csvLike: true,
        headers: Object.keys(flat[0]),
        data: flat,
      };
    }
    throw new Error("this JSON format isn't recognised");
  }
  /* title lines before the header row (Qualys VMDR reports start with the report name and company): start at the
     widest row when every row before it is under half as wide (I11) */
  var pre = (Papa.parse(t, { preview: 30 }).data as any[]).map(function (r: any) {
      return r.filter(function (c) {
        return String(c).trim();
      }).length;
    }),
    wmax = Math.max.apply(null, pre.concat([0])),
    hi = pre.indexOf(wmax);
  if (
    hi > 0 &&
    wmax >= 3 &&
    pre.slice(0, hi).every(function (n) {
      return n < wmax / 2;
    })
  )
    t = t.slice(Papa.parse(t, { preview: hi }).meta.cursor);
  var res = Papa.parse(t, {
    header: true,
    skipEmptyLines: true,
    transformHeader: function (x) {
      return String(x).trim();
    },
  });
  var headers = (res.meta.fields || []).map(function (x) {
    return x.trim();
  });
  if (!headers.length || !res.data.length)
    throw new Error("no header row and data were found");
  function has(cols) {
    return cols.every(function (c) {
      return headers.indexOf(c) >= 0;
    });
  }
  /* Acunetix: the Vulnerabilities export is read like its XML and JSON; the Locations export is the crawled site
     map (every page, no findings), which used to import as one Info finding per page (AX4) */
  if (
    has([
      "Target",
      "Name",
      "ModuleName",
      "Affects",
      "Severity",
      "Recommendation",
    ])
  )
    return {
      format: "Acunetix CSV",
      tool: "Acunetix",
      rows: parseAcunetixCsv(res.data),
    };
  if (has(["Name", "URL", "FullURL"]) && headers.length <= 5)
    throw new Error(
      "this is an Acunetix Locations (site map) export: it lists the pages the scan crawled, not findings. Export Vulnerabilities (CSV), XML or JSON instead",
    );
  return {
    format: "CSV",
    csvLike: true,
    headers: headers,
    data: res.data,
  };
}

export function rowsFromTable(headers, data, map, tool, scale?) {
  /* Nessus and Acunetix number severities 0 info … 4 critical (AX1) */
  if (!scale && /nessus|tenable|acunetix/i.test(tool || "")) scale = "0-4";
  var unknownSev = 0,
    fixed = 0,
    scanned = [],
    used = Object.keys(map).map(function (k) {
      return map[k];
    }),
    /* NS2: the scanner's proof column (Nessus "Plugin Output") is evidence, kept as written with its line breaks */
    proofCols = (headers || []).filter(function (h) {
      return h && used.indexOf(h) < 0 && /^(plugin output|output|proof)$/i.test(h.trim());
    }),
    extra = (headers || []).filter(function (h) {
      return h && used.indexOf(h) < 0 && proofCols.indexOf(h) < 0;
    });
  /* NS1: Nessus's own "scan information" result (plugin 19506), one per host: scan date, credentials, feed age */
  var isNessus = /nessus|tenable/i.test(tool || ""),
    starts = [],
    uncred = [],
    feed = "";
  var out: any = data
    .map(function (r) {
      function gv(k) {
        var col = map[k];
        return col ? String(r[col] == null ? "" : r[col]).trim() : "";
      }
      var name = gv("name");
      if (!name) return null;
      var rawHost = gv("host") || "unknown-host";
      var host = hostOf(rawHost);
      if (isNessus && gv("pluginId") === "19506") {
        var info = proofCols.map(function (h) { return String(r[h] || ""); }).join("\n");
        var sd = /Scan Start Date\s*:\s*(\d{4})\/(\d{1,2})\/(\d{1,2})/.exec(info);
        if (sd && ymd(sd[1], sd[2], sd[3])) starts.push(sd[1] + "-" + ("0" + sd[2]).slice(-2) + "-" + ("0" + sd[3]).slice(-2));
        if (/Credentialed checks\s*:\s*no\b/i.test(info) && uncred.indexOf(host) < 0) uncred.push(host);
        feed = feed || (/Plugin feed version\s*:\s*(\d{8})/.exec(info) || [])[1] || "";
      }
      /* the scanner says it's fixed (Qualys "Vuln Status": Fixed): not an open finding, but its host was scanned,
         so the finding can show as fixed (N10) */
      if (/^(fixed|closed|resolved|remediated)$/i.test(gv("status"))) {
        fixed++;
        if (host && host !== "unknown-host" && scanned.indexOf(host) < 0)
          scanned.push(host);
        return null;
      }
      var port = gv("port") || portOf(rawHost) || portOf(gv("url"));
      var cvss = num(gv("cvss")) || num(gv("cvss2"));
      var vector =
        gv("vector") || (/^CVSS:/.test(gv("cvss")) ? gv("cvss") : undefined);
      if (!cvss && vector) {
        var pvx = parseVector(vector);
        var vsc = pvx ? vectorScore(pvx) : null;
        if (vsc != null) cvss = vsc;
      }
      var rr: any = row({
        tool: tool,
        name: name,
        host: host,
        port: port,
        sev:
          scale === "0-4" && /^[0-4]$/.test(gv("severity"))
            ? ["info", "low", "medium", "high", "critical"][+gv("severity")]
            : sevOrCount(gv("severity"), cvss),
        cvss: cvss,
        vector: vector,
        cwe: cwesIn(gv("cwe")),
        pluginId: gv("pluginId")
          ? (PLUGIN_NS[sourceOf(tool) as any] || tool) + ":" + gv("pluginId")
          : undefined,
        cves: cvesIn(gv("cve")),
        /* Qualys gives Threat, Impact and Results (the proof) apart: all three are the description (I4) */
        desc:
          gv("description") +
          (gv("impact") ? " Impact: " + gv("impact") : "") +
          (gv("evidence") ? " Evidence: " + gv("evidence") : "") +
          /* every other column the file has (synopsis, plugin output, VPR, first seen, asset tags…), labelled (I18) */
          (extra.length ? "\n" + lines(extra.map(function (h) { return [h, String(r[h] == null ? "" : r[h]).trim()]; })) : ""),
        sol: gv("solution"),
        refs: extra.map(function (h) { return /see also|reference|link|url/i.test(h) ? r[h] : ""; }),
        scanExploit: extra.some(function (h) {
          return /exploit.*avail|metasploit|core impact|canvas/i.test(h) && /^(true|yes)$/i.test(String(r[h] || "").trim());
        }),
        url: gv("url") || undefined,
        evidence: proofCols.map(function (h) {
          return String(r[h] == null ? "" : r[h]).replace(/\r\n/g, "\n").replace(/^\s*\n|\s+$/g, "");
        }),
      });
      rr._udp = /^udp$/i.test(gv("protocol"));
      return rr;
    })
    .filter(Boolean);
  udpApart(out);
  /* severity words we don't know are kept as medium, and counted so the upload card can say so (BUG-P04-03) */
  function sevOrCount(raw, cvss) {
    var v = normSev(raw, cvss, "?");
    if (v !== "?") return v;
    unknownSev++;
    return "medium";
  }
  out.unknownSev = unknownSev;
  out.fixed = fixed;
  out.scope = scanned;
  if (isNessus) {
    /* the same date and scan-health notes a .nessus of this scan gets */
    out.scanDate = starts.sort()[0] || undefined;
    var feedDay = feed ? feed.slice(0, 4) + "-" + feed.slice(4, 6) + "-" + feed.slice(6, 8) : "",
      last = starts.slice(-1)[0],
      age = feedDay && last ? Math.round((Date.parse(last) - Date.parse(feedDay)) / 864e5) : 0;
    out.notes =
      [
        uncred.length ? "not a credentialed scan on " + uncred.length + " host" + (uncred.length > 1 ? "s" : "") + " (local checks not run)" : "",
        age > 30 ? "plugins were " + age + " days old at scan time (feed " + feedDay + ")" : "",
      ]
        .filter(Boolean)
        .join(" · ") || undefined;
  }
  return out;
}
