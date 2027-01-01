/* Risk core shared by the browser engine (src/lib/engine.ts re-exports it) and the server's prioritizer agent,
   so the score a finding page shows and the score AI triage saves come from the same formula. Plain JS, no imports. */

export var DEFAULT_CVSS = {
  critical: 9.5,
  high: 8,
  medium: 5.5,
  low: 3,
  info: 0,
};

export function parseVector(v) {
  if (!v) return null;
  var s = String(v).trim(),
    m = {},
    ver = "3.1";
  s = s.replace(/^\((.*)\)$/, "$1");
  s = s.replace(/^\(?CVSS2#/i, "").replace(/\)$/, "");
  var mm = /^CVSS:(\d\.\d)\//.exec(s);
  if (mm) {
    ver = mm[1];
    s = s.slice(mm[0].length);
  } else if (/AV:[NALP]\/AC:[LHM]\/Au:/.test(s)) ver = "2.0";
  s.split("/").forEach(function (p) {
    var kv = p.split(":");
    if (kv.length === 2) m[kv[0]] = kv[1];
  });
  if (!m.AV) return null;
  return {
    version: ver,
    m: m,
  };
}

export function vecAutomatable(pv) {
  if (!pv) return null;
  var m = pv.m;
  return (
    m.AV === "N" &&
    (m.PR === "N" || m.Au === "N") &&
    (m.UI === "N" || m.UI == null) &&
    m.AT !== "P" &&
    m.AC !== "H"
  );
}

export function vecTotalImpact(pv) {
  if (!pv) return null;
  var m = pv.m;
  return pv.version === "4.0"
    ? m.VC === "H" && m.VI === "H"
    : pv.version === "2.0"
      ? m.C === "C" && m.I === "C"
      : m.C === "H" && m.I === "H";
}

export var SSVC_TREE = {
  "none|no|partial": ["Track", "Track", "Track"],
  "none|no|total": ["Track", "Track", "Track*"],
  "none|yes|partial": ["Track", "Track", "Attend"],
  "none|yes|total": ["Track", "Track", "Attend"],
  "poc|no|partial": ["Track", "Track", "Track*"],
  "poc|no|total": ["Track", "Track*", "Attend"],
  "poc|yes|partial": ["Track", "Track", "Attend"],
  "poc|yes|total": ["Track", "Track*", "Attend"],
  "active|no|partial": ["Track", "Track", "Attend"],
  "active|no|total": ["Track", "Attend", "Act"],
  "active|yes|partial": ["Attend", "Attend", "Act"],
  "active|yes|total": ["Attend", "Act", "Act"],
};

/* CLS1: the text classifiers read is the vulnerability's own: its name and its description up to the first fact a
   parser appended about the host, the scan or the record ("Service: …", "Plugin family: …", "Host OS: …",
   "Credentialed scan: no." — parsers.ts lines(); row() joins them into one line, so the label marks where they start).
   The facts stay in desc for people. Matching words in them filed every Nessus item under A07 ("credential") and
   T1068 ("kernel" in Host OS). Labels that carry the vulnerability's own text (OpenVAS Insight/Impact/Affected/
   Detection method, Qualys Impact, Vulnerable software, Issue type) are not cut points. Keep in step with the labels
   parsers.ts passes to lines() (tests/audit-regression.mjs checks). */
export var FACT_LABELS = [
  "Service", "Host OS", "Host OS (Nmap guess)", "MAC address", "IP address", "Credentialed scan", "Server banner", "SSL",
  "CISA known exploited", "Exploit available", "Exploit maturity", "Metasploit module", "Used by malware",
  "No longer supported by the vendor", "Other IDs", "OSVDB", "Plugin family", "Attachment", "Nikto test", "Data source",
  "First found", "EPSS", "Upgrade path", "Licence", "Ecosystem", "Found in", "Matched at", "Extracted", "Other locations",
];
/* lines() labels that scanners also write inside their own text (OpenVAS "CPE: …" in a detection result, Acunetix
   "Package: … Version: …" in its details), so they never mark where the facts start; what they label is the
   vulnerability's component, not the host or the scan */
export var TEXT_LABELS = ["Insight", "Impact", "Affected", "Detection method", "Vulnerable software", "Issue type", "CPE", "Package", "Path", "Method", "File", "Source", "Published", "Confidence"];
var FACT_AT = new RegExp(
  "(?:^|\\s)(?:" +
    FACT_LABELS.map(function (l) {
      return l.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }).join("|") +
    "): ",
);
/* the last answer is kept: OWASP, SSVC and the exploit rules each ask about the same finding in turn, and cleaning a
   long description again for each was part of the pause on a large import */
var about = [{}, {}, ""];
export function aboutText(f) {
  var name = f && f.name,
    desc = f && f.desc;
  if (name === about[0] && desc === about[1]) return about[2];
  /* one line: the rules look for phrases ("cross-site scripting"), and a description keeps its line breaks */
  var d = String(desc || "").replace(/\s+/g, " "),
    m = FACT_AT.exec(d);
  about = [name, desc, String(name || "") + " " + (m ? d.slice(0, m.index) : d)];
  return about[2];
}

export function ssvcOf(f, asset) {
  var txt = aboutText(f).toLowerCase(),
    pv = parseVector(f.vector);
  /* CISA: active = reliable evidence of exploitation in the wild (KEV); PoC = public exploit or proven in our own test */
  var exploitation = f.kev
    ? "active"
    : f.validation === "confirmed"
      ? "poc"
      : f.validation === "not_reproducible"
        ? "none"
        : f.exploitable || (f.epss || 0) >= 0.1 || f.zeroday
          ? "poc"
          : "none";
  asset = asset || {};
  var auto = vecAutomatable(pv);
  /* no vector: unauthenticated remote code execution is automatable wherever it is reachable (CISA: attacker can
     script it end to end); weaker signals (injection, default passwords) still need internet exposure */
  if (auto == null)
    auto =
      (asset.exposure === "internet" &&
        /unauthenticated|remote code|pre-auth|\brce\b|injection|default .*password|null session|eternalblue|smbv1/.test(
          txt,
        )) ||
      /unauthenticated access|default root|eternalblue|smbv1/.test(txt) ||
      (/remote code|\brce\b|pre-auth|deserialization/.test(txt) &&
        /* "unauthenticated user" contains "authenticated user": the lookbehinds keep it (and "does not require
           authentication") on the automatable side */
        !/(?<!un|non-|non |pre-)authenticated\b|post-auth|(?<!not |n't )requires? (valid |an? )?(authentication|credentials|login|account)|local (user|attacker)/.test(
          txt,
        ));
  /* a vector says partial for many full-takeover bugs (CVSS v2 rates Drupalgeddon C:P/I:P), so the text can raise it */
  var total = vecTotalImpact(pv);
  if (!total)
    total =
      /remote code|\brce\b|arbitrary code|command execution|sql injection|default root|unauthenticated access|takeover|eternalblue|pre-auth/.test(
        txt,
      );
  /* Mission & well-being (CISA): mission prevalence from tier (1 essential, 2 support, 3 minimal) × public well-being impact */
  var prev =
      asset.tier === 1 ? "essential" : asset.tier === 2 ? "support" : "minimal",
    wb = asset.wellbeing || "minimal";
  var mission =
    prev === "essential" || wb === "irreversible"
      ? 2
      : prev === "support" || wb === "material"
        ? 1
        : 0;
  var k =
    exploitation +
    "|" +
    (auto ? "yes" : "no") +
    "|" +
    (total ? "total" : "partial");
  var treeRow = SSVC_TREE[k] || ["Track", "Attend", "Act"];
  return {
    decision: treeRow[mission] || "Track",
    exploitation: exploitation,
    automatable: auto ? "yes" : "no",
    impact: total ? "total" : "partial",
    mission: ["low", "medium", "high"][mission],
  };
}

export function riskModel(f, asset) {
  if (f.lifecycle === "Fixed" || (f.sev === "info" && !(f.cvss > 0)))
    return {
      risk: 0,
      parts: null,
    };
  var S = ((f.cvss > 0 ? f.cvss : DEFAULT_CVSS[f.sev]) || 0) / 10;
  var epssVal = typeof f.epss === "number" && isFinite(f.epss) ? f.epss : 0;
  var L = Math.max(
    0.05,
    epssVal,
    f.kev ? 1 : 0,
    f.zeroday ? 0.6 : 0,
    f.exploitable ? 0.35 : 0,
    /* end-of-life: no more security fixes, so known holes stay open (EPSS can't see them without CVEs) */
    f.eol ? 0.3 : 0,
  );
  if (f.validation === "confirmed") L = 1;
  else if (f.validation === "not_reproducible") L = Math.max(0.02, L * 0.4);
  var A =
    {
      1: 1,
      2: 0.75,
      3: 0.5,
    }[asset.tier] || 0.75;
  if (asset.exposure === "internet") A = Math.min(1, A + 0.15);
  var base = 100 * S * (0.35 + 0.65 * L) * (0.55 + 0.45 * A);
  var bonus =
    (f.ransomware ? 6 : 0) +
    (f.eol ? 4 : 0) +
    (f.breached ? 5 : 0) +
    (f.ageDays > 180 ? 3 : 0);
  return {
    risk: Math.min(100, Math.round(base + bonus)),
    parts: {
      severity: +S.toFixed(2),
      likelihood: +L.toFixed(2),
      asset: +A.toFixed(2),
      base: Math.round(base),
      bonus: bonus,
    },
  };
}

export function computeExploitable(f) {
  var txt = (aboutText(f) + " " + (f.sol || "")).toLowerCase(),
    s = 0;
  if (f.cves && f.cves.length) s += 2;
  if (f.cvss >= 9) s += 2;
  if (
    /\brce\b|remote code|sql injection|\bsqli\b|deserial|metasploit|\bpoc\b|proof[- ]of[- ]concept|exploit (code|is) (publicly )?available|default (password|credential|account|login)|unauthenticated|path traversal|cross-site scripting|authori[sz]ation bypass/.test(
      txt,
    )
  )
    s += 2;
  if (f.sev === "info" || /banner|disclosure|header/.test(txt)) s -= 2;
  return s >= 3;
}

/* the text part of the browser's isEol (its version-floor tables stay in src/lib/data.ts) */
export function eolText(t) {
  // Nessus titles its EOL plugins "… SEoL (8.04.x)" / "… Unsupported Version Detection" (BUG-P04-08)
  return /end-of-life|end of life|\(eol\)|\bs?eol\b|outdated|unsupported version|no longer supported/i.test(t);
}
