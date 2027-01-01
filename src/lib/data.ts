/* ---------- Constants (spec §11) + enrichment heuristics ---------- */
export var SEV = ["critical", "high", "medium", "low", "info"];

export var SEV_W = {
  critical: 10,
  high: 7,
  medium: 5,
  low: 3,
  info: 1,
};

export var SLA_DAYS = {
  critical: 14,
  high: 30,
  medium: 90,
  low: 180,
  info: 360,
}; /* editable in SLA & RACI; saved per browser */

/* editable in SLA & RACI; saved per browser */
export var TEAMS = [
  "Server Team",
  "DevOps / Cloud",
  "Database DBAs",
  "SecOps",
  "Application Dev",
];

/* ---------- heuristics (spec §4) ---------- */

/* ---------- heuristics (spec §4) ---------- */
export var SEV_LABEL_G = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export var _dms = {};

export function _ms(d) {
  var v = _dms[d];
  if (v === undefined) {
    var t = new Date(d).getTime();
    v = _dms[d] = isNaN(t) ? 0 : t;
  }
  return v;
}

export function days(a, b) {
  return Math.round((_ms(b) - _ms(a)) / 864e5);
}

export { computeExploitable, eolText } from "../../server/agents/riskcore.mjs";
import { eolText, aboutText } from "../../server/agents/riskcore.mjs";
/* CISA KEV subset — campaign names + CVE IDs (offline, bundled) */

/* CISA KEV subset — campaign names + CVE IDs (offline, bundled) */
import KEV_BUNDLED from "../../server/kev-bundled.json";
export var KEV_NAMES = new RegExp(KEV_BUNDLED.namesPattern, "i");

export var KEV_IDS: string[] = KEV_BUNDLED.ids;

export function isKev(f) {
  var cv = (f.cves || []).map(function (c) {
    return String(c).toUpperCase();
  });
  if (cv.length)
    return cv.some(function (c) {
      return KEV_IDS.indexOf(c) >= 0;
    });
  /* no CVE on the finding: fall back to campaign names, but not for end-of-life / version notices */
  var t = aboutText(f);
  return (
    KEV_NAMES.test(t) &&
    !/end[- ]of[- ]life|unsupported version|\beol\b|detection|version info|installed/i.test(
      f.name,
    )
  );
}

/* OWASP Top 10 (2021) mapping for uploaded findings — first match wins */

/* OWASP Top 10 (2021) mapping for uploaded findings — first match wins */
export var OWASP_RULES = [
  [
    /sql injection|sqli|command injection|os command|ldap injection|xpath|cross-site scripting|xss|template injection|ssti|code injection|header injection|crlf/i,
    "A03 Injection",
  ],
  [
    /access control|authori[sz]ation|idor|bola|object level|path traversal|directory traversal|directory listing|csrf|cross-site request|cors|null session|privilege|forced browsing/i,
    "A01 Broken Access Control",
  ],
  [/ssrf|server-side request/i, "A10 SSRF"],
  [
    /deserial|integrity|unsigned|subresource|sri|ci\/cd|auto-?update/i,
    "A08 Integrity Failures",
  ],
  [
    /password|credential|authentication|brute|session fixation|default (root|admin|login|account)|unauthenticated|nla|mfa|2fa|login/i,
    "A07 Auth Failures",
  ],
  [
    /tls|ssl|cipher|certificate|crypt|hash|md5|sha-?1|hsts|plaintext|cleartext|weak key|key exchange|rc4|3des/i,
    "A02 Cryptographic Failures",
  ],
  [
    /outdated|end-of-life|eol|unsupported|vulnerable (component|version|software)|cve-|eternalblue|smbv1|version [^\n]*(is|are) vulnerable|patch|upgrade to/i,
    "A06 Vulnerable Components",
  ],
  [/logging|monitoring|audit log/i, "A09 Logging Failures"],
  [/business logic|rate limit|insecure design|captcha/i, "A04 Insecure Design"],
  [
    /header|banner|disclosure|misconfig|debug|stack trace|verbose|default page|x-frame|clickjack|cookie|options method|trace method|exposed|listing/i,
    "A05 Security Misconfiguration",
  ],
];

export function owaspOf(text) {
  var t = String(text || "");
  for (var i = 0; i < OWASP_RULES.length; i++)
    if ((OWASP_RULES[i][0] as any).test(t)) return OWASP_RULES[i][1];
  return "Unmapped";
}

/* End-of-life detection — named products + semver floor checks */

/* End-of-life detection — named products + semver floor checks */
export var EOL_VERSION_RULES = [
  /windows (xp|vista|7|8(\.1)?)\b/i,
  /windows server (2003|2008|2012)\b/i,
  /centos (5|6|7|8)\b/i,
  /red ?hat enterprise linux (5|6|7)\b|rhel ?(5|6|7)\b/i,
  /ubuntu (1[0-9]|20)\.(04|10)\b/i,
  /debian (7|8|9|10)\b|debian (wheezy|jessie|stretch|buster)/i,
  /php ([4-7]\.\d+|8\.0)\b/i,
  /python (2\.\d+|3\.[0-8])\b/i,
  /node(\.js)? v?(1[0-7]|[4-9])\b/i,
  /tomcat [5-8]\.\d/i,
  /apache (http server )?2\.[02]\b/i,
  /iis [5-7]\.\d/i,
  /openssl (0\.9|1\.0|1\.1)/i,
  /openssh [1-6]\./i,
  /mysql (5\.[0-7])\b/i,
  /mariadb 10\.[0-4]\b/i,
  /postgres(ql)? ([7-9]\.\d|1[0-2])\b/i,
  /mongodb [2-5]\.\d/i,
  /redis [2-5]\.\d/i,
  /elasticsearch [1-6]\.\d/i,
  /* jQuery 1.x/2.x are end of life; 3.x is a supported line. "JQuery 1.2 < 3.5.0" is a title's affected range, not
     the installed version (U2) */
  /jquery (1\.\d+|2\.\d+)\b(?![\d.]*\s*<)/i,
  /angular ?js/i,
  /java (6|7|8u?\d{0,3})(\s|$)/i,
  /\.net framework [1-4]\.[0-5]/i,
  /exchange (2010|2013)/i,
  /sql server (2005|2008|2012|2014)/i,
  /struts 2\.[0-4]/i,
  /spring (framework )?[1-4]\./i,
  /log4j 1\./i,
  /wordpress [1-5]\./i,
  /drupal [6-9]\b/i,
  /joomla [1-3]\./i,
  /vmware esxi [5-6]\./i,
  /cisco ios 1[0-4]\./i,
  /nginx 1\.(1?\d)\.\d+\b/i,
  /flash player/i,
  /internet explorer/i,
];

/* each name starts a word: a package revision such as "1.0.1f-1ubuntu0.14", "1.900.1-debian1-2.4" or "+deb9u1"
   names no release (UX5: "ubuntu0.14" read as Ubuntu 0.14 flagged ~41,000 of the labs' package findings) */
export var SEMVER_FLOORS = [
  [/(?<![a-z0-9.+~])php[\s\/-]?v?(\d+\.\d+)/i, "8.1"],
  [/(?<![a-z0-9.+~])node(?:\.js)?[\s\/-]?v?(\d+\.\d+)/i, "18.0"],
  [/(?<![a-z0-9.+~])python[\s\/-]?v?(\d+\.\d+)/i, "3.9"],
  [/(?<![a-z0-9.+~-])ubuntu[\s\/-]?(\d+\.\d+)/i, "22.04"],
  [/(?<![a-z0-9.+~-])debian[\s\/-]?(\d+)(?:\.\d+)?/i, "11"],
  [/(?<![a-z0-9.+~])postgres(?:ql)?[\s\/-]?v?(\d+(?:\.\d+)?)/i, "13"],
  [/(?<![a-z0-9.+~])mysql[\s\/-]?v?(\d+\.\d+)/i, "8.0"],
  [/(?<![a-z0-9.+~])openssl[\s\/-]?v?(\d+\.\d+)/i, "3.0"],
];

export function vcmp(a, b) {
  var x = String(a).split("."),
    y = String(b).split(".");
  for (var i = 0; i < Math.max(x.length, y.length); i++) {
    var d = (parseInt(x[i], 10) || 0) - (parseInt(y[i], 10) || 0);
    if (d) return d;
  }
  return 0;
}

/* EOL is about the finding's own software, so only its title counts (scanners name their EOL checks: Nessus
   "… Unsupported Version Detection" / "SEoL", OpenVAS "… End of Life (EOL) Detection"). A CVE description names
   affected ranges ("PHP before 7.1.2", "older, EOL versions may also be affected") and a package's description the
   image's distro (purl "distro=debian-9.9"), so every package of an old image read as end of life (UX5: 16,701 of
   25,476 open findings) */
export function isEol(f) {
  var t = String(f.name || "");
  if (eolText(t)) return true;
  if (
    EOL_VERSION_RULES.some(function (r) {
      return r.test(t);
    })
  )
    return true;
  return SEMVER_FLOORS.some(function (r) {
    var m = (r[0] as any).exec(t);
    return m && vcmp(m[1], r[1]) < 0;
  });
}

export function isRansom(f) {
  return /smbv1|eternalblue|remote desktop|\brdp\b|default root|unauthenticated|ssl-vpn|pre-auth/i.test(
    f.name,
  );
}

export function effortOf(f) {
  var n = String((f && f.name) || "").toLowerCase();
  if (/header|cookie|banner/.test(n))
    return 2.2 + ((Number(f.cvss) || 0) % 1) * 0.6;
  if (/default|password|unauthenticated access|null session/.test(n))
    return 2.8;
  if (/tls|ssh|smbv1|cors/.test(n)) return 3.4;
  if (/remote desktop|csrf/.test(n)) return 4.2;
  if (/path traversal|ssl-vpn|eternalblue/.test(n)) return 4.8;
  if (/sql injection|cross-site scripting|zero-day/.test(n)) return 6.4;
  if (/authorization/.test(n)) return 7.1;
  if (/end-of-life|eol|outdated/.test(n)) return 7.8;
  return 5;
}

function ipv6Prefix64(raw) {
  var s = raw.replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (s.indexOf(":") < 0) return null;
  if (/[^0-9a-f:.]/i.test(s)) return null;
  if (s.indexOf(":") === s.lastIndexOf(":")) return null;
  var halves = s.split("::");
  if (halves.length > 2) return null;
  var left = halves[0] ? halves[0].split(":") : [];
  var right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  var v4 =
    right.length && /\./.test(right[right.length - 1])
      ? right.pop()
      : halves.length === 1 && left.length && /\./.test(left[left.length - 1])
        ? left.pop()
        : null;
  if (v4) {
    var oct = v4.split(".");
    if (
      oct.length !== 4 ||
      oct.some(function (o) {
        return !/^\d+$/.test(o) || +o > 255;
      })
    )
      return null;
    var target = halves.length === 2 ? right : left;
    target.push(((+oct[0] << 8) | +oct[1]).toString(16));
    target.push(((+oct[2] << 8) | +oct[3]).toString(16));
  }
  var missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;
  var groups = left.slice();
  for (var i = 0; i < missing; i++) groups.push("0");
  groups = groups.concat(right);
  if (groups.length !== 8) return null;
  for (var j = 0; j < 8; j++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[j])) return null;
    groups[j] = groups[j].replace(/^0+(.)/, "$1");
  }
  var p64 = groups.slice(0, 4);
  while (p64.length && p64[p64.length - 1] === "0") p64.pop();
  return (p64.length ? p64.join(":") : "") + "::/64";
}

export function subnetOf(host) {
  var raw = String(host || "").trim();
  if (!raw || raw.toLowerCase() === "unknown-host") return "External";

  /* Extract hostname when a full URL is provided */
  var h = raw;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(h)) {
    var brUrl = /^[a-z][a-z0-9+.-]*:\/\/\[([^\]]+)\]/i.exec(h);
    if (brUrl) {
      h = brUrl[1];
    } else {
      try {
        h = new URL(h).hostname || h;
      } catch (e) {
        h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/:?#]/)[0];
      }
    }
  }

  /* IPv6 /64 prefix */
  var v6 = ipv6Prefix64(h);
  if (v6) return v6;

  var low = h.toLowerCase();

  /* IPv4 CIDR (e.g. 10.0.1.5/24) */
  var cidr4 = /^(\d+\.\d+\.\d+)\.\d+\/\d+$/.exec(low);
  if (cidr4) return cidr4[1] + ".0/24";

  /* Container digests & dependency lockfiles */
  if (/^sha(256|512):/i.test(low) || /\.(json|lock|txt)$/i.test(low)) {
    return "Containers / Packages";
  }

  /* Container image or repository namespace (e.g. ghcr.io/org/app, github.com/org, library/nginx) */
  if (low.indexOf("/") >= 0) {
    var segs = low.split("/").filter(Boolean);
    if (segs.length >= 2) {
      if (
        segs[0].indexOf(".") >= 0 ||
        segs[0] === "localhost" ||
        segs[0].indexOf(":") >= 0
      ) {
        return segs.length >= 3 ? segs[0] + "/" + segs[1] : segs[0];
      }
      return "Containers: " + segs[0];
    }
  }

  /* SBOM component name@version (app-1@1.0.0) is a package, not user@host; user@10.0.0.5 still strips (BUG-P00-08) */
  var atVer = /^[^@\s]+@v?(\d+(?:\.\d+)*)(?:[-+][\w.-]+)?$/.exec(low);
  if (atVer && !/^\d+\.\d+\.\d+\.\d+$/.test(atVer[1])) return "Containers / Packages";

  /* Strip optional userinfo or :port / :tag */
  var bare = low.replace(/^[^@]+@/, "");
  var colonIdx = bare.indexOf(":");
  if (colonIdx > 0 && bare.indexOf(":", colonIdx + 1) < 0) {
    var after = bare.slice(colonIdx + 1);
    var before = bare.slice(0, colonIdx);
    if ((!/^\d+$/.test(after) || before.indexOf(".") < 0) && before.indexOf(".") < 0) {
      return "Containers / Apps";
    }
    bare = before;
  }

  /* IPv4 /24 */
  var m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(bare);
  if (m) return m[1] + ".0/24";

  if (/\.\d+$/.test(bare) && /[a-z]/.test(bare)) return "Containers / Packages";

  /* Single-label hostnames (e.g. dc01, web01, host-a1b2, localhost) */
  if (bare.indexOf(".") < 0) return "Local / Hostnames";

  /* Domain / zone suffix (e.g. web01.corp.local -> *.corp.local) */
  var labels = bare.split(".").filter(Boolean);
  if (labels.length === 1) return "Local / Hostnames";
  if (labels.length === 2) {
    var tld = labels[1];
    if (/^(local|internal|corp|lan|intranet|localdomain|home|arpa)$/.test(tld)) {
      return "*." + tld;
    }
    return bare;
  }
  if (labels.length >= 3) {
    var last2 = labels.slice(-2).join(".");
    if (/^(co|com|org|net|gov|edu)\.[a-z]{2}$/.test(last2) && labels.length >= 4) {
      return "*." + labels.slice(-3).join(".");
    }
    return "*." + labels.slice(1).join(".");
  }
  return "External";
}

/* ---------- remediation snippets (spec §8) ---------- */

/* ---------- remediation snippets (spec §8) ---------- */
export var SNIPPETS = [
  [
    /hsts|strict-transport|x-frame|clickjack|missing (http )?(security )?header/i,
    [
      {
        label: "Nginx",
        code: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\nadd_header X-Frame-Options "DENY" always;\nadd_header Content-Security-Policy "frame-ancestors \'none\'" always;',
      },
      {
        label: "Apache",
        code: 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"\nHeader always set X-Frame-Options "DENY"',
      },
      {
        label: "IIS",
        code: '<system.webServer>\n  <httpProtocol>\n    <customHeaders>\n      <add name="Strict-Transport-Security" value="max-age=31536000; includeSubDomains" />\n    </customHeaders>\n  </httpProtocol>\n</system.webServer>',
      },
    ],
  ],
  [
    /certificate (cannot be trusted|.*mismatch|.*expired|.*self-signed)|self-signed certificate|commonname mismatch/i,
    [
      {
        label: "Fix",
        code: "# Replace the certificate; no server setting fixes trust or name.\n# Public name: free Let's Encrypt certificate\ncertbot --nginx -d host.example.com\n# Internal host: issue it from your internal CA with the exact DNS name in subjectAltName,\n# then install the CA certificate on the clients.",
      },
    ],
  ],
  [
    /tls version 1\.[01]|deprecated protocol|sslv[23]|ssl version 2|(medium|weak|low) strength cipher|cipher block chaining|weak cipher|rc4|sweet32|poodle|beast/i,
    [
      {
        label: "Nginx",
        code: "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;\nssl_prefer_server_ciphers on;",
      },
      {
        label: "PowerShell",
        code: "foreach ($p in 'TLS 1.0','TLS 1.1') {\n  $k = \"HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\$p\\Server\"\n  New-Item $k -Force | Out-Null\n  Set-ItemProperty $k -Name Enabled -Value 0 -Type DWord\n}",
      },
    ],
  ],
  [
    /smb signing/i,
    [
      {
        label: "PowerShell",
        code: "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force\nSet-SmbClientConfiguration -RequireSecuritySignature $true -Force",
      },
      {
        label: "Samba",
        code: "[global]\n  server signing = mandatory",
      },
    ],
  ],
  [
    /smb.*(version 1|v1\b)|smbv1|eternalblue|ms17-010/i,
    [
      {
        label: "PowerShell",
        code: "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart\nSet-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
      },
      {
        label: "Samba",
        code: "[global]\n  min protocol = SMB2\n  restrict anonymous = 2",
      },
    ],
  ],
  [
    /cors/i,
    [
      {
        label: "Express",
        code: "const allowed = new Set(['https://app.internal.corp']);\napp.use((req, res, next) => {\n  const o = req.headers.origin;\n  if (o && allowed.has(o)) res.set('Access-Control-Allow-Origin', o);\n  next();\n});",
      },
    ],
  ],
  [
    /cookie|csrf/i,
    [
      {
        label: "Express",
        code: "app.use(session({\n  secret: process.env.SESSION_SECRET,\n  cookie: { httpOnly: true, secure: true, sameSite: 'strict' }\n}));",
      },
      {
        label: "Nginx",
        code: "proxy_cookie_flags ~ secure httponly samesite=strict;",
      },
    ],
  ],
  [
    /terrapin|CVE-2023-48795/i,
    [
      {
        label: "sshd_config",
        code: "# Real fix: upgrade OpenSSH to 9.6+ (strict key exchange), and the clients too.\n# Until then, drop chacha20-poly1305 and the -etm MACs that Terrapin abuses:\nCiphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr\nMACs hmac-sha2-512,hmac-sha2-256",
      },
    ],
  ],
  [
    /^ssh (weak|sha-1|server cbc|password authentication)/i,
    [
      {
        label: "sshd_config",
        /* no chacha20-poly1305: Terrapin (CVE-2023-48795) on OpenSSH < 9.6 */
        code: "PermitRootLogin no\nPasswordAuthentication no\nKexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org\nCiphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr\nMACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
      },
    ],
  ],
  [
    /redis|mysql default|mongo/i,
    [
      {
        label: "Redis",
        code: "bind 127.0.0.1 ::1\nprotected-mode yes\nrequirepass <long-random-secret>",
      },
      {
        label: "MySQL",
        code: "ALTER USER 'root'@'localhost' IDENTIFIED BY '<long-random-secret>';\n-- my.cnf\nbind-address = 127.0.0.1",
      },
    ],
  ],
  [
    /sql injection/i,
    [
      {
        label: "Node (pg)",
        code: "const { rows } = await pool.query(\n  'SELECT * FROM orders WHERE id = $1',\n  [req.query.id]\n);",
      },
      {
        label: "Python",
        code: 'cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))',
      },
    ],
  ],
  [
    /cross-site scripting|xss/i,
    [
      {
        label: "DOMPurify",
        code: "import DOMPurify from 'dompurify';\nel.innerHTML = DOMPurify.sanitize(userHtml);\n// plain text: el.textContent = userText;",
      },
    ],
  ],
];

export function snippetFor(name) {
  for (var i = 0; i < SNIPPETS.length; i++)
    if ((SNIPPETS[i][0] as any).test(name)) return SNIPPETS[i][1];
  return null;
}

/* ---------- scanner presets (spec §2.1) ---------- */

/* ---------- scanner presets (spec §2.1) ---------- */
export var PRESETS = [
  {
    tool: "Tenable Nessus",
    sig: ["Plugin ID", "Plugin Name", "Risk", "CVE", "See Also"],
    map: {
      host: "Host",
      severity: "Risk",
      cvss: "CVSS",
      cve: "CVE",
      pluginId: "Plugin ID",
      name: "Plugin Name",
      solution: "Solution",
      port: "Port",
      protocol: "Protocol",
      description: "Description",
    },
  },
  {
    tool: "OpenVAS / Greenbone",
    sig: ["NVT", "OID", "Threat", "QoD"],
    map: {
      host: "IP",
      severity: "Threat",
      cvss: "CVSS",
      cve: "CVEs",
      pluginId: "OID",
      name: "NVT",
      description: "Summary",
      port: "Port",
    },
  },
  {
    tool: "Qualys VM",
    sig: ["QID", "Title", "Severity", "Solution"],
    map: {
      host: "IP",
      severity: "Severity",
      cvss: "CVSS_Base",
      pluginId: "QID",
      name: "Title",
      solution: "Solution",
      status: "Vuln Status",
      description: "Threat",
      impact: "Impact",
      evidence: "Results",
      cve: "CVE ID",
    },
  },
  /* Tenable Vulnerability Management export: dotted headers, ";" separated. definition.severity is the plugin's
     rating; the plain "severity" column read "Low" for every row in a real export (I16) */
  {
    tool: "Tenable Vulnerability Management",
    sig: ["definition.id", "definition.name", "definition.severity", "asset.name"],
    map: {
      host: ["asset.ipv4", "asset.ipv4_addresses", "asset.name", "asset.host_name"],
      pluginId: "definition.id",
      name: "definition.name",
      severity: "definition.severity",
      cvss: ["definition.cvss3.base_score", "definition.cvss2.base_score"],
      description: "definition.description",
      solution: "definition.solution",
      port: "port",
      protocol: "protocol",
      cve: "definition.cve",
      status: "state",
    },
  },
  {
    tool: "Burp Suite",
    sig: [
      "Issue type",
      "Issue Detail",
      "Host",
      "Path",
      "Severity",
      "Confidence",
    ],
    map: {
      host: "Host",
      severity: "Severity",
      name: "Issue type",
      description: "Issue Detail",
      port: "Port",
      url: "Path",
    },
  },
  {
    tool: "OWASP ZAP",
    sig: ["Alert", "Risk", "CWE ID", "URL", "Confidence"],
    map: {
      host: "URL",
      severity: "Risk",
      name: "Alert",
      description: "Description",
      cwe: "CWE ID",
    },
  },
  {
    tool: "Nikto",
    sig: ["OSVDB", "Target IP", "Target Hostname", "URI"],
    map: {
      host: "Target Hostname",
      name: "Description",
      port: "Port",
      pluginId: "OSVDB",
    },
  },
  {
    tool: "Acunetix",
    /* the columns of a real Vulnerabilities export (AX9); a full one is read by parseAcunetixCsv before presets */
    sig: ["Target", "Name", "Affects", "Severity", "CVEList", "Recommendation"],
    map: {
      host: "Target",
      severity: "Severity",
      cvss: "CVSS3 Score",
      cve: "CVEList",
      cwe: "CWEList",
      name: "Name",
      url: "Affects",
      description: "Description",
      solution: "Recommendation",
    },
  },
  {
    tool: "Wapiti",
    sig: [
      "module",
      "http_request",
      "http_response",
      "wstg",
      "references",
      "cwe",
    ],
    map: {
      severity: "severity",
      name: "name",
      cwe: "cwe",
    },
  },
  {
    tool: "Nuclei",
    sig: [
      "template-id",
      "info.name",
      "info.severity",
      "matched-at",
      "matcher-name",
    ],
    map: {
      host: "host",
      port: "port",
      name: "info.name",
      severity: "info.severity",
      url: "url",
      pluginId: "template-id",
    },
  },
  {
    tool: "Dependency-Check",
    sig: [
      "Vulnerable Software",
      "CVSSv2",
      "CVSSv3",
      "CWE",
      "Notes",
      "References",
    ],
    map: {
      name: "Vulnerable Software",
      severity: "Severity",
      cvss: "CVSSv3",
      cve: "CVE",
    },
  },
];

export var TOKENS = {
  host: ["host", "ip", "target", "address", "asset"],
  severity: [
    "sev",
    "risk",
    "threat",
    "priority",
    "level",
    "critical",
    "impact",
    "rating",
  ],
  cvss: ["cvss", "score"],
  name: ["name", "title", "alert", "issue", "vuln", "finding"],
  cve: ["cve"],
  cwe: ["cwe"],
  vector: ["vector"],
  port: ["port"],
  protocol: ["proto"],
  description: ["desc", "detail", "summary"],
  solution: ["sol", "remed", "fix"],
  pluginId: ["plugin", "qid", "oid"],
  url: ["url", "uri", "path"],
  scanDate: ["date", "time"],
};

var GENERIC_COLS = ["title", "severity", "solution", "host", "url", "risk", "cve", "cwe", "port", "path", "confidence", "description", "name", "target", "uri"];
export function detectTool(headers) {
  var H = headers.map(function (x) {
      return String(x || "")
        .trim()
        .toLowerCase();
    }),
    best = null;
  PRESETS.forEach(function (p) {
    var hit = p.sig.filter(function (s) {
        return H.indexOf(s.toLowerCase()) >= 0;
      }),
      m = hit.length;
    /* words every scanner CSV has (Title, Severity, Host…) can't name the tool alone: at least one match has to
       be the tool's own column (QID, Plugin ID, NVT…), or any CSV is "Qualys VM" (BUG-P04-05) */
    var own = hit.filter(function (s) {
      return GENERIC_COLS.indexOf(s.toLowerCase()) < 0;
    }).length;
    if (m >= 2 && own && (!best || m > best.matched))
      best = {
        preset: p,
        matched: m,
        total: p.sig.length,
      };
  });
  return best;
}
/* Column guessing: exact names first, then whole-word matches — "Description" must never map to host because it contains "ip" */

/* Column guessing: exact names first, then whole-word matches — "Description" must never map to host because it contains "ip" */
export var EXACT = {
  host: [
    "host",
    "ip",
    "ip address",
    "hostname",
    "target",
    "asset",
    "fqdn",
    "dns name",
  ],
  severity: ["severity", "risk", "threat", "risk rating"],
  cvss: [
    "cvss v3.0 base score",
    "cvss3",
    "cvss v3 base score",
    "cvss",
    "cvss score",
    "score",
  ],
  name: [
    "name",
    "title",
    "plugin name",
    "vulnerability",
    "finding",
    "issue",
    "alert",
  ],
  cve: ["cve", "cves", "cve id"],
  cwe: ["cwe", "cwe id"],
  port: ["port"],
  protocol: ["protocol"],
  description: ["description", "synopsis", "details"],
  solution: ["solution", "remediation", "fix"],
  pluginId: ["plugin id", "plugin", "qid", "oid", "rule id", "template-id"],
  url: ["url", "uri", "path", "endpoint"],
  vector: ["cvss vector", "cvss3 vector", "vector"],
  scanDate: ["scan date", "date", "last seen", "first seen"],
};

export function guessMapping(headers) {
  var map = {},
    used = {};
  function take(f, h) {
    if (h && !used[h] && !map[f]) {
      map[f] = h;
      used[h] = 1;
    }
  }
  Object.keys(EXACT).forEach(function (f) {
    EXACT[f].forEach(function (n) {
      take(
        f,
        headers.find(function (h) {
          return h.trim().toLowerCase() === n;
        }),
      );
    });
  });
  Object.keys(TOKENS).forEach(function (f) {
    if (map[f]) return;
    var hit = headers.find(function (h) {
      if (used[h]) return false;
      var l = " " + h.toLowerCase().replace(/[^a-z0-9]+/g, " ") + " ";
      return TOKENS[f].some(function (t) {
        return t.length > 2
          ? l.indexOf(" " + t) >= 0
          : l.indexOf(" " + t + " ") >= 0;
      });
    });
    take(f, hit);
  });
  return map;
}

export function normSev(raw, cvss?, unknownAs?) {
  var s = String(raw == null ? "" : raw)
    .trim()
    .toLowerCase();
  if (/^(crit|urgent|emergency|severe|fatal|blocker|p0\b|p1\b|s1\b)/.test(s))
    return "critical";
  if (/^(high|important|serious|error|major|p2\b|s2\b)/.test(s)) return "high";
  if (/^(med|moderate|warn|p3\b|s3\b)/.test(s)) return "medium";
  if (/^(low|minor|note|p4\b|s4\b)/.test(s)) return "low";
  /* "negligible"/"trivial" (Grype, Trivy, distro trackers) with a real CVSS is the lowest real severity, not info,
     so it still gets an SLA; without a score it is info */
  if (/^(negligible|trivial)/.test(s)) return parseFloat(cvss) > 0 ? "low" : "info";
  if (/^(info|none|log|p5\b|s5\b)/.test(s) || s === "0")
    return "info";

  var c = parseFloat(cvss);
  /* numbers: "4.0", "7", "10.0". Decimals and values above 5 are CVSS-like; whole numbers 1–5 are a 1–5 scale */
  if (/^\d+(\.\d+)?$/.test(s)) {
    var n = parseFloat(s);
    if (n > 5 || s.indexOf(".") >= 0) {
      if (n >= 9) return "critical";
      if (n >= 7) return "high";
      if (n >= 4) return "medium";
      if (n > 0) return "low";
      return "info";
    }
    if (n === 5) return "critical";
    if (n === 4) return "high";
    if (n === 3) return "medium";
    if (n === 2) return "low";
    return "info";
  }

  if (c >= 9) return "critical";
  if (c >= 7) return "high";
  if (c >= 4) return "medium";
  if (c > 0) return "low";
  /* a severity word we don't know and no score: don't bury it as info — medium keeps it in the queue */
  return s ? unknownAs || "medium" : "info";
}
