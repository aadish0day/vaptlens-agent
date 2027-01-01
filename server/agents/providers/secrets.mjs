/* Secrets that must never reach a third-party AI provider or an approval mail.
   Pure (no node imports): the browser redactor (src/lib/redaction.ts) uses the same list.
   Checked by tests/test-redaction-leak.mjs. */

export const SECRET_PATTERNS = [
  [
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    "[PRIVATE-KEY-REDACTED]",
  ],
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[AWS-KEY-REDACTED]"],
  [/\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g, "[JWT-REDACTED]"],
  [
    /\b(gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,})/g,
    "[TOKEN-REDACTED]",
  ],
  [/\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [TOKEN-REDACTED]"],
  [/\b((?:set-)?cookie\s*:\s*)[^\r\n]+/gi, "$1[COOKIE-REDACTED]"],
  /* user:password@ in URLs and connection strings */
  [/\b([a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:)[^\s@/]+@/gi, "$1[SECRET-REDACTED]@"],
  /* AI1: password hashes: crypt ($1$ $5$ $6$ $2b$ $y$ yescrypt, argon2) and pwdump LM:NT pairs */
  [/\$(?:1|2[abxy]|5|6|7|y|gy|argon2(?:id|i|d))\$[./A-Za-z0-9$=,+-]{8,}/g, "[HASH-REDACTED]"],
  [/\b[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}\b/g, "[HASH-REDACTED]"],
  /* AI1: SNMP community strings: "community : public", "community string 'x'", and Nessus's list after
     "community strings :" ("  - public\n  - private") */
  [/\b(community\s+strings?\b[^\r\n:]{0,60}:)((?:\s*-[ \t]*[^\r\n]+)+)/gi, "$1 [SECRET-REDACTED]"],
  [/\b((?:snmp\s+)?community(?:\s+(?:string|name))?)(\s*[:=]\s*)(["']?)([^\s"',;]{1,64})/gi, "$1$2$3[SECRET-REDACTED]"],
  [/\b(community(?:\s+(?:string|name))?\s+)(["'])[^"'\r\n]{1,64}\2/gi, "$1$2[SECRET-REDACTED]$2"],
  /* AI1: password 'x' / password "x" (no colon) */
  [/\b((?:pass(?:word|wd|phrase)?|pwd|secret)\s+)(["'])[^"'\r\n]{1,128}\2/gi, "$1$2[SECRET-REDACTED]$2"],
  /* AI1: user / password after a credential word: "credentials: admin / s3cret", "login admin/s3cret" */
  [
    /\b((?:credentials?|logins?|log in|logon|account|user(?:name)?\s*\/\s*password)(?:\s*[:=]\s*|\s+))([A-Za-z0-9._@\\-]{1,64})(\s*\/\s*)([^\s,;'"/]{1,64})(?=$|[\s,;.'")])/gim,
    "$1$2$3[SECRET-REDACTED]",
  ],
  /* password=…, api_key: "…", client_secret=… */
  [
    /\b([\w.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credentials?)[\w.-]*)(\s*[:=]\s*)(["']?)([^\s"',;]{4,})/gi,
    "$1$2$3[SECRET-REDACTED]",
  ],
  /* long high-entropy runs: hex keys and base64/base64url tokens (mixed case and digits, no "/" so paths survive) */
  [/(?<![\w-])[A-Fa-f0-9]{40,}(?![\w-])/g, "[SECRET-REDACTED]"],
  [
    /(?<![\w+-])(?=[A-Za-z0-9+_-]*\d)(?=[A-Za-z0-9+_-]*[a-z])(?=[A-Za-z0-9+_-]*[A-Z])[A-Za-z0-9+_-]{40,}={0,2}/g,
    "[SECRET-REDACTED]",
  ],
];

export function scrubSecrets(value) {
  if (typeof value === "string")
    return SECRET_PATTERNS.reduce((s, [re, rep]) => s.replace(re, rep), value);
  if (Array.isArray(value)) return value.map(scrubSecrets);
  if (value && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value)) out[k] = scrubSecrets(value[k]);
    return out;
  }
  return value;
}

