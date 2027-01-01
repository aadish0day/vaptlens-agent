import { canonHost, crossSourceAliases, fingerprint, reEsc } from "@/lib/engine";
import { scrubSecrets } from "../../server/agents/providers/secrets.mjs";

export interface RedactorOptions {
  salt?: string;
  aliases?: Record<string, string>;
}

export interface RedactionStats {
  total: number;
  hosts: number;
  ips: number;
  emails: number;
  users: number;
}

export interface RedactionMaps {
  map: Record<string, string>;
  reverseMap: Record<string, string>;
  stats: RedactionStats;
}

export interface RedactionResult<T> extends RedactionMaps {
  findings: T[];
}

export interface Redactor {
  registerHost: (host: string) => string;
  redactText: (text: string) => string;
  redactFinding: <T extends Record<string, any>>(finding: T) => T;
  redactFindings: <T extends Record<string, any>>(findings: T[]) => RedactionResult<T>;
  getMaps: () => RedactionMaps;
}

export interface DeduplicationResult<T> {
  unique: T[];
  duplicates: T[];
  total: number;
}

type Category = "HOST" | "IP" | "USER" | "EMAIL";

const PSEUDO_RE = /^(?:HOST|IP|USER|EMAIL)-[0-9A-F]{4}(?:[0-9A-F]{2})?$/;

const TEXT_FIELDS = [
  "key", // engine fingerprint host|port|plugin: the server uses it as the finding id in LLM prompts
  "id",
  "name",
  "title",
  "desc",
  "description",
  "fix",
  "sol",
  "solution",
  "evidence",
  "url",
  "path",
  "location",
  "owner",
  "subnet",
] as const;

const WIN_PATH_PREFIXES = new Set([
  "windows",
  "users",
  "program",
  "programdata",
  "system32",
  "syswow64",
  "inetpub",
  "temp",
  "tmp",
  "appdata",
  "local",
  "roaming",
  "public",
  "default",
  "all",
  "etc",
  "usr",
  "var",
  "opt",
  "home",
  "root",
  "bin",
  "sbin",
  "lib",
  "dev",
  "proc",
  "sys",
  "mnt",
  "boot",
]);

const WIN_PATH_SEGMENTS = new Set([
  "system32",
  "syswow64",
  "drivers",
  "config",
  "temp",
  "logs",
  "bin",
  "lib",
  "etc",
  "wwwroot",
  "desktop.ini",
  "ntuser.dat",
]);

const FILE_EXT_RE = /\.(?:exe|dll|sys|ini|log|txt|conf|cfg|json|xml|yml|yaml|ps1|bat|cmd|sh|py|js|ts|msi|cab)$/i;

const GENERIC_HOME_DIRS = new Set(["public", "default", "shared", "all users"]);

/** FNV-1a 32-bit hash returning an unsigned 32-bit integer. */
function fnv1a32(input: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function isIPv4(value: string): boolean {
  const ipOnly = value.split("/")[0];
  const parts = ipOnly.split(".");
  if (parts.length !== 4) return false;
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(parts[i])) return false;
    const n = Number(parts[i]);
    if (n < 0 || n > 255) return false;
  }
  if (value.includes("/")) {
    const cidr = value.split("/")[1];
    if (!/^\d{1,2}$/.test(cidr)) return false;
    const c = Number(cidr);
    if (c < 0 || c > 32) return false;
  }
  return true;
}

function isIPv6(value: string): boolean {
  const clean = value.replace(/^\[|\]$/g, "").split("%")[0];
  if (!clean.includes(":")) return false;
  // Must have '::' or at least 7 colons to avoid HH:MM:SS timestamps
  const colonCount = (clean.match(/:/g) || []).length;
  if (!clean.includes("::") && colonCount < 7) return false;
  return /^[0-9a-fA-F:.]+$/.test(clean);
}

function splitHostPort(raw: string): { addr: string; port: string; bracketed: boolean } {
  const trimmed = raw.trim();
  // Bracketed IPv6 with optional :port -> [::1]:8080 or [::1]
  const bracketMatch = /^\[([^\]]+)\](:\d{1,5})?$/.exec(trimmed);
  if (bracketMatch) {
    return {
      addr: bracketMatch[1],
      port: bracketMatch[2] || "",
      bracketed: true,
    };
  }
  // Single colon followed by port (not an unbracketed IPv6 with multiple colons)
  const colonCount = (trimmed.match(/:/g) || []).length;
  if (colonCount === 1) {
    const portMatch = /^([^:]+)(:\d{1,5})$/.exec(trimmed);
    if (portMatch) {
      return {
        addr: portMatch[1],
        port: portMatch[2],
        bracketed: false,
      };
    }
  }
  return { addr: trimmed, port: "", bracketed: false };
}

/**
 * Creates a deterministic, stateful redactor instance for hosts, IPs, emails, and usernames.
 */
export function createRedactor(options?: RedactorOptions): Redactor {
  const salt = (options && options.salt) || "vaptlens-default-salt";
  const aliases = options && options.aliases;

  const map: Record<string, string> = {};
  const reverseMap: Record<string, string> = {};
  const categoryMaps: Record<Category, Record<string, string>> = {
    HOST: {},
    IP: {},
    USER: {},
    EMAIL: {},
  };
  const counts: Record<Category, number> = {
    HOST: 0,
    IP: 0,
    USER: 0,
    EMAIL: 0,
  };

  // Lookup table of known host/IP/alias/short-name tokens -> pseudonym
  const hostTokens: Record<string, string> = {};
  /* registrable domains of the hosts seen (app.client.com → client.com): other names under them are the client's too.
     ponytail: last two labels, so a host under co.uk-style suffixes masks the whole suffix; use a PSL if that matters */
  const ownDomains: Record<string, true> = {};
  const oddKeys: string[] = [];
  let oddRe: RegExp | null = null;
  function setToken(k: string, pseudo: string) {
    if (hostTokens[k] === undefined && !/^[A-Za-z0-9._-]+$/.test(k)) {
      oddKeys.push(k);
      oddRe = null;
    }
    hostTokens[k] = pseudo;
  }

  /* 4 hex digits (HOST-1A2B) while that space has room; after a few collisions a name gets 6 digits (16.7M per
     category), so a 70k-host import doesn't probe a nearly full 65,536 table for every value (BUG-P06-22, N-29) */
  function getOrCreatePseudonym(category: Category, normalizedValue: string): string {
    const existing = categoryMaps[category][normalizedValue];
    if (existing) return existing;

    let candidate = "";
    const free = (next: string) => reverseMap[next] === undefined || reverseMap[next] === normalizedValue;
    for (let probe = 0; probe < 72 && !candidate; probe++) {
      const seed =
        probe === 0
          ? `${salt}:${category}:${normalizedValue}`
          : `${salt}:${category}:${normalizedValue}#${probe}`;
      const hash = fnv1a32(seed);
      const hex =
        probe < 8
          ? (((hash >>> 16) ^ hash) & 0xffff).toString(16).toUpperCase().padStart(4, "0")
          : (hash & 0xffffff).toString(16).toUpperCase().padStart(6, "0");
      const next = `${category}-${hex}`;
      if (free(next)) candidate = next;
    }

    if (!candidate) {
      // all hash probes collided (practically never): walk the 6-digit space
      const base = fnv1a32(`${salt}:${category}:${normalizedValue}`) & 0xffffff;
      for (let i = 0; i < 0x1000000 && !candidate; i++) {
        const next = `${category}-${((base + i) & 0xffffff).toString(16).toUpperCase().padStart(6, "0")}`;
        if (reverseMap[next] === undefined) candidate = next;
      }
    }

    categoryMaps[category][normalizedValue] = candidate;
    if (map[normalizedValue] === undefined) {
      map[normalizedValue] = candidate;
    }
    reverseMap[candidate] = normalizedValue;
    counts[category]++;
    return candidate;
  }

  function registerHost(host: string): string {
    const raw = String(host || "").trim();
    if (!raw) return "";
    if (PSEUDO_RE.test(raw)) return raw;

    const { addr, port } = splitHostPort(raw);
    const canonAddr = canonHost(addr, aliases);
    if (!canonAddr) return "";

    const isIp = isIPv4(canonAddr) || isIPv6(canonAddr);
    const category: Category = isIp ? "IP" : "HOST";
    const pseudo = getOrCreatePseudonym(category, canonAddr);

    setToken(canonAddr, pseudo);
    const rawLower = addr.toLowerCase();
    if (rawLower && rawLower !== canonAddr) {
      setToken(rawLower, pseudo);
    }

    if (!isIp && canonAddr.includes(".")) {
      ownDomains[canonAddr.split(".").slice(-2).join(".")] = true;
      const shortName = canonAddr.split(".")[0];
      if (
        shortName.length > 3 &&
        /[a-z]/i.test(shortName) &&
        /^[a-z0-9-]+$/i.test(shortName)
      ) {
        if (!hostTokens[shortName]) {
          setToken(shortName, pseudo);
        }
      }
    }

    return port ? `${pseudo}${port}` : pseudo;
  }

  function redactText(text: string): string {
    if (!text || typeof text !== "string") return text;
    // 0) Secrets (passwords, keys, tokens, cookies, private keys): never pseudonymised, just removed
    let out: string = scrubSecrets(text);

    // a) Emails
    out = out.replace(
      /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
      (match) => getOrCreatePseudonym("EMAIL", match.toLowerCase())
    );

    // b) Windows domain usernames (DOMAIN\user)
    out = out.replace(
      /\b([A-Za-z0-9._-]{2,20})\\([A-Za-z0-9._$-]{2,32})\b/g,
      (match, domain: string, user: string, offset: number, full: string) => {
        if (offset > 0) {
          const prev = full[offset - 1];
          if (prev === "\\" || prev === "/") return match;
        }
        const domLower = domain.toLowerCase();
        const userLower = user.toLowerCase();
        if (
          WIN_PATH_PREFIXES.has(domLower) ||
          WIN_PATH_SEGMENTS.has(userLower) ||
          FILE_EXT_RE.test(user)
        ) {
          return match;
        }
        return getOrCreatePseudonym("USER", `${domLower}\\${userLower}`);
      }
    );

    // c) Home directory usernames (/home/<user>, /Users/<user>, C:\Users\<user>)
    out = out.replace(
      /(\/home\/|\/Users\/)([A-Za-z0-9._-]{1,32})(?=\/|$|[\s"'`),;:])/g,
      (match, prefix: string, user: string) => {
        if (PSEUDO_RE.test(user) || GENERIC_HOME_DIRS.has(user.toLowerCase())) {
          return match;
        }
        return `${prefix}${getOrCreatePseudonym("USER", user.toLowerCase())}`;
      }
    );
    out = out.replace(
      /([A-Za-z]:\\Users\\)([A-Za-z0-9._-]{1,32})(?=\\|$|[\s"'`),;:])/gi,
      (match, prefix: string, user: string) => {
        if (PSEUDO_RE.test(user) || GENERIC_HOME_DIRS.has(user.toLowerCase())) {
          return match;
        }
        return `${prefix}${getOrCreatePseudonym("USER", user.toLowerCase())}`;
      }
    );

    // d) Explicit user/account key-value patterns
    out = out.replace(
      /\b(user(?:name)?|account|login|owner)(\s*[:=]\s*)(["']?)([A-Za-z0-9._-]{2,32})(["']?)/gi,
      (match, label: string, sep: string, q1: string, user: string, q2: string) => {
        if (PSEUDO_RE.test(user)) return match;
        const pseudo = getOrCreatePseudonym("USER", user.toLowerCase());
        return `${label}${sep}${q1}${pseudo}${q2}`;
      }
    );

    // e) Known registered hosts/aliases/short-names, whole tokens only. A match can't be preceded or followed by
    //    [A-Za-z0-9._-], so for names made of those characters it is a whole run of them: one lookup per run.
    //    (It used to rebuild one regex of every known name per call: O(n²), 35 s for 5,000 CSV rows, N-29.)
    out = out.replace(/[A-Za-z0-9._-]+/g, (match) => {
      if (PSEUDO_RE.test(match)) return match;
      return hostTokens[match.toLowerCase()] || match;
    });
    // names with other characters (IPv6 "fe80::1"): few, so a regex of just those, rebuilt only when one is added
    if (oddKeys.length > 0) {
      if (!oddRe) {
        const odd = oddKeys.slice().sort((a, b) => b.length - a.length);
        oddRe = new RegExp(
          `(?<![A-Za-z0-9._-])(?:${odd.map((k) => reEsc(k)).join("|")})(?![A-Za-z0-9._-])`,
          "gi"
        );
      }
      out = out.replace(oddRe as RegExp, (match) => {
        if (PSEUDO_RE.test(match)) return match;
        return hostTokens[match.toLowerCase()] || match;
      });
    }

    // f) Internal domain hostnames
    out = out.replace(
      /(?<![A-Za-z0-9._-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:local|corp|internal|lan|intranet|home\.arpa|private)(?![A-Za-z0-9._-])/gi,
      (match) => {
        if (PSEUDO_RE.test(match)) return match;
        return registerHost(match);
      }
    );

    // f2) Other names under the client's own domains (www.client.com when the host is app.client.com)
    const doms = Object.keys(ownDomains);
    if (doms.length > 0) {
      out = out.replace(
        /(?<![A-Za-z0-9._@-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9])/g,
        (match) => {
          if (PSEUDO_RE.test(match)) return match;
          const low = match.toLowerCase();
          return doms.some((d) => low === d || low.endsWith("." + d))
            ? registerHost(match)
            : match;
        }
      );
    }

    // g) Remaining IPv4 addresses (including CIDR /24, preserving :port)
    out = out.replace(
      /(?<![\d.])((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:3[0-2]|[12]?\d))?)(:\d{1,5})?(?![\d.])/g,
      (_match, ipPart: string, portPart: string | undefined) => {
        const pseudo = getOrCreatePseudonym("IP", ipPart);
        return portPart ? `${pseudo}${portPart}` : pseudo;
      }
    );

    // h) Remaining IPv6 addresses (avoiding HH:MM:SS timestamps)
    // Bracketed IPv6 with optional :port
    out = out.replace(
      /\[([0-9a-fA-F:.]+(?:%[A-Za-z0-9._-]+)?)\](:\d{1,5})?/g,
      (match, inner: string, portPart: string | undefined) => {
        if (!isIPv6(inner)) return match;
        const clean = inner.split("%")[0].toLowerCase();
        const pseudo = getOrCreatePseudonym("IP", clean);
        return portPart ? `${pseudo}${portPart}` : pseudo;
      }
    );
    // Unbracketed full 8-group IPv6
    out = out.replace(
      /(?<![0-9a-fA-F:])((?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?:%[A-Za-z0-9._-]+)?)(?![0-9a-fA-F:])/g,
      (match) => {
        const clean = match.split("%")[0].toLowerCase();
        return getOrCreatePseudonym("IP", clean);
      }
    );
    // Unbracketed compressed IPv6 (contains '::')
    out = out.replace(
      /(?<![0-9a-fA-F:])((?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{0,4}::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9._-]+)?)(?![0-9a-fA-F:])/g,
      (match) => {
        if (match === "::") return match;
        if (!isIPv6(match)) return match;
        const clean = match.split("%")[0].toLowerCase();
        return getOrCreatePseudonym("IP", clean);
      }
    );

    return out;
  }

  function redactFinding<T extends Record<string, any>>(finding: T): T {
    const cloned = Object.assign({}, finding) as Record<string, any>;

    if (typeof finding.host === "string" && finding.host.trim()) {
      cloned.host = registerHost(finding.host);
    } else {
      cloned.host = "HOST-?";
    }

    for (let i = 0; i < TEXT_FIELDS.length; i++) {
      const field = TEXT_FIELDS[i];
      if (typeof finding[field] === "string") {
        cloned[field] = redactText(finding[field]);
      }
    }

    /* reference links can name internal hosts too (I18) */
    if (Array.isArray(finding.refs)) {
      cloned.refs = finding.refs.map((u: any) => (typeof u === "string" ? redactText(u) : u));
    }

    if (typeof finding.email === "string" && finding.email.trim()) {
      const trimmed = finding.email.trim();
      cloned.email = PSEUDO_RE.test(trimmed)
        ? trimmed
        : getOrCreatePseudonym("EMAIL", trimmed.toLowerCase());
    }

    if (typeof finding.user === "string" && finding.user.trim()) {
      const trimmed = finding.user.trim();
      cloned.user = PSEUDO_RE.test(trimmed)
        ? trimmed
        : getOrCreatePseudonym("USER", trimmed.toLowerCase());
    }

    if (typeof finding.username === "string" && finding.username.trim()) {
      const trimmed = finding.username.trim();
      cloned.username = PSEUDO_RE.test(trimmed)
        ? trimmed
        : getOrCreatePseudonym("USER", trimmed.toLowerCase());
    }

    // Populate canonical Module 1 common schema fields alongside internal fields
    cloned.title = cloned.title ?? cloned.name ?? "";
    cloned.severity = cloned.severity ?? cloned.sev ?? "info";
    cloned.cvss = typeof cloned.cvss === "number" ? cloned.cvss : Number(cloned.cvss) || 0;
    cloned.cveIds = Array.isArray(cloned.cveIds)
      ? cloned.cveIds
      : Array.isArray(cloned.cves)
        ? cloned.cves
        : [];
    cloned.port = cloned.port ?? null;
    cloned.service = cloned.service ?? cloned.proto ?? null;
    cloned.description = cloned.description ?? cloned.desc ?? "";
    cloned.solution = cloned.solution ?? cloned.fix ?? cloned.sol ?? "";
    cloned.scanner = cloned.scanner ?? cloned.tool ?? "Unknown";
    cloned.timestamp = cloned.timestamp ?? cloned.date ?? null;

    return cloned as T;
  }

  function getMaps(): RedactionMaps {
    return {
      map: Object.assign({}, map),
      reverseMap: Object.assign({}, reverseMap),
      stats: {
        total: counts.HOST + counts.IP + counts.EMAIL + counts.USER,
        hosts: counts.HOST,
        ips: counts.IP,
        emails: counts.EMAIL,
        users: counts.USER,
      },
    };
  }

  function redactFindingsList<T extends Record<string, any>>(findings: T[]): RedactionResult<T> {
    for (let i = 0; i < findings.length; i++) {
      const h = findings[i] && findings[i].host;
      if (typeof h === "string" && h.trim()) {
        registerHost(h);
      }
    }
    const redacted = findings.map((f) => redactFinding(f));
    const maps = getMaps();
    return {
      findings: redacted,
      stats: maps.stats,
      map: maps.map,
      reverseMap: maps.reverseMap,
    };
  }

  return {
    registerHost,
    redactText,
    redactFinding,
    redactFindings: redactFindingsList,
    getMaps,
  };
}

/**
 * Redacts an array of findings in a single pass with pre-registered hosts.
 */
export function redactFindings<T extends Record<string, any>>(
  findings: T[],
  options?: RedactorOptions
): RedactionResult<T> {
  return createRedactor(options).redactFindings(findings);
}

/**
 * Restores redacted pseudonyms in text using a reverseMap.
 */
export function unmaskText(text: string, reverseMap: Record<string, string>): string {
  if (!text || typeof text !== "string" || !reverseMap) return text;
  return text.replace(/\b(?:HOST|IP|USER|EMAIL)-[0-9A-F]{4}(?:[0-9A-F]{2})?\b/g, (match) => {
    return reverseMap[match] !== undefined ? reverseMap[match] : match;
  });
}

/**
 * Deduplicates findings by canonical host, port, and sorted CVEs or normalized title/name.
 */
export function deduplicateFindings<T extends Record<string, any>>(
  findings: T[],
  aliases?: Record<string, string>
): DeduplicationResult<T> {
  const seen: Record<string, boolean> = {};
  const unique: T[] = [];
  const duplicates: T[] = [];

  /* the engine's key and its cross-scanner merge, so the upload preview's "unique" matches the count after import (BUG-P00-03) */
  const keyed = findings.map((f) =>
    aliases || !f.key ? { ...f, host: canonHost(f.host, aliases), key: fingerprint({ ...f, host: canonHost(f.host, aliases) }) } : f,
  );
  const merged = crossSourceAliases(keyed);
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const key = merged[keyed[i].key] || keyed[i].key;

    if (seen[key]) {
      duplicates.push(f);
    } else {
      seen[key] = true;
      unique.push(f);
    }
  }

  return {
    unique,
    duplicates,
    total: findings.length,
  };
}
