/* DB Studio mock data: pure, no dependencies, deterministic for a seed.
   generateRows(columns, count, {seed, nulls}) → [{column: value}] with values as text Postgres can cast (or null);
   columns whose generator is "default" are left out of the rows so their default (or identity) fills them.
   columns: {name, type (format_type text), nullable, default, identity?, generated?, enumValues?, maxLength?,
             fk?: {values, key?, pos?}, unique?, after?, generator?}
   - fk.values: existing referenced keys; for a multi-column key, tuples plus key (constraint) and pos (column index),
     so the columns of one key are picked from the same tuple
   - after: for a unique integer column, the largest existing value: new values count up from it, so they never collide
   Self-check: node dbconsole/mockgen.mjs */
import { fileURLToPath } from "node:url";

export const GENERATORS = [
  ["name", "Full name"], ["first_name", "First name"], ["last_name", "Last name"], ["email", "Email"], ["phone", "Phone"],
  ["company", "Company"], ["city", "City"], ["country", "Country"], ["address", "Street address"], ["url", "URL"],
  ["ipv4", "IPv4 address"], ["ipv6", "IPv6 address"], ["uuid", "UUID"], ["word", "Word"], ["sentence", "Sentence"],
  ["paragraph", "Paragraph"], ["int", "Integer"], ["float", "Decimal number"], ["money", "Money amount"], ["bool", "Boolean"],
  ["date", "Date"], ["timestamp", "Timestamp"], ["json", "Small JSON object"], ["hex", "Hex string"], ["cve", "CVE id"],
  ["severity", "Severity"], ["null", "Always null"], ["default", "Column default (skip)"],
].map(([id, label]) => ({ id, label }));
const IDS = new Set(GENERATORS.map((g) => g.id));

const FIRST = ["Ada", "Alan", "Grace", "Linus", "Margaret", "Dennis", "Barbara", "Ken", "Radia", "Tim", "Frances", "Edsger", "Katherine", "Donald", "Hedy", "Vint", "Sophie", "Bjarne", "Anita", "Guido"];
const LAST = ["Lovelace", "Turing", "Hopper", "Torvalds", "Hamilton", "Ritchie", "Liskov", "Thompson", "Perlman", "Berners-Lee", "Allen", "Dijkstra", "Johnson", "Knuth", "Lamarr", "Cerf", "Wilson", "Stroustrup", "Borg", "van Rossum"];
const COMPANY = ["Acme", "Globex", "Initech", "Umbrella", "Hooli", "Stark", "Wayne", "Tyrell", "Cyberdyne", "Soylent", "Vandelay", "Massive Dynamic"];
const SUFFIX = ["Ltd", "Inc", "GmbH", "Labs", "Systems", "Group"];
const CITY = ["Pune", "Berlin", "Lisbon", "Osaka", "Toronto", "Nairobi", "Lima", "Oslo", "Austin", "Hanoi", "Dublin", "Perth", "Seville", "Accra", "Montreal"];
const COUNTRY = ["India", "Germany", "Portugal", "Japan", "Canada", "Kenya", "Peru", "Norway", "United States", "Vietnam", "Ireland", "Australia", "Spain", "Ghana"];
const STREET = ["Main St", "Oak Avenue", "Station Road", "Elm Street", "High Street", "Lake View", "Park Lane", "Mill Road"];
const WORDS = ["alpha", "bravo", "cobalt", "delta", "ember", "falcon", "granite", "harbor", "iris", "juniper", "kestrel", "lumen", "matrix", "nimbus", "orbit", "prism", "quartz", "raven", "signal", "tundra", "umber", "vector", "willow", "xenon", "yarrow", "zephyr"];
const SEVERITY = ["critical", "high", "medium", "low", "info"];

/* mulberry32 seeded by a string hash: one stream per column, so adding a column doesn't change the others */
function hash(s) {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
}
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const INT_MAX = { smallint: 32767, integer: 2147483647, bigint: 9007199254740991 };
/* what a format_type string says: base type (no []), array, max length, numeric precision/scale */
export function typeInfo(type) {
  let t = String(type || "").toLowerCase().trim();
  const array = t.endsWith("[]");
  if (array) t = t.replace(/(\[\])+$/, "");
  const n = /^(character varying|varchar|character|char|bit varying|bit)\((\d+)\)/.exec(t);
  const num = /^numeric\((\d+)(?:,\s*(\d+))?\)/.exec(t);
  return {
    base: t.replace(/\(.*\)/, "").trim(),
    array,
    maxLength: n ? Number(n[2]) : null,
    precision: num ? Number(num[1]) : null,
    scale: num ? Number(num[2] || 0) : null,
  };
}
const TEXTY = /^(text|character varying|varchar|character|char|bpchar|citext|name)$/;

/* the generator a column gets when none is chosen */
export function inferGenerator(col) {
  if (col.generated || col.identity || col.default != null) return "default";
  if (col.enumValues?.length) return { pick: col.enumValues };
  if (col.fk) return "fk";
  const { base } = typeInfo(col.type);
  const n = String(col.name || "").toLowerCase();
  if (base === "uuid") return "uuid";
  if (base === "boolean") return "bool";
  if (base === "inet") return "ipv4";
  if (base === "cidr") return "cidr";
  if (base === "bytea") return "hex";
  if (base === "json" || base === "jsonb") return "json";
  if (base === "date") return "date";
  if (/^timestamp/.test(base)) return "timestamp";
  if (/^time( |$)/.test(base)) return "time";
  if (base === "interval") return "interval";
  if (base === "money") return "money";
  if (/^(smallint|integer|bigint)$/.test(base)) return "int";
  if (/^(numeric|real|double precision|decimal)$/.test(base)) return "float";
  if (!TEXTY.test(base)) return "unknown";
  if (/e_?mail/.test(n)) return "email";
  if (/(^|_)(first_?name|given_?name|fname)$/.test(n)) return "first_name";
  if (/(^|_)(last_?name|surname|family_?name|lname)$/.test(n)) return "last_name";
  if (/(^|_)ipv?6/.test(n)) return "ipv6";
  if (/(^|_)ip(v4)?(_|$)|ip_?addr/.test(n)) return "ipv4";
  if (/^cve/.test(n) || /_cve$/.test(n)) return "cve";
  if (/severity/.test(n)) return "severity";
  if (/uuid|guid/.test(n)) return "uuid";
  if (/_at$|_on$|timestamp|^date|_date$/.test(n)) return "timestamp";
  if (/phone|mobile|tel$/.test(n)) return "phone";
  if (/company|org(anization|anisation)?$|vendor|employer/.test(n)) return "company";
  if (/city|town/.test(n)) return "city";
  if (/country/.test(n)) return "country";
  if (/address|street/.test(n)) return "address";
  if (/url|website|link|href|homepage/.test(n)) return "url";
  if (/hash|sha|md5|hex|token|digest/.test(n)) return "hex";
  if (/(^|_)(name|full_?name|owner|author|user_?name|username|contact)$/.test(n)) return "name";
  if (/descr|notes?$|comment|body|summary|details?$|text$|message/.test(n)) return "sentence";
  if (/title|label|subject/.test(n)) return "sentence";
  return "word";
}

const pad = (n, w = 2) => String(n).padStart(w, "0");
const isoDay = (r) => {
  const t = Date.UTC(2020, 0, 1) + Math.floor(r() * (Date.UTC(2027, 0, 1) - Date.UTC(2020, 0, 1)));
  return new Date(t);
};
function value(gen, r, info, i) {
  const pick = (a) => a[Math.floor(r() * a.length)];
  const int = (lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
  const hex = (n) => Array.from({ length: n }, () => "0123456789abcdef"[int(0, 15)]).join("");
  const numMax = info.precision != null ? 10 ** (info.precision - info.scale) - 1 : 10000;
  switch (gen) {
    case "first_name": return pick(FIRST);
    case "last_name": return pick(LAST);
    case "name": return pick(FIRST) + " " + pick(LAST);
    case "email": return `${pick(FIRST)}.${pick(LAST)}${int(1, 999)}@example.com`.toLowerCase().replace(/[^a-z0-9.@-]/g, "");
    case "phone": return `+1-555-${pad(int(0, 999), 3)}-${pad(int(0, 9999), 4)}`;
    case "company": return pick(COMPANY) + " " + pick(SUFFIX);
    case "city": return pick(CITY);
    case "country": return pick(COUNTRY);
    case "address": return `${int(1, 999)} ${pick(STREET)}, ${pick(CITY)}`;
    case "url": return `https://${pick(WORDS)}.example.com/${pick(WORDS)}`;
    case "ipv4": return `${int(1, 223)}.${int(0, 255)}.${int(0, 255)}.${int(1, 254)}`;
    case "cidr": return `10.${int(0, 255)}.${int(0, 255)}.0/24`;
    case "ipv6": return Array.from({ length: 8 }, () => hex(4)).join(":");
    case "uuid": {
      const h = hex(32).split("");
      h[12] = "4";
      h[16] = "89ab"[int(0, 3)];
      const s = h.join("");
      return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
    }
    case "word": return pick(WORDS);
    case "sentence": {
      const w = Array.from({ length: int(4, 9) }, () => pick(WORDS)).join(" ");
      return w[0].toUpperCase() + w.slice(1) + ".";
    }
    case "paragraph": return Array.from({ length: int(3, 5) }, () => value("sentence", r, info, i)).join(" ");
    case "int": return String(int(info.precision != null ? 0 : 1, Math.min(10000, numMax, INT_MAX[info.base] ?? Infinity)));
    case "float": {
      const scale = info.scale ?? 2;
      return (r() * Math.min(10000, numMax + 1 - 10 ** -scale)).toFixed(scale);
    }
    case "money": return (r() * Math.min(100000, numMax)).toFixed(info.scale ?? 2);
    case "bool": return r() < 0.5 ? "true" : "false";
    case "date": return isoDay(r).toISOString().slice(0, 10);
    case "timestamp": {
      const s = isoDay(r).toISOString().slice(0, 19).replace("T", " ");
      return /with time zone/.test(info.base) ? s + "+00" : s;
    }
    case "time": return `${pad(int(0, 23))}:${pad(int(0, 59))}:${pad(int(0, 59))}`;
    case "interval": return `${int(1, 90)} days`;
    case "json": return JSON.stringify({ id: int(1, 1000), tag: pick(WORDS), ok: r() < 0.5 });
    case "hex": return info.base === "bytea" ? "\\x" + hex(16) : hex(16);
    case "cve": return `CVE-${int(2015, 2026)}-${int(1000, 49999)}`;
    case "severity": return pick(SEVERITY);
  }
  throw new Error("unknown generator: " + gen);
}
/* an array literal of 0–3 elements, each quoted */
const arrayLit = (items) => "{" + items.map((v) => '"' + String(v).replace(/(["\\])/g, "\\$1") + '"').join(",") + "}";

export function generateRows(columns, count, opts = {}) {
  const seed = String(opts.seed ?? 1);
  const nulls = opts.nulls !== false;
  const out = Array.from({ length: count }, () => ({}));
  const fkPick = new Map(); // multi-column key → per row tuple index, shared by its columns
  for (const col of columns) {
    const info = typeInfo(col.type);
    const maxLength = col.maxLength ?? info.maxLength;
    let gen = col.generated ? "default" : col.generator ?? inferGenerator(col);
    if (gen === "default") continue;
    if (typeof gen === "string" && !IDS.has(gen) && !["fk", "cidr", "time", "interval", "unknown"].includes(gen)) throw new Error(`${col.name}: unknown generator ${gen}`);
    if (gen && typeof gen === "object" && !(Array.isArray(gen.pick) && gen.pick.length)) throw new Error(`${col.name}: pick needs a list of values`);
    if (gen === "unknown") {
      if (!col.nullable) throw new Error(`${col.name}: no generator for type ${col.type}: choose one, or use the column default`);
      gen = "null";
    }
    const r = rng(hash(seed + "\u0000" + col.name));
    const seen = col.unique ? new Set() : null;
    let next = col.unique && gen === "int" && col.after != null ? Number(col.after) : null; // unique ints count up
    if (col.unique && gen === "int" && next == null) next = 0;
    for (let i = 0; i < count; i++) {
      if (gen === "null" || (nulls && col.nullable && !col.unique && r() < 0.1)) {
        out[i][col.name] = null;
        continue;
      }
      let v, tries = 0;
      do {
        if (gen === "fk") {
          const vals = col.fk.values;
          if (!vals.length) v = null;
          else if (col.fk.key) {
            const k = col.fk.key;
            if (!fkPick.has(k)) {
              const kr = rng(hash(seed + "\u0000fk\u0000" + k));
              fkPick.set(k, Array.from({ length: count }, () => Math.floor(kr() * vals.length)));
            }
            v = vals[fkPick.get(k)[i]][col.fk.pos ?? 0];
            tries = 99; // the tuple is shared: no retry per column
          } else v = vals[Math.floor(r() * vals.length)];
        } else if (typeof gen === "object") v = gen.pick[Math.floor(r() * gen.pick.length)];
        else if (next != null) v = String(++next);
        else v = value(gen, r, info, i);
        if (v != null && info.array && gen !== "fk" && typeof gen !== "object") {
          const items = [v];
          for (let k = Math.floor(r() * 3); k > 0; k--) items.push(value(gen, r, info, i));
          v = arrayLit(items);
        } else if (v != null && info.array) v = arrayLit([v]);
        if (v != null && maxLength && v.length > maxLength) v = v.slice(0, maxLength);
        if (!seen || v == null || !seen.has(v)) break;
        /* collision: after a few tries, a numbered suffix keeps text unique */
        if (++tries > 20 && TEXTY.test(info.base) && !info.array) {
          const tag = "-" + (i + 1);
          v = (maxLength ? v.slice(0, Math.max(0, maxLength - tag.length)) : v) + tag;
          if (!seen.has(v)) break;
        }
      } while (tries < 60);
      if (seen && v != null) {
        if (seen.has(v)) throw new Error(`${col.name}: can't make ${count} unique values with this generator`);
        seen.add(v);
      }
      out[i][col.name] = v;
    }
  }
  return out;
}

/* ---------- self-check ---------- */
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const assert = (await import("node:assert/strict")).default;
  const cols = [
    { name: "id", type: "integer", nullable: false, default: "nextval('t_id_seq'::regclass)" },
    { name: "email", type: "character varying(40)", nullable: false, unique: true },
    { name: "first_name", type: "text", nullable: true },
    { name: "created_at", type: "timestamp with time zone", nullable: false },
    { name: "src_ip", type: "inet", nullable: false },
    { name: "cve_id", type: "text", nullable: false },
    { name: "severity", type: "text", nullable: false },
    { name: "ref", type: "uuid", nullable: false },
    { name: "meta", type: "jsonb", nullable: false },
    { name: "price", type: "numeric(5,2)", nullable: false },
    { name: "code", type: "character varying(3)", nullable: false },
    { name: "tags", type: "text[]", nullable: false },
    { name: "mood", type: "mood", nullable: false, enumValues: ["happy", "sad"] },
    { name: "active", type: "boolean", nullable: false },
    { name: "net", type: "cidr", nullable: false },
    { name: "blob", type: "bytea", nullable: false },
    { name: "owner_id", type: "integer", nullable: false, fk: { values: ["7", "8"] } },
    { name: "seq", type: "integer", nullable: false, unique: true, after: 41 },
    { name: "kind", type: "text", nullable: false, generator: { pick: ["a", "b"] } },
    { name: "gen", type: "integer", nullable: false, generated: true },
    { name: "a1", type: "integer", nullable: false, fk: { key: "fk2", pos: 0, values: [["1", "x"], ["2", "y"]] } },
    { name: "a2", type: "text", nullable: false, fk: { key: "fk2", pos: 1, values: [["1", "x"], ["2", "y"]] } },
  ];
  const a = generateRows(cols, 200, { seed: 42 });
  assert.deepEqual(a, generateRows(cols, 200, { seed: 42 }), "same seed, same rows");
  assert.notDeepEqual(a, generateRows(cols, 200, { seed: 43 }), "another seed, other rows");
  assert.equal(a.length, 200);
  assert.ok(!("id" in a[0]) && !("gen" in a[0]), "defaults and generated columns are left out");
  assert.equal(new Set(a.map((r) => r.email)).size, 200, "unique emails");
  assert.ok(a.every((r) => /^[^@]+@example\.com$/.test(r.email) && r.email.length <= 40));
  const nullFirst = a.filter((r) => r.first_name === null).length;
  assert.ok(nullFirst > 5 && nullFirst < 45, "about 10% nulls: " + nullFirst);
  assert.ok(generateRows(cols, 50, { seed: 1, nulls: false }).every((r) => r.first_name !== null), "nulls can be turned off");
  for (const r of a) {
    assert.match(r.created_at, /^20(2[0-6])-\d\d-\d\d \d\d:\d\d:\d\d\+00$/);
    assert.match(r.src_ip, /^\d+\.\d+\.\d+\.\d+$/);
    assert.match(r.cve_id, /^CVE-\d{4}-\d{4,5}$/);
    assert.ok(["critical", "high", "medium", "low", "info"].includes(r.severity));
    assert.match(r.ref, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.equal(typeof JSON.parse(r.meta), "object");
    assert.ok(Number(r.price) < 1000 && /^\d+\.\d\d$/.test(r.price), "numeric(5,2) in range: " + r.price);
    assert.ok(r.code.length <= 3, "varchar(3)");
    assert.match(r.tags, /^\{"[a-z]+"(,"[a-z]+")*\}$/);
    assert.ok(["happy", "sad"].includes(r.mood));
    assert.ok(["true", "false"].includes(r.active));
    assert.match(r.net, /^10\.\d+\.\d+\.0\/24$/);
    assert.match(r.blob, /^\\x[0-9a-f]{16}$/);
    assert.ok(["7", "8"].includes(r.owner_id));
    assert.ok(["a", "b"].includes(r.kind));
    assert.ok((r.a1 === "1" && r.a2 === "x") || (r.a1 === "2" && r.a2 === "y"), "multi-column key from one tuple");
  }
  assert.deepEqual(a.slice(0, 3).map((r) => r.seq), ["42", "43", "44"], "unique ints count up from the existing max");
  assert.equal(inferGenerator({ name: "updated_at", type: "text" }), "timestamp");
  assert.equal(inferGenerator({ name: "x", type: "integer", identity: true }), "default");
  assert.equal(inferGenerator({ name: "host_ip", type: "text" }), "ipv4");
  assert.throws(() => generateRows([{ name: "b", type: "boolean", nullable: false, unique: true }], 3), /unique/);
  assert.throws(() => generateRows([{ name: "p", type: "point", nullable: false }], 1), /no generator/);
  assert.throws(() => generateRows([{ name: "p", type: "text", generator: "nope" }], 1), /unknown generator/);
  assert.equal(generateRows([{ name: "p", type: "point", nullable: true }], 2).every((r) => r.p === null), true, "unknown nullable type → null");
  assert.equal(GENERATORS.length, 28);
  const u = generateRows([{ name: "w", type: "varchar(6)", unique: true, generator: "word" }], 60, { seed: 3 });
  assert.equal(new Set(u.map((r) => r.w)).size, 60, "suffixes keep a small word list unique");
  console.log("mockgen.mjs: all passed");
}
