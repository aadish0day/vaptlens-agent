/* SQL formatter (Phase 6, item 61). OWNER: editor agent. Pure, no dependencies. Contract: docs/dbconsole-phase6-contract.md
   Lex the text (strings, quoted identifiers, comments, dollar quotes, COPY … FROM stdin data and psql \ lines are opaque
   tokens, copied verbatim), drop whitespace, then lay the tokens out again. The layout depends only on the token list, so
   formatting twice gives the same text, and only whitespace and keyword case ever change. */

type Tok = { t: "lc" | "bc" | "str" | "qid" | "dq" | "num" | "word" | "param" | "op" | "punc" | "raw"; v: string };

const OPCH = "+-*/<>=~!@#%^&|`?";

export function lexSql(s: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  let stmt: Tok[] = []; // significant tokens of the current statement (for COPY … FROM stdin)
  const push = (tok: Tok) => {
    out.push(tok);
    if (tok.t !== "lc" && tok.t !== "bc") stmt.push(tok);
  };
  while (i < s.length) {
    const c = s[i];
    const rest = s.slice(i);
    let m: RegExpMatchArray | null;
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === "\\" && !stmt.length && /^\\[a-z]/.test(rest) && /(^|\n)[ \t]*$/.test(s.slice(0, i))) {
      // psql meta command (pg_dump's \connect, \restrict …): the line as is
      const e = s.indexOf("\n", i);
      push({ t: "raw", v: s.slice(i, e < 0 ? s.length : e).replace(/\s+$/, "") });
      i = e < 0 ? s.length : e;
      continue;
    }
    if (rest.startsWith("--")) {
      const e = s.indexOf("\n", i);
      push({ t: "lc", v: s.slice(i, e < 0 ? s.length : e).replace(/\s+$/, "") });
      i = e < 0 ? s.length : e;
      continue;
    }
    if (rest.startsWith("/*")) {
      let d = 0,
        j = i;
      while (j < s.length) {
        if (s.startsWith("/*", j)) (d++, (j += 2));
        else if (s.startsWith("*/", j)) {
          d--;
          j += 2;
          if (!d) break;
        } else j++;
      }
      push({ t: "bc", v: s.slice(i, j) });
      i = j;
      continue;
    }
    // string literals, with an optional E/B/X/N/U& prefix kept attached
    if ((m = rest.match(/^(?:[eEbBxXnN]|[uU]&)?'/))) {
      const esc = /^[eE]/.test(m[0]);
      let j = i + m[0].length;
      while (j < s.length) {
        if (esc && s[j] === "\\") j += 2;
        else if (s[j] === "'") {
          if (s[j + 1] === "'") j += 2;
          else break;
        } else j++;
      }
      push({ t: "str", v: s.slice(i, Math.min(j + 1, s.length)) });
      i = j + 1;
      continue;
    }
    if ((m = rest.match(/^(?:[uU]&)?"/))) {
      let j = i + m[0].length;
      while (j < s.length) {
        if (s[j] === '"') {
          if (s[j + 1] === '"') j += 2;
          else break;
        } else j++;
      }
      push({ t: "qid", v: s.slice(i, Math.min(j + 1, s.length)) });
      i = j + 1;
      continue;
    }
    if ((m = rest.match(/^\$([A-Za-z_\u0080-￿][\w\u0080-￿]*)?\$/))) {
      const e = s.indexOf(m[0], i + m[0].length);
      const j = e < 0 ? s.length : e + m[0].length;
      push({ t: "dq", v: s.slice(i, j) });
      i = j;
      continue;
    }
    if ((m = rest.match(/^\$\d+/))) {
      push({ t: "param", v: m[0] });
      i += m[0].length;
      continue;
    }
    if ((m = rest.match(/^[A-Za-z_\u0080-￿][\w$\u0080-￿]*/))) {
      push({ t: "word", v: m[0] });
      i += m[0].length;
      continue;
    }
    const prev = stmt[stmt.length - 1];
    const afterName = prev && (prev.t === "word" || prev.t === "qid" || prev.v === ")" || prev.v === "]");
    if ((m = rest.match(/^(?:0[xX][\da-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|\d[\d_]*(?:\.(?!\.)[\d_]*)?(?:[eE][+-]?\d+)?)/)) || (!afterName && (m = rest.match(/^\.\d[\d_]*(?:[eE][+-]?\d+)?/)))) {
      push({ t: "num", v: m[0] });
      i += m[0].length;
      continue;
    }
    if (rest.startsWith("::")) {
      push({ t: "op", v: "::" });
      i += 2;
      continue;
    }
    if ((m = rest.match(/^:[A-Za-z_][\w]*/))) {
      push({ t: "param", v: m[0] });
      i += m[0].length;
      continue;
    }
    if ("()[],;.".includes(c)) {
      push({ t: "punc", v: c });
      i++;
      if (c === ";") {
        const w = stmt.filter((x) => x.t === "word").map((x) => x.v.toUpperCase());
        stmt = [];
        if (w[0] === "COPY" && w[w.length - 2] === "FROM" && w[w.length - 1] === "STDIN") {
          // COPY data: from the next line up to and including the \. line
          const nl = s.indexOf("\n", i);
          if (nl >= 0) {
            const end = s.slice(nl + 1).search(/^\\\.[ \t]*$/m);
            const stop = end < 0 ? s.length : nl + 1 + end + 2;
            push({ t: "raw", v: s.slice(nl + 1, stop) });
            stmt = [];
            i = stop;
          }
        }
      }
      continue;
    }
    if (OPCH.includes(c)) {
      let j = i;
      while (j < s.length && OPCH.includes(s[j]) && !s.startsWith("--", j) && !s.startsWith("/*", j)) j++;
      let op = s.slice(i, j);
      // Postgres: a multi-char operator can't end in + or - unless it contains ~ ! @ # % ^ & | ` ?
      if (op.length > 1 && !/[~!@#%^&|`?]/.test(op)) op = op.replace(/[+-]+$/, "") || op[0];
      push({ t: "op", v: op });
      i += op.length;
      continue;
    }
    push({ t: "op", v: c }); // anything else: one char
    i++;
  }
  return out;
}

/* words upper-cased; deliberately leaves out type names and common column names (name, type, key, value, data …) */
const KW = new Set(
  (
    "ADD ALL ALTER ANALYZE AND ANY ARRAY AS ASC BEGIN BETWEEN BY CASCADE CASE CAST CHECK COALESCE COLLATE COLUMN COMMIT " +
    "CONCURRENTLY CONFLICT CONSTRAINT COPY CREATE CROSS CURRENT_DATE CURRENT_TIMESTAMP CURRENT_USER DEFAULT DEFERRABLE " +
    "DELETE DESC DISTINCT DO DROP ELSE END EXCEPT EXCLUDED EXISTS EXPLAIN EXTRACT FALSE FETCH FILTER FIRST FOLLOWING FOR " +
    "FOREIGN FROM FULL FUNCTION GRANT GREATEST GROUP HAVING IF ILIKE IN INDEX INNER INSERT INTERSECT INTO IS ISNULL JOIN " +
    "LAST LATERAL LEAST LEFT LIKE LIMIT LOCAL MATERIALIZED NATURAL NOT NOTHING NOTNULL NULL NULLIF NULLS OFFSET ON ONLY OR " +
    "ORDER OUTER OVER PARTITION PRECEDING PRIMARY RECURSIVE REFERENCES RETURNING REVOKE RIGHT ROLLBACK ROW ROWS SELECT " +
    "SET SIMILAR SOME TABLE TEMP TEMPORARY THEN TO TRUE TRUNCATE UNBOUNDED UNION UNIQUE UNLOGGED UPDATE USING VALUES VIEW " +
    "WHEN WHERE WINDOW WITH WITHIN"
  ).split(" "),
);
const FUNCKW = new Set("ANY ALL ARRAY CAST COALESCE EXISTS EXTRACT GREATEST LEAST NULLIF ROW SOME LEFT RIGHT".split(" ")); // no space before "("
const QUERY_HEAD = new Set(["SELECT", "WITH", "INSERT", "UPDATE", "DELETE", "VALUES", "TABLE", "EXPLAIN"]);
const NAMEPRE = new Set(["INTO", "TABLE", "VIEW", "EXISTS", "ONLY", "REFERENCES", "COPY"]); // a name after these is a table, not a function
const JOINPRE = new Set(["LEFT", "RIGHT", "FULL", "INNER", "CROSS", "NATURAL"]);

type Ctx = {
  kind: "query" | "inline" | "list"; // query: clause layout; inline: one line; list: one item per line (CREATE TABLE columns)
  base: number;
  clause: string;
  pendingItem: boolean; // SELECT / VALUES: first item goes on a new line
  between: number; // BETWEEN … AND pending
  caseDepth: number;
};

export function formatSql(sql: string): string {
  const toks = lexSql(sql);
  const lines: string[] = [];
  let cur = "";
  let curIndent = 0;
  let prev: Tok | null = null;
  const hist: Tok[] = []; // emitted tokens of the current statement
  let unary = false;
  const ind = (n: number) => "  ".repeat(Math.max(0, n));
  const nl = (n: number) => {
    if (cur.trim()) lines.push(cur.replace(/\s+$/, ""));
    cur = ind(n);
    curIndent = n;
  };
  const up = (k: Tok | null) => (k && k.t === "word" ? k.v.toUpperCase() : "");
  const isKw = (k: Tok | null) => !!k && k.t === "word" && KW.has(k.v.toUpperCase());

  let stack: Ctx[] = [];
  let stmtWords: string[] = [];
  let firstParenSeen = false;
  const root = (): Ctx => ({ kind: "inline", base: 0, clause: "", pendingItem: false, between: 0, caseDepth: 0 });
  const reset = () => {
    stack = [root()];
    stmtWords = [];
    firstParenSeen = false;
    hist.length = 0;
  };
  reset();

  const sig = toks.filter((k) => k.t !== "lc" && k.t !== "bc");
  let si = 0; // index into sig of the current significant token
  const peek = (n: number) => sig[si + n] || null;

  const space = (k: Tok): boolean => {
    if (!cur.trim() || !prev) return false;
    if (prev.t === "lc") return false;
    if (k.t === "lc" || k.t === "bc" || prev.t === "bc") return true;
    const p = prev.v,
      v = k.v,
      u0 = up(prev);
    if (prev.t === "op" && k.t === "op") return true; // never glue operators (could form -- or a new operator)
    if (unary) return /^[-+]/.test(v) || v.startsWith("/*"); // "- -x" must keep its space
    if (p === "(" || p === "[" || p === "." || p === "::") return false;
    if (v === ")" || v === "]" || v === "," || v === ";" || v === "." || v === "::") return false;
    if (v === "(") {
      if (prev.t === "qid") return false;
      if (u0 === "KEY" || u0 === "ENUM") return true;
      if (prev.t === "word") return isKw(prev) ? !FUNCKW.has(up(prev)) : NAMEPRE.has(up(beforeName())); // "INTO s.t (a, b)" but "f(x)"
      return p !== ")" && p !== "]";
    }
    if (v === "[") return prev.t === "op" || p === "," || (isKw(prev) && !FUNCKW.has(up(prev)));
    return true;
  };
  const beforeName = () => {
    let i = hist.length - 1;
    while (i >= 2 && hist[i - 1].v === ".") i -= 2;
    return hist[i - 1] || null;
  };
  const put = (k: Tok, text = k.v) => {
    if (space(k)) cur += " ";
    cur += text;
    unary = k.t === "op" && (k.v === "-" || k.v === "+") && (!prev || prev.t === "op" || prev.v === "(" || prev.v === "[" || prev.v === "," || (isKw(prev) && up(prev) !== "END"));
    hist.push(k);
    prev = k;
  };

  for (let ti = 0; ti < toks.length; ti++) {
    const k = toks[ti];
    if (k.t === "lc") {
      put(k);
      nl(curIndent);
      prev = k;
      continue;
    }
    if (k.t === "bc") {
      put(k);
      continue;
    }
    const top = stack[stack.length - 1];
    const u = up(k);
    const n1 = up(peek(1)),
      n2 = up(peek(2));
    const p = up(prev && prev.t === "word" ? prev : null);
    const pv = prev ? prev.v : "";

    if (k.t === "raw") {
      nl(0);
      cur = k.v;
      prev = k;
      nl(0);
      reset();
      si++;
      if (si < sig.length) lines.push("");
      continue;
    }
    if (k.v === ";") {
      put(k);
      si++;
      reset();
      if (ti < toks.length - 1) {
        nl(0);
        if (toks[ti + 1].t !== "raw") lines.push(""); // COPY data must start on the very next line
      }
      continue;
    }

    // statement start / switch to query layout
    if (!stmtWords.length && stack.length === 1 && (QUERY_HEAD.has(u) || k.v === "(")) top.kind = "query";
    if (top.kind === "inline" && stack.length === 1 && (u === "SELECT" || u === "WITH" || u === "VALUES") && (p === "AS" || p === "FOR")) top.kind = "query";
    if (k.t === "word") stmtWords.push(u);

    if (top.kind === "query") {
      const B = top.base;
      let brk = false;
      let clause = "";
      if (u === "SELECT") (brk = true), (clause = "select");
      else if (u === "FROM" && p !== "DELETE" && p !== "DISTINCT") (brk = true), (clause = "from");
      else if (u === "WHERE") (brk = true), (clause = "where");
      else if ((u === "GROUP" || u === "ORDER") && n1 === "BY") (brk = true), (clause = "by");
      else if (u === "HAVING") (brk = true), (clause = "where");
      else if (u === "LIMIT" || u === "OFFSET" || u === "WINDOW" || u === "RETURNING") (brk = true), (clause = "other");
      else if (u === "FETCH" && (n1 === "FIRST" || n1 === "NEXT")) (brk = true), (clause = "other");
      else if (u === "UNION" || u === "INTERSECT" || u === "EXCEPT") (brk = true), (clause = "other");
      else if (u === "VALUES" && p !== "DEFAULT") (brk = true), (clause = "values");
      else if (u === "SET") (brk = true), (clause = "set");
      else if (u === "INSERT" && n1 === "INTO") (brk = true), (clause = "other");
      else if (u === "UPDATE" && !["DO", "FOR", "KEY", "OR"].includes(p)) (brk = true), (clause = "other");
      else if (u === "DELETE" && n1 === "FROM") (brk = true), (clause = "other");
      else if (u === "WITH" && (n1 === "RECURSIVE" || ((peek(1)?.t === "word" || peek(1)?.t === "qid") && n1 !== "ORDINALITY" && (n2 === "AS" || peek(2)?.v === "("))))
        (brk = true), (clause = "with");
      else if (u === "FOR" && ["UPDATE", "SHARE", "NO", "KEY"].includes(n1)) (brk = true), (clause = "other");
      else if (u === "ON" && n1 === "CONFLICT") (brk = true), (clause = "other");
      else if (JOINPRE.has(u) && peek(1)?.v !== "(" && !JOINPRE.has(p)) (brk = true), (clause = "join");
      else if (u === "JOIN" && !JOINPRE.has(p) && p !== "OUTER") (brk = true), (clause = "join");
      if (top.caseDepth) brk = false;
      if (brk) {
        nl(B);
        top.clause = clause;
        top.pendingItem = clause === "select" || clause === "values";
        top.between = 0;
        put(k, u);
        si++;
        continue;
      }
      if (u === "ON" && top.clause === "join") top.clause = "on";
      if (u === "CASE") top.caseDepth++;
      if (u === "END" && top.caseDepth) top.caseDepth--;
      if (u === "BETWEEN") top.between++;
      if ((u === "AND" || u === "OR") && ["where", "on"].includes(top.clause) && !top.caseDepth) {
        if (u === "AND" && top.between) top.between--;
        else {
          nl(B + 1);
          put(k, u);
          si++;
          continue;
        }
      }
      if (top.pendingItem && !(u === "DISTINCT" || u === "ALL" || (u === "ON" && p === "DISTINCT") || (k.v === "(" && p === "ON"))) {
        top.pendingItem = false;
        nl(B + 1);
      }
      if (k.v === "," && (top.clause === "select" || top.clause === "values" || top.clause === "set" || top.clause === "with") && !top.caseDepth) {
        put(k);
        nl(top.clause === "with" ? B : B + 1);
        si++;
        continue;
      }
    } else if (top.kind === "list" && k.v === ",") {
      put(k);
      nl(top.base);
      si++;
      continue;
    }

    if (k.v === "(" || k.v === "[") {
      const nx = up(peek(1));
      let kind: Ctx["kind"] = "inline";
      if (k.v === "(" && (nx === "SELECT" || nx === "WITH" || nx === "VALUES")) kind = "query";
      else if (k.v === "(" && stack.length === 1 && top.kind === "inline" && !firstParenSeen && stmtWords[0] === "CREATE" && stmtWords.includes("TABLE") && prev && (prev.t === "word" || prev.t === "qid") && !isKw(prev))
        kind = "list";
      if (k.v === "(" && stack.length === 1) firstParenSeen = true;
      put(k, k.v);
      if (kind === "inline") stack.push({ kind, base: curIndent, clause: "", pendingItem: false, between: 0, caseDepth: 0 });
      else {
        stack.push({ kind, base: curIndent + 1, clause: "", pendingItem: false, between: 0, caseDepth: 0 });
        nl(curIndent + 1);
      }
      si++;
      continue;
    }
    if (k.v === ")" || k.v === "]") {
      if (stack.length > 1) {
        const c = stack.pop()!;
        if (c.kind !== "inline") nl(c.base - 1);
      }
      put(k);
      si++;
      continue;
    }
    const kw = isKw(k) || (u === "KEY" && (p === "PRIMARY" || p === "FOREIGN"));
    put(k, kw && pv !== "." && peek(1)?.v !== "." && pv !== "::" ? u : k.v);
    si++;
  }
  nl(0);
  while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  return lines.join("\n");
}

/* ---------- self-check: node -e "require('./fmt.cjs').checkFormat()" after bundling with esbuild ---------- */
const norm = (s: string) => s.replace(/\s+/g, "").toUpperCase();
const toksKey = (s: string) => lexSql(s).map((k) => (k.t === "word" ? k.v.toUpperCase() : k.v));

export function verifyFormat(sql: string): string {
  const f = formatSql(sql);
  if (norm(f) !== norm(sql)) throw new Error("formatSql changed non-whitespace text:\n" + sql + "\n--->\n" + f);
  const a = toksKey(sql),
    b = toksKey(f);
  if (a.length !== b.length || a.some((x, i) => x !== b[i])) throw new Error("formatSql changed the token stream:\n" + sql + "\n--->\n" + f);
  const g = formatSql(f);
  if (g !== f) throw new Error("formatSql is not idempotent:\n" + f + "\n--->\n" + g);
  return f;
}

export function checkFormat(): number {
  const eq = (sql: string, want: string) => {
    const got = verifyFormat(sql);
    if (got !== want) throw new Error("formatSql(" + JSON.stringify(sql) + ")\n got:\n" + got + "\nwant:\n" + want);
  };
  eq("select a, b from t where x = 1 and y = 2 order by a limit 5", "SELECT\n  a,\n  b\nFROM t\nWHERE x = 1\n  AND y = 2\nORDER BY a\nLIMIT 5");
  eq("select 'it''s -- not a comment', \"Mixed Case\" from t", "SELECT\n  'it''s -- not a comment',\n  \"Mixed Case\"\nFROM t");
  eq("select 1; select 2", "SELECT\n  1;\n\nSELECT\n  2");
  eq("select x::text, $1, :name from t", "SELECT\n  x::text,\n  $1,\n  :name\nFROM t");
  eq("select * from a left join b on b.id = a.bid and b.ok join c using (id)", "SELECT\n  *\nFROM a\nLEFT JOIN b ON b.id = a.bid\n  AND b.ok\nJOIN c USING (id)");
  eq("with x as (select 1 as n), y as (select 2) select * from x", "WITH x AS (\n  SELECT\n    1 AS n\n),\ny AS (\n  SELECT\n    2\n)\nSELECT\n  *\nFROM x");
  eq("select * from t where id in (select id from u where a between 1 and 2 and b)", "SELECT\n  *\nFROM t\nWHERE id IN (\n  SELECT\n    id\n  FROM u\n  WHERE a BETWEEN 1 AND 2\n    AND b\n)");
  eq("insert into t (a, b) values (1, 'x'), (2, 'y') on conflict (a) do update set b = excluded.b returning *",
    "INSERT INTO t (a, b)\nVALUES\n  (1, 'x'),\n  (2, 'y')\nON CONFLICT (a) DO UPDATE\nSET b = excluded.b\nRETURNING *");
  eq("update t set a = 1, b = -2 where id = $1", "UPDATE t\nSET a = 1,\n  b = -2\nWHERE id = $1");
  eq("delete from t where a is distinct from b", "DELETE FROM t\nWHERE a IS DISTINCT FROM b");
  eq("select count(*) filter (where ok), row_number() over (partition by a order by b) from t", "SELECT\n  COUNT(*) FILTER (WHERE ok),\n  row_number() OVER (PARTITION BY a ORDER BY b)\nFROM t".replace("COUNT", "count"));
  eq("create function f() returns int language sql as $$ select   1 $$", "CREATE FUNCTION f() returns int language sql AS $$ select   1 $$");
  eq("create table t (id bigint primary key, n numeric(10,2) check (n > 0))", "CREATE TABLE t (\n  id bigint PRIMARY KEY,\n  n numeric(10, 2) CHECK (n > 0)\n)");
  eq("select a -- note\n, b /* x */ from t", "SELECT\n  a -- note\n  ,\n  b /* x */\nFROM t");
  eq("select e'a\\'b', - -1, a--b\n from t", "SELECT\n  e'a\\'b',\n  - -1,\n  a --b\nFROM t");
  eq("copy t (a) from stdin;\n1\t-- x\n\\.\nselect 1", "COPY t (a) FROM stdin;\n1\t-- x\n\\.\n\nSELECT\n  1");
  eq("select distinct on (a) a, b from t for update", "SELECT DISTINCT ON (a)\n  a,\n  b\nFROM t\nFOR UPDATE");
  eq("select case when a and b then 1 else 2 end from t where case when x or y then true end", "SELECT\n  CASE WHEN a AND b THEN 1 ELSE 2 END\nFROM t\nWHERE CASE WHEN x OR y THEN TRUE END");
  eq("select now()::timestamp with time zone, arr[1], array[1,2]", "SELECT\n  now()::timestamp WITH time zone,\n  arr[1],\n  ARRAY[1, 2]");
  for (const x of ["", "   ", "-- only a comment", "select", "select (", "select )) from", "select 'unterminated", "$$ open", "select a=-1, b<>-1, c@-1"]) verifyFormat(x);
  return 20;
}
