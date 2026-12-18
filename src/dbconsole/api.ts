/* DB Studio client: JSON calls to dbconsole/server.mjs (same origin), plus shared types and formatting. */

/* identityKind: "always" | "by default" | null; generatedExpr: the expression of a stored generated column. comment: COMMENT ON (Phase 4) */
export type Column = { name: string; type: string; nullable: boolean; default: string | null; identity: boolean; generated: boolean; pk: boolean; comment?: string | null; identityKind?: "always" | "by default" | null; generatedExpr?: string | null };
/* partitioning (Phase 4): strategy/key for a partitioned table, its partitions with bounds, and the parent when this is a partition */
export type Partitioning = { strategy: "range" | "list" | "hash"; key: string; partitions: { schema: string; name: string; bound: string }[] };
export type Meta = {
  schema: string; name: string; kind: string; size: string; est: string | null;
  columns: Column[]; primaryKey: string[];
  indexes: { name: string; def: string; unique: boolean; primary: boolean }[];
  constraints: { name: string; type: string; def: string }[];
  foreignKeys: ForeignKey[];
  editable: boolean;
  comment?: string | null;
  partitioning?: Partitioning | null;
  partitionOf?: { schema: string; name: string; bound: string } | null;
};
/* GET /api/deps result (Phase 4) */
export type DepItem = { kind: string; schema: string | null; name: string; detail?: string };
export type Deps = { dependsOn: DepItem[]; dependents: DepItem[] };
export type ForeignKey = { name: string; columns: string[]; refSchema: string; refTable: string; refColumns: string[] };
export type TableInfo = { schema: string; name: string; kind: string; est: string | null }; // est null = never analyzed / unknown
export type Row = Record<string, string | null>;
/* One condition. `value2` is the upper bound of "between". `ref` filters through a foreign key: `col` is the local
   FK column and the condition (op/value) applies to `ref.col` of the referenced table `ref.table` ("schema.name").
   op "sql" is a raw WHERE fragment in `value` (col ignored), run read-only. See docs/dbconsole-phase3-contract.md. */
export type Filter = { col: string; op: string; value: string; value2?: string; ref?: { table: string; col: string } };
/* OR of AND-groups: [[a, b], [c]] means (a AND b) OR c */
export type FilterGroups = Filter[][];
export type SortKey = { col: string; dir: "asc" | "desc" };
export type Sort = SortKey | null;
export type RowsResponse = { rows: Row[]; total: number; estimated: boolean; limit: number; offset: number };
export type Referencing = { schema: string; name: string; fkName: string; columns: string[]; refColumns: string[]; count: number; filters: Filter[] };
export type SearchHit = { kind: "table" | "view" | "matview" | "column" | "function" | "index" | "constraint" | "trigger" | "enum" | "sequence"; schema: string; name: string; table?: string; detail?: string };
export type Role = "viewer" | "editor" | "admin";
export type TxState = { open: boolean; failed?: boolean; since?: number };
export type Session = {
  readOnly: boolean;
  envReadOnly: boolean;
  user: { name: string; role: Role; totp: boolean; builtin: boolean };
  safeMode: "off" | "warn" | "password";
  protected: string[];
  idleMinutes: number;
  tx: TxState;
  branch: string | null;
  mainDb: string;
  database: { db: string; usr: string; ver: string };
};
/* what the server wants confirmed before a write (HTTP 428) */
export type Confirm = {
  mode: "off" | "warn" | "password";
  password: boolean;
  destructive: { sql: string; why: string }[];
  affected: { sql: string; rows: number }[] | null;
  wrongPassword?: boolean;
};
/* one statement's result (Phase 6: /api/sql returns every statement's result in `results`) */
export type StatementResult = { command: string; rowCount: number | null; fields: string[]; rows: Row[]; capped: boolean; sql: string; ms?: number };
export type SqlResult = { command: string; rowCount: number | null; fields: string[]; rows: Row[]; capped: boolean; statements: number; ms: number; results?: StatementResult[] };
/* server-side saved query (Phase 6) */
export type SavedQuery = { id: string; name: string; folder: string; description: string; sql: string; shared: boolean; owner: string; updated_at: string; mine: boolean };
/* server-side history entry (Phase 6) */
export type ServerHist = { id: string; at: string; username: string; database: string; sql: string; ok: boolean; ms: number | null; rows: number | null; error: string | null };
export type ApiError = Error & { status?: number; position?: number; detail?: string; hint?: string; code?: string };
export type Toast = { title: string; message?: string; tone?: "ok" | "danger" | "info"; action?: { label: string; onClick: () => void } };

let onSignedOut: (why: string) => void = () => {};
export function whenSignedOut(fn: (why: string) => void) {
  onSignedOut = fn;
}
/* asks the person to confirm a write; resolves the fields to resend with, or null to cancel */
let onConfirm: (c: Confirm) => Promise<{ confirmed: true; reauth?: string } | null> = async () => null;
export function whenConfirmNeeded(fn: typeof onConfirm) {
  onConfirm = fn;
}

export async function api<T = any>(path: string, body?: unknown): Promise<T> {
  for (;;) {
    const res = await fetch("/api/" + path, body === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({ error: "Bad response (" + res.status + ")" }));
    if (res.status === 401 && path !== "login" && path !== "session") onSignedOut(data.error);
    if (res.status === 428 && data.confirm) {
      const ok = await onConfirm(data.confirm);
      if (!ok) throw Object.assign(new Error("Cancelled"), { status: 428, cancelled: true });
      body = { ...(body as object), ...ok };
      continue;
    }
    if (!res.ok) throw Object.assign(new Error(data.error || "Request failed"), data, { status: res.status });
    return data;
  }
}
/* the cancel button of a confirmation is not an error worth a red toast */
export const cancelled = (e: any) => !!(e && e.cancelled);

export const OPS = ["=", "!=", ">", ">=", "<", "<=", "like", "ilike", "not like", "not ilike", "in", "not in", "between", "is null", "is not null", "is empty", "is not empty", "json path", "sql"];
/* operators that take no value, and the one that takes two */
export const NO_VALUE_OPS = ["is null", "is not null", "is empty", "is not empty"];
export const KIND: Record<string, string> = { r: "table", p: "partitioned", v: "view", m: "mat. view", f: "foreign" };
const nf = new Intl.NumberFormat();
export const fmtN = (n: number | string) => nf.format(Number(n) || 0);
export const isJson = (type: string) => /^jsonb?$/.test(type);
export const isLong = (v: unknown) => v != null && (String(v).length > 120 || String(v).includes("\n"));
export const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
export function pretty(v: string, type: string) {
  if (!isJson(type)) return v;
  try {
    return JSON.stringify(JSON.parse(v), null, 2);
  } catch {
    return v;
  }
}
/* read-only viewers: pretty-print anything that parses as JSON, whatever the column type (VAPTLens keeps JSON in text columns) */
export function prettyAny(v: string) {
  if (!/^\s*[[{]/.test(v)) return v;
  try {
    return JSON.stringify(JSON.parse(v), null, 2);
  } catch {
    return v;
  }
}
export const tableHash = (schema: string, name: string, filters?: Filter[]) =>
  "#/t/" + encodeURIComponent(schema) + "/" + encodeURIComponent(name) + (filters && filters.length ? "?f=" + encodeURIComponent(JSON.stringify(filters)) : "");
/* filters carried in the hash (foreign-key links): "?f=[{col,op,value}]" */
export function hashFilters(query: string): Filter[] {
  const raw = new URLSearchParams(query).get("f");
  if (!raw) return [];
  try {
    const f = JSON.parse(raw);
    return Array.isArray(f) ? f.filter((x) => x && typeof x.col === "string" && typeof x.op === "string").map((x) => {
          const f: Filter = { col: x.col, op: x.op, value: String(x.value ?? "") };
          if (x.value2 != null) f.value2 = String(x.value2);
          if (x.ref && typeof x.ref.table === "string" && typeof x.ref.col === "string") f.ref = { table: x.ref.table, col: x.ref.col };
          return f;
        }) : [];
  } catch {
    return [];
  }
}

/* open table views with staged (unsaved) changes: "schema.name" → count. Studio asks before closing such a tab. */
export const dirtyTables = new Map<string, number>();
