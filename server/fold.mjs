/* Server mode: what an import does to the findings already stored (src/app/importFold.ts in normal mode), done on the
   stored scan parts one scan at a time, inside the caller's transaction, so nothing changes unless all of it does:
   - host aliases (a scanner's FQDN → IP, a Windows folder written with \ and /, one set by hand): stored rows move to
     the canonical host (engine aliasRows);
   - a project, owner or rule renamed in the upload dialog (rows carrying prevHost / prevPluginId / prevName): stored
     rows of the old name move to the new one (engine migrateKeys, with its own rules for when it is sure);
   - then decisions (mergeGovKeys: a decision already on the new key wins and keeps its state; notes are joined),
     campaign membership, asset records and evidence follow the moved keys.
   The caller's beforeWrite takes a safety copy (Data → Safety copies) before the first change: the way back.
   ponytail: one scan's rows are in memory at a time (migrateKeys decides per scan); a single scan past a few hundred
   thousand rows would want migrateKeys split into a plan pass and an apply pass */
import { unpackRows, packPart } from "./scans.mjs";

const scanOf = (part) => String(part).split("#")[0];
export const hasRenames = (rows) => rows.some((x) => x && (x.prevHost !== undefined || x.prevPluginId !== undefined || x.prevName !== undefined));

/* t: the transaction's query; head: the scans head (runs, batches); aliases: the alias map after this change;
   newRows: this import's rows (with any prev* markers), [] for an alias set by hand.
   Returns { map: old key → new key, rows: stored rows moved, parts: parts rewritten, batches: scopes canonical } */
export async function foldStored(t, ws, E, head, aliases, newRows, beforeWrite) {
  const order = [],
    partsOf = new Map();
  for (const [pk] of head.runs) {
    const s = scanOf(pk);
    if (!partsOf.has(s)) partsOf.set(s, []), order.push(s);
    partsOf.get(s).push(String(pk));
  }
  const renames = hasRenames(newRows);
  const map = {};
  let moved = 0,
    parts = 0;
  for (const s of order) {
    const keys = partsOf.get(s);
    const got = new Map((await t("SELECT part, value FROM vl_scan_parts WHERE workspace = $1 AND part = ANY($2::text[])", [ws, keys])).map((r) => [r.part, r.value]));
    const cuts = [],
      rows0 = [];
    for (const k of keys) {
      const rs = got.has(k) ? unpackRows(JSON.parse(got.get(k))) : [];
      cuts.push([k, rows0.length, rs.length]);
      for (const r of rs) rows0.push(r);
    }
    const a = E.aliasRows(rows0, aliases);
    const m = renames ? E.migrateKeys(a.rows, head.batches, newRows) : { rows: a.rows, map: {} };
    /* old key → its final key (an alias first, then a rename), the first row's move winning (as normal mode) */
    for (const [k, v] of Object.entries(a.map)) if (!(k in map)) map[k] = m.map[v] || v;
    for (const [k, v] of Object.entries(m.map)) if (!(k in map)) map[k] = v;
    for (const [k, at, n] of cuts) {
      let changed = 0;
      for (let i = at; i < at + n; i++) if (m.rows[i] !== rows0[i]) changed++;
      if (!changed) continue;
      moved += changed;
      parts++;
      /* the safety copy is taken here, before the first stored row changes (nothing to change: no copy) */
      if (beforeWrite) await beforeWrite();
      await t("UPDATE vl_scan_parts SET value = $3 WHERE workspace = $1 AND part = $2", [ws, k, JSON.stringify(packPart(m.rows.slice(at, at + n), null))]);
    }
    await new Promise((ok) => setImmediate(ok));
  }
  for (const k of Object.keys(map)) if (map[k] === k) delete map[k];
  const canonList = (l) => (Array.isArray(l) ? [...new Set(l.map((h) => E.canonHost(String(h), aliases) || String(h).toLowerCase()))] : l);
  const batches = head.batches.map((b) => {
    if (!b.scope && !b.scopeBy) return b;
    const n = Object.assign({}, b);
    if (Array.isArray(b.scope)) n.scope = canonList(b.scope);
    if (b.scopeBy && typeof b.scopeBy === "object") n.scopeBy = Object.fromEntries(Object.entries(b.scopeBy).map(([k, l]) => [k, canonList(l)]));
    return n;
  });
  return { map, rows: moved, parts, batches };
}

/* the stores and evidence that follow moved keys and hosts. stores: { remediation, campaigns, assets } as stored (or
   undefined); returns the changed ones and how decisions fared */
export function followKeys(E, stores, map, aliases) {
  const out = {},
    keys = Object.keys(map);
  let moved = 0,
    met = 0;
  const gov = stores.remediation || {};
  if (keys.length) {
    for (const k of keys)
      if (gov[k]) {
        moved++;
        /* mergeGovKeys: what the new key already has wins (state, team, status…); notes are joined */
        if (gov[map[k]]) met++;
      }
    if (moved) out.remediation = E.mergeGovKeys(gov, map);
    if (Array.isArray(stores.campaigns) && stores.campaigns.some((c) => (c.keys || []).some((k) => map[k])))
      out.campaigns = stores.campaigns.map((c) => Object.assign({}, c, { keys: [...new Set((c.keys || []).map((k) => map[k] || k))] }));
  }
  const A = stores.assets;
  if (A && typeof A === "object" && Object.keys(aliases).some((a) => A[a])) {
    const B = Object.assign({}, A);
    for (const a of Object.keys(aliases))
      if (B[a]) {
        const c = E.canonHost(a, aliases);
        B[c] = Object.assign({}, B[a], B[c] || {});
        delete B[a];
      }
    out.assets = B;
  }
  return { stores: out, decisions: moved, met };
}

/* a moved finding's screenshots go with it (App's moveEvidence): appended to any the new key has */
export async function moveEvidence(t, ws, map, user, at) {
  const keys = Object.keys(map);
  let n = 0;
  for (let i = 0; i < keys.length; i += 1000) {
    const rows = await t("SELECT key, value FROM vl_evidence WHERE workspace = $1 AND key = ANY($2::text[])", [ws, keys.slice(i, i + 1000)]);
    for (const r of rows) {
      const list = JSON.parse(r.value);
      if (!Array.isArray(list) || !list.length) continue;
      const to = map[r.key];
      const cur = (await t("SELECT value, version FROM vl_evidence WHERE workspace = $1 AND key = $2", [ws, to]))[0];
      const merged = (cur ? JSON.parse(cur.value) || [] : []).concat(list);
      if (cur) await t("UPDATE vl_evidence SET value = $3, version = version + 1, updated_at = $4, updated_by = $5 WHERE workspace = $1 AND key = $2", [ws, to, JSON.stringify(merged), at, user]);
      else await t("INSERT INTO vl_evidence (workspace, key, value, version, updated_at, updated_by) VALUES ($1, $2, $3, 1, $4, $5)", [ws, to, JSON.stringify(merged), at, user]);
      await t("DELETE FROM vl_evidence WHERE workspace = $1 AND key = $2", [ws, r.key]);
      n++;
    }
  }
  return n;
}
