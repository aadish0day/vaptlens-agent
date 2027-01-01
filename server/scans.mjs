/* the scans store's storage form (R-1/N9), shared by the API and the derive worker; qq runs a query */
/* R-1/N9: the scans store is a head in vl_stores ({v, keyV, seq, batches, runs}) and one part per scan in
   vl_scan_parts ({data, links}: that scan's rows, each reference link once). runs = [[part, rows], …] keeps the rows'
   order exactly. A save sends only the parts that changed (`parts`, and `runs` for the whole order), so no request
   carries the whole workspace; a whole document (an older tab, a restore) is still taken. A head saved before this
   (rows inline in `data`) is served as stored and split on its next write. */
/* what the derive worker writes changed (new columns, an engine rule that moves numbers): a build of an older version
   isn't current, so every workspace is built again once after an upgrade */
export const DERIVE_VERSION = 8; // 8: coverage map kept (Re-test in server mode); 5: findings with records stay unjoined (ownRecord), status column, wider search; 6: classifiers read the vulnerability's own text (CLS1); 7: a weaker export of the same scan keeps the fuller values (MSF1); KEV due dates from the scanner (D2); no OWASP class for Info (D11); host:port in the search column
export const scanPartKey = (r) => (r && r.batch != null ? String(r.batch) : "");
export const isSplitScans = (d) => !!d && typeof d === "object" && !Array.isArray(d) && Array.isArray(d.runs) && !("data" in d);
/* rows whose refs are indexes into `links` (or links themselves) → a part with links of its own */
export function packPart(rows, links) {
  const at = new Map(),
    own = [];
  const data = rows.map((r) =>
    !r || !Array.isArray(r.refs) || !r.refs.length
      ? r
      : Object.assign({}, r, {
          refs: r.refs.map((u) => {
            u = String(typeof u === "number" && links ? links[u] : u);
            if (!at.has(u)) {
              at.set(u, own.length);
              own.push(u);
            }
            return at.get(u);
          }),
        }),
  );
  return own.length ? { data, links: own } : { data };
}
/* a part's (or a whole packed document's) rows with links in place */
export const unpackRows = (p) =>
  Array.isArray(p.links)
    ? (p.data || []).map((r) =>
        r && Array.isArray(r.refs) ? Object.assign({}, r, { refs: r.refs.map((i) => (typeof i === "number" ? p.links[i] : i)) }) : r,
      )
    : p.data || [];
/* a whole document → head and parts (texts), in row order */
export function splitScans(d) {
  const meta = Object.assign({}, d);
  delete meta.data;
  delete meta.links;
  const groups = new Map(),
    runs = [];
  for (const r of d.data || []) {
    const k = scanPartKey(r);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(r);
    const last = runs[runs.length - 1];
    if (last && last[0] === k) last[1]++;
    else runs.push([k, 1]);
  }
  const links = Array.isArray(d.links) ? d.links : null;
  return {
    head: Object.assign(meta, { runs }),
    parts: new Map([...groups].map(([k, rows]) => [k, JSON.stringify(packPart(rows, links))])),
  };
}
/* the stored parts' texts (only `keys`, when given) */
export async function scanParts(qq, ws, keys) {
  const rows = keys
    ? keys.length
      ? await qq("SELECT part, value FROM vl_scan_parts WHERE workspace = $1 AND part = ANY($2::text[])", [ws, keys])
      : []
    : await qq("SELECT part, value FROM vl_scan_parts WHERE workspace = $1", [ws]);
  return new Map(rows.map((r) => [r.part, r.value]));
}
/* head + parts → the document with rows in order and links in place */
export function joinScans(head, texts) {
  const meta = Object.assign({}, head);
  delete meta.runs;
  const rows = new Map(),
    at = new Map();
  for (const [k, t] of texts) rows.set(k, unpackRows(JSON.parse(t)));
  const data = [];
  for (const [k, n] of head.runs) {
    const src = rows.get(k) || [],
      i = at.get(k) || 0;
    for (let j = i; j < i + n && j < src.length; j++) data.push(src[j]);
    at.set(k, i + n);
  }
  return Object.assign(meta, { data });
}
/* the stored scans document as the app sees it (links in place), or null */
export async function scanDoc(qq, ws, row) {
  if (row === undefined) row = (await qq("SELECT value FROM vl_stores WHERE workspace = $1 AND name = 'scans'", [ws]))[0];
  if (!row) return null;
  const d = JSON.parse(row.value);
  if (isSplitScans(d)) return joinScans(d, await scanParts(qq, ws));
  if (!d || !Array.isArray(d.links)) return d;
  const out = Object.assign({}, d, { data: unpackRows(d) });
  delete out.links;
  return out;
}
/* the document in the form stored before R-1 (links once, rows indexing them): backups, and tabs that don't ask for parts */
export function packScansDoc(d) {
  if (!d || !Array.isArray(d.data)) return d;
  const p = packPart(d.data, null);
  const out = Object.assign({}, d, { data: p.data });
  delete out.links;
  return p.links ? Object.assign(out, { links: p.links }) : out;
}
export async function scanLegacyValue(qq, ws, row) {
  const d = JSON.parse(row.value);
  return isSplitScans(d) ? packScansDoc(await scanDoc(qq, ws, row)) : d;
}
/* the wire text for a tab that reads parts: a whole head as stored, a split head with its parts, never parsed */
export async function scanWireText(qq, ws, row) {
  if (!isSplitScans(JSON.parse(row.value))) return row.value;
  const parts = await scanParts(qq, ws);
  return row.value.slice(0, -1) + ',"parts":{' + [...parts].map(([k, t]) => JSON.stringify(k) + ":" + t).join(",") + "}}";
}
