/* The shape the app reads each store in, shared by the server (server.mjs: checkStoreShape refuses other shapes,
   checkNotes compares notes as the app reads them) and the browser (src/lib/store.ts reads every store through
   cleanStore). A non-list where the app expects a list (notes: "keep me") crashed every view of the workspace. */
export const LIST_STORES = ["library", "campaigns", "rules", "goals", "vex"];
export const OBJECT_STORES = ["remediation", "engagement", "assets", "report", "aliases", "policy"];
/* the lists inside each entry, and what each item is: a note is { text, at } (Timeline, Inbox and Detail read both) */
export const ENTRY_LISTS = {
  remediation: { notes: "note", tags: "text", oldKeys: "text", pauses: "object" },
  assets: { tags: "text" },
  campaigns: { keys: "text" },
};

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const textOf = (x) => (typeof x === "string" ? x : isObj(x) || Array.isArray(x) ? JSON.stringify(x) : String(x));
/* the item as the app reads it: the same item when it already is, else a new one holding all of it */
function itemOf(kind, x) {
  if (kind === "text") return typeof x === "string" ? x : textOf(x);
  if (kind === "object") return isObj(x) ? x : { value: x };
  if (!isObj(x)) return { text: textOf(x), at: "", role: "" };
  if (typeof x.text === "string" && typeof x.at === "string") return x;
  return Object.assign({ role: "" }, x, {
    text: typeof x.text === "string" ? x.text : x.text == null ? "" : textOf(x.text),
    at: typeof x.at === "string" ? x.at : x.at == null ? "" : textOf(x.at),
  });
}
export const itemOk = (kind, x) => itemOf(kind, x) === x;

function cleanEntry(name, e) {
  if (!isObj(e)) return e;
  let out = e;
  for (const [f, kind] of Object.entries(ENTRY_LISTS[name])) {
    const v = e[f];
    if (v == null && !(name === "campaigns" && f === "keys")) continue;
    let l = Array.isArray(v) ? v : v == null ? [] : [v];
    if (l.some((x) => !itemOk(kind, x))) l = l.map((x) => itemOf(kind, x));
    if (l === v) continue;
    if (out === e) out = Object.assign({}, e);
    out[f] = l;
  }
  return out;
}
/* a value stored before the server checked shapes, read as a list holding it: the workspace opens and nothing is lost
   (it goes back in this form with the next change to that store, which the server accepts). Same value when nothing
   needs it */
export function cleanStore(name, d) {
  if (d == null) return d;
  const list = LIST_STORES.includes(name);
  /* a list store stored as something else is one entry of it; an entry that isn't an object is kept in one */
  if (list && !Array.isArray(d)) d = [d];
  if (list && d.some((e) => !isObj(e))) d = d.map((e) => (isObj(e) ? e : { value: e }));
  if (!ENTRY_LISTS[name] || typeof d !== "object") return d;
  const out = Array.isArray(d) ? d.slice() : Object.assign({}, d);
  let changed = false;
  for (const k of Object.keys(out)) {
    const e = cleanEntry(name, out[k]);
    if (e !== out[k]) (out[k] = e), (changed = true);
  }
  return changed ? out : d;
}
/* every store of a backup or workspace header, as the app reads it */
export function cleanStores(stores) {
  if (!isObj(stores)) return stores;
  for (const n of Object.keys(stores)) stores[n] = cleanStore(n, stores[n]);
  return stores;
}

