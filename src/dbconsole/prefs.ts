/* Server-side per-user preferences mirrored into localStorage (Phase 8, item 100). OWNER: shell agent. Contract: docs/dbconsole-phase8-contract.md

   Synced: the single keys in KEYS, plus the per-table keys under PREFIXES bundled into one server key each
   ("dbc-views:public.users" → server key "dbc-views", value {"public.users": "<the localStorage string>"}), because
   server keys must match /^dbc-[a-z0-9-]{1,60}$/. Values are the raw localStorage strings.
   Not synced (session data or possibly sensitive): dbc-user (login form), dbc-sql (legacy), dbc-history (local SQL
   history; the server keeps its own), dbc-saved (legacy local saved queries), dbc-params-* (query parameter values).
   A /api/prefs that is missing (404) or failing leaves everything local. */

export const KEYS = ["dbc-theme", "dbc-timeout", "dbc-limit", "dbc-stage", "dbc-tabs", "dbc-open-tabs", "dbc-pinned", "dbc-recent", "dbc-diagram-loose"];
export const PREFIXES = ["dbc-views:", "dbc-cols:"];
const OWNER = "dbc-prefs-owner"; // whose prefs are in this browser's storage right now
const MAX = 256 * 1024;

type Snap = Record<string, string | Record<string, string>>;
let last: Snap = {}; // what the server holds, as far as we know
let enabled = false; // false until a hydrate reached the route
let pushing = false;

const bundle = (p: string) => p.slice(0, -1); // "dbc-views:" → "dbc-views"
const SERVER_KEYS = [...KEYS, ...PREFIXES.map(bundle)]; // the only server keys this client reads, writes or removes

/* the synced part of localStorage in the server's shape */
function snapshot(): Snap {
  const s: Snap = {};
  try {
    for (const k of KEYS) {
      const v = localStorage.getItem(k);
      if (v != null) s[k] = v;
    }
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i)!;
      const p = PREFIXES.find((x) => k.startsWith(x));
      if (!p) continue;
      const b = (s[bundle(p)] = (s[bundle(p)] as Record<string, string>) || {});
      b[k.slice(p.length)] = localStorage.getItem(k)!;
    }
  } catch {}
  return s;
}

/* removes every synced key from this browser (sign-out: the next person here must not inherit them) */
export function clearPrefs() {
  try {
    const drop = [...KEYS, OWNER];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i)!;
      if (PREFIXES.some((p) => k.startsWith(p))) drop.push(k);
    }
    drop.forEach((k) => localStorage.removeItem(k));
  } catch {}
  document.documentElement.removeAttribute("data-vt"); // back to the OS theme
  last = {};
  enabled = false;
}

async function getJson(path: string, signal: AbortSignal) {
  const r = await fetch("/api/" + path, { signal, credentials: "same-origin" });
  if (!r.ok) throw new Error(String(r.status));
  return r.json();
}

/* copies the signed-in user's server prefs into localStorage; resolves within ~1.5 s whatever the server does */
/* the /api/session answer hydratePrefs got before the first render (null = signed out or unknown); taken once */
let bootSession: any = undefined;
export function takeBootSession(): any {
  const s = bootSession;
  bootSession = undefined;
  return s;
}
export async function hydratePrefs(): Promise<void> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 1500);
  try {
    /* Studio's first load reuses this answer: a session, or null for a 401; anything else (timeout, offline) stays
       undefined so Studio asks again rather than showing the sign-in page by mistake */
    const session = await getJson("session", ac.signal).catch((e) => (e?.message === "401" ? null : undefined));
    bootSession = session;
    const user = session?.user?.name;
    if (!user) return; // signed out: don't ask for prefs (a 401 in the console for nothing)
    const prefsReq = getJson("prefs", ac.signal).catch(() => null); // 404 (no route yet) or error: local only
    /* user check first and independent of /api/prefs: another user's leftovers (expired session, no sign-out) go;
       no owner yet = this browser's pre-sync prefs, kept */
    const owner = localStorage.getItem(OWNER);
    if (owner && owner !== user) clearPrefs();
    localStorage.setItem(OWNER, user);
    const data = await prefsReq;
    if (!data) return;
    const all: Snap = data.prefs && typeof data.prefs === "object" ? data.prefs : {};
    const prefs: Snap = Object.fromEntries(Object.entries(all).filter(([k]) => SERVER_KEYS.includes(k)));
    for (const k of KEYS) if (typeof prefs[k] === "string") localStorage.setItem(k, prefs[k] as string);
    for (const p of PREFIXES) {
      const b = prefs[bundle(p)];
      if (b && typeof b === "object") for (const [k, v] of Object.entries(b)) if (typeof v === "string") localStorage.setItem(p + k, v);
    }
    const theme = localStorage.getItem("dbc-theme");
    if (theme) document.documentElement.setAttribute("data-vt", theme);
    last = prefs; // local-only values differ from this and get pushed on the next sync
    enabled = true;
  } catch {
    /* signed out (401), no route (404), slow or offline: stay local */
  } finally {
    clearTimeout(t);
  }
}

/* sends what changed since the last push; `keepalive` lets it finish while the page unloads */
export async function flushPrefs(keepalive = false) {
  if (!enabled || pushing) return;
  const now = snapshot();
  const set: Snap = {};
  for (const k of Object.keys(now)) {
    if (JSON.stringify(now[k]) === JSON.stringify(last[k])) continue;
    if (JSON.stringify(now[k]).length > MAX) continue; // the server would refuse the whole request
    set[k] = now[k];
  }
  const remove = Object.keys(last).filter((k) => !(k in now) && SERVER_KEYS.includes(k));
  if (!Object.keys(set).length && !remove.length) return;
  pushing = true;
  try {
    const r = await fetch("/api/prefs", { method: "POST", keepalive, credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ set, remove }) });
    if (r.ok) last = { ...Object.fromEntries(Object.entries(last).filter(([k]) => !remove.includes(k))), ...set };
    else if (r.status === 404) enabled = false; // server without the route
  } catch {
  } finally {
    pushing = false;
  }
}

/* pushes changed prefs every 5 s and when the page is hidden or left; returns the stop function */
export function startPrefSync(): () => void {
  const timer = setInterval(() => flushPrefs(), 5000);
  const onHide = () => {
    if (document.visibilityState === "hidden") flushPrefs(true);
  };
  const onLeave = () => flushPrefs(true);
  document.addEventListener("visibilitychange", onHide);
  addEventListener("pagehide", onLeave);
  return () => {
    clearInterval(timer);
    document.removeEventListener("visibilitychange", onHide);
    removeEventListener("pagehide", onLeave);
  };
}
