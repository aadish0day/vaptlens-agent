// VAPTLens QA in-page toolkit. Installed on every page load / reload by Playwright's context.addInitScript({ path }).
// store.ts calls the global fetch, so the wrapper sees all app traffic. Pre-install requests: performance.getEntriesByType('resource').
// API: __qaLog · __qaFault(match,{method,status|'network',delayMs,times}) · __qaFaultClear() · __qaControls() · __qaMark() · __qaEffect(pre)
//      __qaContrast() · __qaOverflow() · __qaPerf() (lcp, cls, inpMax, long tasks, heap) · __qaBlobs (exported Blobs: await __qaBlobs.at(-1).text())
(() => {
  if (window.__qaInstalled) return "already_installed";
  window.__qaInstalled = true;
  const log = (window.__qaLog = { errors: [], warns: [], csp: [], net: [], thirdParty: [], clip: [], dl: [], opened: [], cls: 0, lcp: 0, inpMax: 0, longTasks: [] });
  // ponytail: 50k cap per log; __qaMark/__qaEffect index into these arrays, so they must never drop old entries mid-session
  const push = (arr, item) => { if (arr.length < 50000) arr.push(item); };
  const oe = console.error.bind(console), ow = console.warn.bind(console);
  console.error = (...a) => { push(log.errors, a.map(String).join(" ")); return oe(...a); };
  console.warn = (...a) => { push(log.warns, a.map(String).join(" ")); return ow(...a); };
  addEventListener("error", e => push(log.errors, `${e.message} @ ${e.filename}:${e.lineno}`));
  addEventListener("unhandledrejection", e => push(log.errors, `Rejection: ${e.reason}`));
  addEventListener("securitypolicyviolation", e => push(log.csp, `${e.violatedDirective}: ${e.blockedURI}`));

  // fetch recorder + fault/latency injector
  const faults = (window.__qaFaults = []);
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input?.url || String(input);
    const method = String(init.method || input?.method || "GET").toUpperCase();
    const t0 = performance.now();
    const f = faults.find(x => url.includes(x.match) && (!x.method || x.method === method) && x.times > 0);
    if (f) {
      f.times--;
      if (f.delayMs) await new Promise(r => setTimeout(r, f.delayMs));
      if (f.status === "network") { push(log.net, { method, url, status: "QA-NETFAIL" }); throw new TypeError("Failed to fetch"); }
      if (f.status) {
        push(log.net, { method, url, status: f.status, fault: true });
        return new Response(JSON.stringify(f.body || { error: "qa fault " + f.status }), { status: f.status, headers: { "Content-Type": "application/json" } });
      }
    }
    try {
      const res = await realFetch(input, init);
      push(log.net, { method, url, status: res.status, ms: Math.round(performance.now() - t0), reqBytes: typeof init.body === "string" ? init.body.length : null });
      return res;
    } catch (err) { push(log.net, { method, url, status: "ERR", err: String(err) }); throw err; }
  };
  window.__qaFault = (match, o = {}) => (faults.push({ match, method: o.method, status: o.status, body: o.body, delayMs: o.delayMs || 0, times: o.times ?? Infinity }), faults.length);
  window.__qaFaultClear = () => ((faults.length = 0), "cleared");

  // clipboard, downloads, new windows
  const cb = navigator.clipboard;
  if (cb?.writeText) { const wt = cb.writeText.bind(cb); cb.writeText = t => { push(log.clip, String(t).slice(0, 5000)); return wt(t); }; }
  const ex = document.execCommand.bind(document);
  document.execCommand = (c, ...r) => { if (c === "copy") push(log.clip, "[execCommand copy] " + String(getSelection())); return ex(c, ...r); };
  window.__qaBlobs = [];
  const co = URL.createObjectURL.bind(URL);
  URL.createObjectURL = o => { push(log.dl, { type: o?.type, size: o?.size }); if (o instanceof Blob && window.__qaBlobs.length < 30) window.__qaBlobs.push(o); return co(o); };
  const wo = window.open.bind(window);
  window.open = (u, ...r) => { push(log.opened, { url: String(u), features: r[1] || "" }); return wo(u, ...r); };

  try {
    new PerformanceObserver(l => l.getEntries().forEach(e => {
      if (e.name && !e.name.startsWith(location.origin) && !e.name.startsWith("data:") && !e.name.startsWith("blob:")) push(log.thirdParty, e.name);
    })).observe({ type: "resource", buffered: true });
    new PerformanceObserver(l => l.getEntries().forEach(e => { if (!e.hadRecentInput) log.cls += e.value; })).observe({ type: "layout-shift", buffered: true });
    new PerformanceObserver(l => l.getEntries().forEach(e => push(log.longTasks, Math.round(e.duration)))).observe({ type: "longtask", buffered: true });
    new PerformanceObserver(l => l.getEntries().forEach(e => { log.lcp = Math.round(e.startTime); })).observe({ type: "largest-contentful-paint", buffered: true });
    // slowest interaction so far (an upper bound for INP; the real INP is roughly the 98th percentile)
    new PerformanceObserver(l => l.getEntries().forEach(e => { if (e.interactionId) log.inpMax = Math.max(log.inpMax, Math.round(e.duration)); })).observe({ type: "event", buffered: true, durationThreshold: 16 });
  } catch {}

  // control enumerator
  const SEL = 'button,a[href],input,select,textarea,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=menuitemcheckbox],[role=menuitemradio],[role=option],[role=switch],[role=checkbox],[role=radio],[role=slider],[role=spinbutton],[role=combobox],[role=treeitem],[tabindex]:not([tabindex="-1"]),[contenteditable=true],[draggable=true]';
  const accName = el => (el.getAttribute("aria-label")
    || (el.getAttribute("aria-labelledby") || "").split(/\s+/).map(id => document.getElementById(id)?.textContent || "").join(" ")
    || el.labels?.[0]?.textContent || el.getAttribute("title") || el.getAttribute("placeholder") || el.textContent || el.value || "")
    .replace(/\s+/g, " ").trim().slice(0, 80);
  window.__qaControls = () => {
    const seen = {}, out = [];
    document.querySelectorAll(SEL).forEach(el => {
      const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
      const role = el.getAttribute("role") || el.tagName.toLowerCase() + (el.type ? ":" + el.type : "");
      const name = accName(el), key = role + "|" + name;
      seen[key] = (seen[key] || 0) + 1;
      out.push({ role, name, nth: seen[key], visible: r.width > 0 && r.height > 0 && cs.visibility !== "hidden",
        disabled: !!el.disabled || el.getAttribute("aria-disabled") === "true",
        why: el.getAttribute("title") || el.getAttribute("aria-describedby") || "",
        w: Math.round(r.width), h: Math.round(r.height),
        href: el.getAttribute("href") || "", target: el.getAttribute("target") || "", rel: el.getAttribute("rel") || "",
        inDialog: !!el.closest("[role=dialog],[aria-modal=true],dialog[open]") });
    });
    const fake = [...document.querySelectorAll("div,span,li,td,th,tr,img,svg")].filter(el =>
      getComputedStyle(el).cursor === "pointer" && !el.closest(SEL) && getComputedStyle(el.parentElement || el).cursor !== "pointer")
      .slice(0, 50).map(el => el.tagName.toLowerCase() + " " + (el.textContent || "").trim().slice(0, 40));
    return { count: out.length, unnamed: out.filter(c => c.visible && !c.name).length, controls: out, nonSemanticClickables: fake };
  };

  // effect oracle
  const hash = s => { let h = 5381; for (let i = 0; i < s.length; i++) h = (h * 33) ^ s.charCodeAt(i); return (h >>> 0).toString(36); };
  window.__qaMark = () => ({
    url: location.href, net: log.net.length, errors: log.errors.length, clip: log.clip.length, dl: log.dl.length, opened: log.opened.length,
    dialogs: document.querySelectorAll("[role=dialog],[aria-modal=true],dialog[open]").length,
    focus: accName(document.activeElement || document.body) || document.activeElement?.tagName,
    text: hash(document.body.innerText),
    state: hash([...document.querySelectorAll("[aria-expanded],[aria-pressed],[aria-selected],[aria-checked],input,select,textarea")]
      .map(e => ["aria-expanded", "aria-pressed", "aria-selected", "aria-checked"].map(a => e.getAttribute(a) || "").join("") + (e.checked ? 1 : 0) + (e.value || "")).join("|")),
    live: [...document.querySelectorAll("[aria-live],[role=status],[role=alert]")].map(e => e.textContent.trim()).join("|").slice(0, 300)
  });
  window.__qaEffect = pre => {
    const p = window.__qaMark(), fx = [];
    if (p.url !== pre.url) fx.push("nav");
    if (p.net > pre.net) fx.push("net:" + log.net.slice(pre.net).map(n => `${n.method} ${n.url.replace(location.origin, "")} ${n.status}`).join(", "));
    if (p.dialogs !== pre.dialogs) fx.push(p.dialogs > pre.dialogs ? "dialog+" : "dialog-");
    if (p.focus !== pre.focus) fx.push("focus");
    if (p.text !== pre.text) fx.push("dom");
    if (p.state !== pre.state) fx.push("state");
    if (p.live !== pre.live) fx.push("live:" + p.live.slice(0, 120));
    if (p.clip > pre.clip) fx.push("clip");
    if (p.dl > pre.dl) fx.push("download:" + JSON.stringify(log.dl.slice(pre.dl)));
    if (p.opened > pre.opened) fx.push("open:" + JSON.stringify(log.opened.slice(pre.opened)));
    return { fx, dead: fx.length === 0, newErrors: log.errors.slice(pre.errors) };
  };

  // contrast (WCAG 1.4.3), any CSS colour syntax via canvas. Ignores bg images/gradients + translucent text: confirm flags by screenshot.
  const cv = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const rgba = c => { cv.clearRect(0, 0, 1, 1); cv.fillStyle = "#000"; cv.fillStyle = c; cv.fillRect(0, 0, 1, 1); return [...cv.getImageData(0, 0, 1, 1).data]; };
  const lum = ([r, g, b]) => { const f = c => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4); return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
  const bgOf = el => { for (; el; el = el.parentElement) { const c = rgba(getComputedStyle(el).backgroundColor); if (c[3] > 250) return c; } return [255, 255, 255, 255]; };
  window.__qaContrast = (normal = 4.5, large = 3) => {
    const fails = [];
    document.querySelectorAll("body *").forEach(el => {
      if (![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) return;
      const r = el.getBoundingClientRect(), cs = getComputedStyle(el);
      if (!r.width || cs.visibility === "hidden" || +cs.opacity === 0) return;
      const L1 = lum(rgba(cs.color)), L2 = lum(bgOf(el));
      const ratio = (Math.max(L1, L2) + 0.05) / (Math.min(L1, L2) + 0.05);
      const big = parseFloat(cs.fontSize) >= 24 || (parseFloat(cs.fontSize) >= 18.66 && +cs.fontWeight >= 700);
      if (ratio < (big ? large : normal)) fails.push({ text: el.textContent.trim().slice(0, 40), ratio: +ratio.toFixed(2), fg: cs.color, size: cs.fontSize });
    });
    return { fails: fails.length, sample: fails.slice(0, 40) };
  };

  // horizontal overflow (WCAG 1.4.10)
  window.__qaOverflow = () => {
    const W = document.documentElement.clientWidth;
    const inScroller = e => { for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) if (getComputedStyle(p).overflowX !== "visible") return true; return false; };
    const off = [...document.querySelectorAll("body *")].filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.right > W + 1 || r.left < -1) && getComputedStyle(e).position !== "fixed" && !inScroller(e); })
      .slice(0, 30).map(e => e.tagName.toLowerCase() + "." + [...e.classList].join(".") + " right=" + Math.round(e.getBoundingClientRect().right));
    return { W, scrollW: document.documentElement.scrollWidth, overflow: document.documentElement.scrollWidth > W, off };
  };

  window.__qaPerf = () => ({
    domNodes: document.querySelectorAll("*").length, canvases: document.querySelectorAll("canvas").length,
    heapMB: performance.memory ? +(performance.memory.usedJSHeapSize / 1048576).toFixed(2) : null,
    cls: +log.cls.toFixed(4), lcp: log.lcp, inpMax: log.inpMax, longTasks: log.longTasks.slice(-50),
    jsKB: Math.round(performance.getEntriesByType("resource").filter(e => e.name.endsWith(".js")).reduce((s, e) => s + (e.transferSize || 0), 0) / 1024)
  });
  return "installed";
})();
