import { browserSave } from "./save";

/* html2canvas + jsPDF (~600 KB) load on the first PDF export, not with the app (BUG-P04-18, BUG-P11-08) */
var pdfLibs = null,
  JsPdf = null;
function loadPdfLibs() {
  if (!pdfLibs)
    pdfLibs = Promise.all([import("html2canvas"), import("jspdf")]).then(function (m) {
      JsPdf = m[1].jsPDF;
      return m[0].default;
    });
  return pdfLibs;
}
export { browserSave, csvCell, toCsv } from "./save";

export function libraryMatch(lib, name) {
  var n = String(name || "").toLowerCase();
  return (
    (lib || []).find(function (e) {
      return e.match && n.indexOf(String(e.match).toLowerCase()) >= 0;
    }) || null
  );
}

/* ---------- downloads (viewer-confirmed saves) ---------- */

/* ---------- downloads (viewer-confirmed saves) ---------- */
export var dlPromise = null;

export function dlNs() {
  if (!dlPromise)
    dlPromise =
      window.claude && window.claude.use
        ? window.claude.use("downloads")
        : Promise.resolve(null);
  return dlPromise;
}

export function saveFile(ctx, filename, data) {
  return dlNs().then(function (d) {
    if (!d) return browserSave(ctx, filename, data);
    return d
      .save({
        filename: filename,
        data: data,
      })
      .then(
        function () {
          ctx.toast({
            title: "Saved " + filename,
          });
        },
        function (e) {
          if (e && e.code === "declined") return;
          if (e && e.code === "rate_limited") {
            ctx.toast({
              title: "A save prompt is already open",
              tone: "info",
            });
            return;
          }
          ctx.toast({
            title: "Couldn't save " + filename,
            message: (e && e.message) || "Try again.",
            tone: "danger",
          });
        },
      );
  });
}

export function slug(x) {
  return String(x)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
}
export function captureCanvas(el, bg) {
  return loadPdfLibs().then(function (html2canvas) {
    return html2canvas(el, {
      scale: 2,
      backgroundColor: bg,
      useCORS: true,
      logging: false,
    });
  });
}

/* The page's text with positions in canvas pixels, for an invisible text layer under the image: the PDF can then be
   searched, copied and read by a screen reader (BUG-P05-12). Each text node goes at its first line box; good enough
   for search and reading order, not for exact copy of wrapped lines. */
function textRuns(el, canvas) {
  var base = el.getBoundingClientRect();
  if (!base.width) return [];
  var k = canvas.width / base.width,
    out = [],
    walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT),
    n;
  while ((n = walk.nextNode())) {
    var t = String(n.nodeValue || "").replace(/\s+/g, " ").trim(),
      pe = n.parentElement;
    if (!t || !pe || pe.closest("[data-html2canvas-ignore]")) continue;
    var r = document.createRange();
    r.selectNodeContents(n);
    var box = r.getClientRects()[0];
    if (!box || !box.width) continue;
    out.push({
      t: t,
      x: (box.left - base.left) * k,
      y: (box.top - base.top) * k,
      px: (parseFloat(getComputedStyle(pe).fontSize) || 12) * k,
    });
  }
  return out;
}

/* call after captureCanvas, which loads the PDF library */
export function canvasToPdfBlob(canvas, auto?, el?) {
  var J = JsPdf;
  if (!J) throw new Error("The PDF library isn't loaded yet. Try the export again.");
  var pdf = new J({
    unit: "pt",
    format: "a4",
    orientation:
      auto && canvas.width > canvas.height ? "landscape" : "portrait",
  });
  var pw = pdf.internal.pageSize.getWidth(),
    ph = pdf.internal.pageSize.getHeight(),
    m = 24;
  var iw = pw - m * 2,
    sliceH = Math.floor(((ph - m * 2) * canvas.width) / iw),
    y = 0,
    first = true,
    runs = el ? textRuns(el, canvas) : [],
    toPt = iw / canvas.width;
  /* a canvas re-cut onto whitespace (Report's alignCanvasForPdf) says where each original band went */
  var cuts = canvas.pdfCuts;
  function placed(yy) {
    if (!cuts) return yy;
    for (var ci = 0; ci < cuts.bands.length; ci++)
      if (yy < cuts.bands[ci][1]) return ci * cuts.sliceH + Math.max(0, yy - cuts.bands[ci][0]);
    return yy;
  }
  while (y < canvas.height) {
    var h2 = Math.min(sliceH, canvas.height - y),
      c = document.createElement("canvas");
    c.width = canvas.width;
    c.height = h2;
    c.getContext("2d").drawImage(
      canvas,
      0,
      y,
      canvas.width,
      h2,
      0,
      0,
      canvas.width,
      h2,
    );
    if (!first) pdf.addPage();
    first = false;
    pdf.addImage(
      c.toDataURL("image/jpeg", 0.92),
      "JPEG",
      m,
      m,
      iw,
      (h2 * iw) / canvas.width,
    );
    runs.forEach(function (r) {
      var yy = placed(r.y);
      if (yy < y || yy >= y + h2) return;
      try {
        pdf.setFontSize(Math.max(1, r.px * toPt));
        pdf.text(r.t, m + r.x * toPt, m + (yy - y) * toPt, {
          baseline: "top",
          renderingMode: "invisible",
        });
      } catch (e) {}
    });
    y += h2;
  }
  return pdf.output("blob");
}

/* ---------- shared bits ---------- */
/* ===== universal finding drawer: the same Detail from every list, board, map and search result ===== */

/* ---------- shared bits ---------- */
/* ===== universal finding drawer: the same Detail from every list, board, map and search result ===== */
export function findingByKey(ctx, key) {
  function pick(list) {
    return list.find(function (x) {
      return x.key === key;
    });
  }
  var f = pick(ctx.active) || pick(ctx.parked);
  if (f) return f;
  var best = null,
    order = {};
  ctx.batches.forEach(function (b, i) {
    order[b.id] = i;
  });
  ctx.data.forEach(function (x) {
    if (x.key === key && (!best || order[x.batch] > order[best.batch]))
      best = x;
  });
  return best;
}
