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
/* html2canvas can't read the color(srgb r g b / a) values that color-mix() computes to, and gave up on the whole
   capture ("unsupported color function"), so PNG and PDF export failed in Chrome. In the clone it captures, each such
   value is written back inline as rgba(). */
var COLOR_PROPS = [
  "color",
  "background-color",
  "background-image",
  "border-top-color",
  "border-right-color",
  "border-bottom-color",
  "border-left-color",
  "outline-color",
  "box-shadow",
  "text-shadow",
  "text-decoration-color",
  "caret-color",
  "column-rule-color",
  "fill",
  "stroke",
  "stop-color",
];
function srgbToRgba(v) {
  return v.replace(/color\(srgb ([-\d.e]+) ([-\d.e]+) ([-\d.e]+)(?: \/ ([-\d.e]+))?\)/g, function (_m, r, g, b, a) {
    function c(x) {
      return Math.round(Math.max(0, Math.min(1, +x)) * 255);
    }
    return "rgba(" + c(r) + ", " + c(g) + ", " + c(b) + ", " + (a == null ? 1 : +a) + ")";
  });
}
export function plainColors(doc) {
  var win = doc.defaultView;
  if (!win) return;
  /* the menu the export was picked from (it closes a moment after the capture starts) and toasts aren't the page */
  var transient = doc.querySelectorAll('[role="menu"], [role="listbox"], .toasts');
  for (var t = 0; t < transient.length; t++) transient[t].parentNode.removeChild(transient[t]);
  /* scroll shadows (SA5) use background-attachment: local, which html2canvas paints as fixed smudges on both edges */
  var st = doc.createElement("style");
  st.textContent = ".vl-table-wrap, .rail { background-image: none !important; }";
  doc.head.appendChild(st);
  var all = doc.querySelectorAll("*");
  for (var i = 0; i < all.length; i++) {
    var cs = win.getComputedStyle(all[i]);
    for (var j = 0; j < COLOR_PROPS.length; j++) {
      var v = cs.getPropertyValue(COLOR_PROPS[j]);
      if (v && v.indexOf("color(") >= 0) (all[i] as any).style.setProperty(COLOR_PROPS[j], srgbToRgba(v));
    }
  }
}
export function captureCanvas(el, bg) {
  return loadPdfLibs().then(function (html2canvas) {
    return html2canvas(el, {
      /* about 160 dpi on A4: sharp enough to print, and about half the file size of scale 2 */
      scale: 1.5,
      backgroundColor: bg && bg.indexOf("color(") >= 0 ? srgbToRgba(bg) : bg,
      useCORS: true,
      logging: false,
      onclone: plainColors,
    });
  });
}

/* The report to PDF one page at a time: each capture holds only that page's blocks (and what they sit in). One capture
   of the whole report, even in slices, redrew hundreds of pages each time: over 3 GB and a crashed tab. */
export var LONG_PDF_CSS = 20000;
export function isLongForPdf(el) {
  return !!el && el.getBoundingClientRect().height > LONG_PDF_CSS;
}
/* may a page break fall between this element's children? Not inside a row, a side-by-side layout or running text */
function splittable(n) {
  if (!n.children.length || n.tagName === "TR" || n.tagName.toLowerCase() === "svg") return false;
  var c = getComputedStyle(n);
  if (/grid/.test(c.display) || (/flex/.test(c.display) && !/column/.test(c.flexDirection))) return false;
  return !Array.prototype.some.call(n.childNodes, function (k) {
    return k.nodeType === 3 && k.nodeValue.trim();
  });
}
/* the report's blocks, in order, grouped into pages of at most max CSS px; a heading stays with what follows it */
function pdfPages(el, max) {
  var blocks: any[] = [];
  (function walk(n) {
    Array.prototype.forEach.call(n.children, function (k) {
      var r = k.getBoundingClientRect();
      if (r.height < 1 || k.hasAttribute("data-html2canvas-ignore")) return;
      /* one finding of the appendix stays whole if it fits a page */
      if (r.height > (k.classList.contains("tech-item") ? max : max / 4) && splittable(k)) walk(k);
      else blocks.push({ el: k, top: r.top, bottom: r.bottom });
    });
  })(el);
  var pages: any[] = [],
    cur: any[] = [];
  blocks.forEach(function (bl) {
    if (cur.length && bl.bottom - cur[0].top > max) {
      var carry: any[] = [];
      while (cur.length > 1 && /^H[1-6]$|psec-h/.test(cur[cur.length - 1].el.tagName + " " + cur[cur.length - 1].el.className)) carry.unshift(cur.pop());
      pages.push(cur);
      cur = carry;
    }
    cur.push(bl);
  });
  if (cur.length) pages.push(cur);
  return pages;
}
export function pagedPdfBlob(el, bg, onProgress?) {
  var m = 24;
  return loadPdfLibs().then(function (html2canvas) {
    var pdf = new JsPdf({ unit: "pt", format: "a4", orientation: "portrait", compress: true }),
      pw = pdf.internal.pageSize.getWidth(),
      ph = pdf.internal.pageSize.getHeight(),
      iw = pw - m * 2,
      ih = ph - m * 2,
      first = true;
    /* room left for the padding of what the blocks sit in */
    var pages = pdfPages(el, (el.getBoundingClientRect().width * ih) / iw - 96),
      scale = isLongForPdf(el) ? 1.25 : 1.5,
      quality = isLongForPdf(el) ? 0.75 : 0.85;
    return pages
      .reduce(function (pr, blocks, i) {
        return pr.then(function () {
          if (onProgress) onProgress(i, pages.length);
          var runs: any[] = [];
          return html2canvas(el, {
            /* 1.25 (about 145 dpi on A4; the text layer keeps it searchable) for a long report, to keep the file small */
            scale: scale,
            backgroundColor: bg,
            useCORS: true,
            logging: false,
            ignoreElements: function (x) {
              /* only inside the report is trimmed: without its neighbours the app's layout squeezes the report */
              if (x === el || !el.contains(x)) return false;
              return !blocks.some(function (bl) {
                return x.contains(bl.el) || bl.el.contains(x);
              });
            },
            onclone: function (doc, copy) {
              plainColors(doc);
              /* the text's places as laid out in this page's own copy */
              runs = textRuns(copy, { width: copy.getBoundingClientRect().width * scale });
            },
          }).then(function (cv) {
            if (!first) pdf.addPage();
            first = false;
            var tall = (cv.height * iw) / cv.width;
            if (tall <= ih * 1.2) {
              /* a page's worth (a little over is shrunk to fit, not spilled onto a nearly empty page) */
              var fit = Math.min(1, ih / tall),
                toPt = (iw * fit) / cv.width;
              pdf.addImage(cv.toDataURL("image/jpeg", quality), "JPEG", m, m, iw * fit, tall * fit);
              runs.forEach(function (r) {
                try {
                  pdf.setFontSize(Math.max(1, r.px * toPt));
                  pdf.text(r.t, m + r.x * toPt, m + r.y * toPt, { baseline: "top", renderingMode: "invisible" });
                } catch (e) {}
              });
            } else addCanvasPages(pdf, cv, runs, true, pw, ph, m, 0, quality);
            cv.width = cv.height = 0;
          });
        });
      }, Promise.resolve())
      .then(function () {
        return pdf.output("blob");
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
    compress: true,
    unit: "pt",
    format: "a4",
    orientation: auto && canvas.width > canvas.height ? "landscape" : "portrait",
  });
  addCanvasPages(pdf, canvas, el ? textRuns(el, canvas) : [], true, pdf.internal.pageSize.getWidth(), pdf.internal.pageSize.getHeight(), 24, 0);
  return pdf.output("blob");
}
/* off: where this canvas starts, in the text layer's pixels */
function addCanvasPages(pdf, canvas, allRuns, first, pw, ph, m, off?, quality?) {
  var iw = pw - m * 2,
    sliceH = Math.floor(((ph - m * 2) * canvas.width) / iw),
    y = 0,
    toPt = iw / canvas.width;
  var runs = allRuns;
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
      c.toDataURL("image/jpeg", quality || 0.85),
      "JPEG",
      m,
      m,
      iw,
      (h2 * iw) / canvas.width,
    );
    runs.forEach(function (r) {
      var yy = r.y;
      if (yy < y || yy >= y + h2) return;
      try {
        pdf.setFontSize(Math.max(1, r.px * toPt));
        pdf.text(r.t, m + r.x * toPt, m + (yy - y) * toPt, {
          baseline: "top",
          renderingMode: "invisible",
        });
      } catch (e) {}
    });
    /* one canvas a page: freed now, or hundreds of them stay until GC and the tab runs out of memory */
    c.width = c.height = 0;
    y += h2;
  }
  return first;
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
