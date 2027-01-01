/* LAG: the upload dialog's heavy work off the page's main thread, so a 100 MB report doesn't freeze the page.
   Every request carries an id; the answer has the same id.
   - { id, file }: read and parse a scan file. Out: { id, digest, r } (parseScanText's result; its rows are kept here
     for the next step), { id, digest, err }, { id, readErr }, or { id, xml: true } (XML: its parsers need the browser's
     DOMParser, which workers don't have, so the page parses it and sends the rows with "rows").
   - { id, type: "rows", wid, rows }: rows the page parsed, kept like a parsed file's.
   - { id, type: "redact", files: [{ wid, project }] }: duplicates across the staged files and the privacy redaction for
     AI triage (Module 1), over the rows kept here (with stand-in hosts named as the page names them). Out: counts,
     redaction stats and the first findings for the preview; the full list stays here for "redactedAll".
   - { id, type: "redactedAll" }: the full redacted findings of the last "redact".
   - { id, type: "forget", wids }: rows no longer staged. */
import { parseScanText } from "@/lib/parsers";
import { isStandInHost } from "@/lib/engine";
import { deduplicateFindings, redactFindings } from "@/lib/redaction";
import { textDigest } from "@/app/upload/digest";

var kept: Record<string, any[]> = {},
  last: any = null;
var post = function (m: any) {
  (self as any).postMessage(m);
};

self.onmessage = async function (ev: MessageEvent) {
  var d = ev.data,
    id = d.id;
  if (d.type === "rows") {
    kept[d.wid] = d.rows || [];
    post({ id: id, ok: true });
    return;
  }
  if (d.type === "forget") {
    (d.wids || []).forEach(function (w: any) {
      delete kept[w];
    });
    post({ id: id, ok: true });
    return;
  }
  if (d.type === "redact") {
    try {
      var rows: any[] = [];
      (d.files || []).forEach(function (f: any) {
        var name = String(f.project || "")
          .trim()
          .toLowerCase()
          .slice(0, 200);
        (kept[f.wid] || []).forEach(function (x: any) {
          rows.push(name && isStandInHost(x.host, x.tool) ? Object.assign({}, x, { host: name, prevHost: x.prevHost || x.host }) : x);
        });
      });
      var dd = rows.length ? deduplicateFindings(rows) : { unique: [], duplicates: [] };
      last = dd.unique.length ? redactFindings(dd.unique) : { findings: [], stats: { total: 0, hosts: 0, ips: 0, emails: 0, users: 0 } };
      post({ id: id, unique: dd.unique.length, duplicates: dd.duplicates.length, stats: last.stats, preview: last.findings.slice(0, 3) });
    } catch (e) {
      post({ id: id, err: String((e && (e as any).message) || e) });
    }
    return;
  }
  if (d.type === "redactedAll") {
    post({ id: id, findings: last ? last.findings : [], stats: last ? last.stats : null });
    return;
  }
  var file: File = d.file;
  var text = "";
  try {
    var DS = (self as any).DecompressionStream;
    text = /\.gz$/i.test(file.name) && DS ? await new Response(file.stream().pipeThrough(new DS("gzip"))).text() : await file.text();
  } catch (e) {
    post({ id: id, readErr: String((e && (e as any).message) || e) });
    return;
  }
  if (text.replace(/^\uFEFF/, "").trimStart()[0] === "<") {
    post({ id: id, xml: true });
    return;
  }
  var digest = textDigest(text);
  try {
    var r = parseScanText(file.name, text);
    kept[id] = r.rows || [];
    post({ id: id, digest: digest, r: r });
  } catch (e) {
    post({ id: id, digest: digest, err: String((e && (e as any).message) || e) });
  }
};
