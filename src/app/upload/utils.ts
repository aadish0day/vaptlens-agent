import { guessMapping } from "@/lib/data";

/* ================= Upload (multi-file, multi-format) ================= */
/* scanner presets drift between versions: keep the preset's columns that exist, fill the rest by name */
export function presetMap(pm, headers) {
  var g2 = guessMapping(headers),
    out: any = {};
  /* a preset may list several header names for one field: the first the file has wins */
  Object.keys(pm).forEach(function (k) {
    var h = [].concat(pm[k]).find(function (x) {
      return headers.indexOf(x) >= 0;
    });
    if (h) out[k] = h;
  });
  Object.keys(g2).forEach(function (k) {
    if (!out[k] && Object.values(out).indexOf(g2[k]) < 0) out[k] = g2[k];
  });
  var v3 = headers.find(function (hh) {
    return /cvss\s*v?3/i.test(hh) && /base|score/i.test(hh);
  });
  if (v3) out.cvss = v3;
  /* a row with no v3 score falls back to its v2 score (Nessus CSV gave those 0, I18) */
  var v2 = headers.find(function (hh) {
    return /cvss\s*v?2/i.test(hh) && /base/i.test(hh) && /score/i.test(hh);
  });
  if (v2 && v2 !== out.cvss) out.cvss2 = v2;
  return out;
}
