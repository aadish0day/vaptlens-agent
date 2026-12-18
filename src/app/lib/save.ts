/* Downloads and CSV helpers with no heavy dependencies: export.ts (PDF/canvas) re-exports them for the app,
   and the DB Studio page imports them from here so jspdf/html2canvas stay out of its bundle. */

/* plain browser download (self-hosted / Docker): the file is built in memory and never leaves the machine */
export function browserSave(ctx, filename: string, data: any) {
  try {
    var blob =
      data instanceof Blob
        ? data
        : new Blob([data], {
            type: /\.csv$/i.test(filename)
              ? "text/csv;charset=utf-8"
              : /\.json$/i.test(filename)
                ? "application/json"
                : /\.html?$/i.test(filename)
                  ? "text/html;charset=utf-8"
                  : /\.(md|txt|ics)$/i.test(filename)
                    ? "text/plain;charset=utf-8"
                    : "application/octet-stream",
          });
    var url = URL.createObjectURL(blob),
      a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.rel = "noopener";
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 30000);
    ctx.toast({ title: "Saved " + filename });
  } catch (e) {
    ctx.toast({
      title: "Couldn't save " + filename,
      message: (e && e.message) || "Try again.",
      tone: "danger",
    });
  }
}

/* spreadsheet formula injection guard (OWASP): a cell starting with = + - @ tab or CR is prefixed with ' */

export function csvCell(v) {
  v = (v == null ? "" : String(v)).replace(/\0/g, "");
  var trimmed = v.trimStart();
  if (
    !/^[+\-]?\d+(\.\d+)?$/.test(trimmed) &&
    (/^[=+\-@|%]/.test(trimmed) || /^[=+\-@\t\r\n|%]/.test(v))
  ) {
    v = "'" + trimmed;
  }
  return /[",\r\n\t;]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
}

export function toCsv(rows) {
  return (
    rows
      .map(function (r) {
        return r.map(csvCell).join(",");
      })
      .join("\r\n") + "\r\n"
  );
}
