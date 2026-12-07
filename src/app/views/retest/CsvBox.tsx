import { saveFile } from "@/app/lib/export";
import React, { useEffect, useMemo, useRef, useState } from "react";
import * as V from "@/ui";

export function CsvBox(p) {
  var rawName =
    String(p.name || "vaptlens-export.csv").trim() || "vaptlens-export.csv";
  var fileName = /\.csv$/i.test(rawName) ? rawName : rawName + ".csv";
  var csvText = String(p.csv || "");
  var rowCount = useMemo(
    function () {
      var lines = csvText ? csvText.trimEnd().split(/\r?\n/) : [];
      return Math.max(0, lines.length - 1);
    },
    [csvText],
  );
  var toast = typeof p.toast === "function" ? p.toast : function () {};

  var saving = useState(false);
  var copied = useState(false);
  var copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  var preRef = useRef<HTMLPreElement | null>(null);

  useEffect(function () {
    return function () {
      if (copyTimer.current) clearTimeout(copyTimer.current);
    };
  }, []);

  function markCopied() {
    if (copyTimer.current) clearTimeout(copyTimer.current);
    copied[1](true);
    copyTimer.current = setTimeout(function () {
      copied[1](false);
    }, 1800);
    toast({
      title: "CSV copied",
      message: fileName,
    });
  }

  function selectPreviewAndWarn() {
    try {
      if (preRef.current && window.getSelection) {
        var sel = window.getSelection();
        if (sel) {
          var range = document.createRange();
          range.selectNodeContents(preRef.current);
          sel.removeAllRanges();
          sel.addRange(range);
        }
      }
    } catch (_) {}
    toast({
      title: "Copy blocked here",
      message: "The CSV text is selected below — copy it manually.",
      tone: "info",
    });
  }

  function fallbackCopy() {
    try {
      var ta = document.createElement("textarea");
      ta.value = csvText;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      var ok = document.execCommand("copy");
      ta.remove();
      if (ok) {
        markCopied();
        return;
      }
    } catch (_) {}
    selectPreviewAndWarn();
  }

  function onDownload() {
    if (saving[0]) return;
    saving[1](true);
    Promise.resolve(saveFile({ toast: toast }, fileName, csvText)).then(
      function () {
        saving[1](false);
      },
      function () {
        saving[1](false);
      },
    );
  }

  function onCopy() {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(csvText).then(markCopied, fallbackCopy);
    } else {
      fallbackCopy();
    }
  }

  return (
    <div className="stack-tight">
      <div className="row-wrap csv-head">
        <span className="row-wrap" style={{ alignItems: "baseline", gap: 8 }}>
          <span className="vl-mono">{fileName}</span>
          <span className="up-help">
            {rowCount + (rowCount === 1 ? " row" : " rows")}
          </span>
        </span>
        <span className="row-wrap">
          <V.Button
            size="sm"
            variant="primary"
            icon="download"
            loading={saving[0]}
            onClick={onDownload}
          >
            Download CSV
          </V.Button>
          <V.Button size="sm" onClick={onCopy}>
            {copied[0] ? "Copied" : "Copy CSV"}
          </V.Button>
        </span>
      </div>
      <pre
        ref={preRef}
        className="csv"
        tabIndex={0}
        aria-label={"CSV preview for " + fileName}
      >
        {csvText}
      </pre>
    </div>
  );
}
