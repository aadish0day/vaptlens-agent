import React, { useState } from "react";
import { version as APP_VERSION } from "../../../package.json";
import * as V from "@/ui";

/* single-key shortcuts (1–9, 0, /, ?) can be switched off: speech input and stray keys trigger them (WCAG 2.1.4, BUG-P11-04) */
export function singleKeysOn(): boolean {
  try {
    return localStorage.getItem("vaptlens.singleKeys") !== "off";
  } catch (e) {
    return true;
  }
}

var SHORTCUTS = [
  ["1 – 9, 0", "Go to a view (Dashboard … Executive Report)"],
  ["/", "Search findings"],
  ["Ctrl / ⌘ + K", "Command palette: views, hosts, findings, actions"],
  ["?", "Keyboard shortcuts"],
  ["Esc", "Close the top dialog, drawer or menu"],
  ["↑ ↓ Home End", "Move inside an open menu"],
  ["← → Home End", "Move between the counts in the top bar (one Tab stop)"],
  ["Enter / Space", "Activate a chart bar or tile"],
  ["Alt + ← / →", "Back / forward through views, hosts and findings"],
  ["Ctrl / ⌘ + Z", "Undo the last change that offered Undo"],
];

/* the shortcut list and the single-key switch: in the ? overlay and on the Help page (U08) */
export function ShortcutsTable() {
  var on = useState(singleKeysOn);
  return (
    <>
      <table className="ledger kbd-help">
        <tbody>
          {SHORTCUTS.map(function (r) {
            return (
              <tr key={r[0]}>
                <td>
                  <kbd>{r[0]}</kbd>
                </td>
                <td>{r[1]}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <label className="kbd-help-toggle">
        <input
          type="checkbox"
          checked={on[0]}
          onChange={function (e) {
            try {
              localStorage.setItem("vaptlens.singleKeys", e.target.checked ? "on" : "off");
            } catch (err) {}
            on[1](e.target.checked);
          }}
        />{" "}
        Single-key shortcuts (1 – 9, 0, /, ?). Ctrl / ⌘ + K and the menu button keep working when they are off.
      </label>
      {/* which build this is, for support and reviews (B10) */}
      <p className="kbd-help-toggle">{"VAPTLens " + APP_VERSION}</p>
    </>
  );
}

/* keyboard shortcuts overlay (?) */
export function ShortcutsHelp(p) {
  return (
    <V.Modal title="Keyboard shortcuts" width="520px" onClose={p.onClose}>
      <ShortcutsTable />
      {p.onHelp ? (
        <p className="kbd-help-toggle">
          <button type="button" className="up-edit" onClick={p.onHelp}>
            What the scores mean (Help page)
          </button>
        </p>
      ) : null}
    </V.Modal>
  );
}
/* props that make a list row open the finding drawer (click, Enter or Space) */
