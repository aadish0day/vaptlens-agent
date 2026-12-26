import React, { useState } from "react";
import * as V from "@/ui";

/* single-key shortcuts (1–9, 0, /, ?) can be switched off: speech input and stray keys trigger them (WCAG 2.1.4, BUG-P11-04) */
export function singleKeysOn(): boolean {
  try {
    return localStorage.getItem("vaptlens.singleKeys") !== "off";
  } catch (e) {
    return true;
  }
}

/* keyboard shortcuts overlay (?) */
export function ShortcutsHelp(p) {
  var on = useState(singleKeysOn);
  var rows = [
    ["1 – 9, 0", "Go to a view (Dashboard … Executive Report)"],
    ["/", "Search findings"],
    ["Ctrl / ⌘ + K", "Command palette: views, hosts, findings, actions"],
    ["?", "This help"],
    ["Esc", "Close the top dialog, drawer or menu"],
    ["↑ ↓ Home End", "Move inside an open menu"],
    ["Enter / Space", "Activate a chart bar or tile"],
    ["Alt + ← / →", "Back / forward through views, hosts and findings"],
    ["Ctrl / ⌘ + Z", "Undo the last change that offered Undo"],
  ];
  return (
    <V.Modal title="Keyboard shortcuts" width="520px" onClose={p.onClose}>
      <table className="ledger kbd-help">
        <tbody>
          {rows.map(function (r) {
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
    </V.Modal>
  );
}
/* props that make a list row open the finding drawer (click, Enter or Space) */
