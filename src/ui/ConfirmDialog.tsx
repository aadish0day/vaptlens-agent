import React from "react";
import { Modal } from "@/ui/Modal";
import { Button } from "@/ui/Button";

/* ---------- ConfirmDialog ----------
   One dialog for every destructive or wide action (design-spec §2, §7).
   open, title, children (what happens), confirmLabel, tone ("danger" | "primary"),
   typeToConfirm: a word the user must type (workspace name), onConfirm, onCancel.
   Focus starts on Cancel (or on the type box) so Enter never confirms by accident. */
export function ConfirmDialog(props) {
  var typed = React.useState("");
  var boxRef = React.useRef(null);
  var inputRef = React.useRef(null);
  var need = props.typeToConfirm ? String(props.typeToConfirm) : "";
  var ok = !need || typed[0].trim() === need;
  React.useEffect(
    function () {
      if (!props.open) return;
      typed[1]("");
      var t = setTimeout(function () {
        var m = boxRef.current && boxRef.current.closest(".vl-modal");
        var el = need ? inputRef.current : m && m.querySelector(".vl-modal-foot button");
        if (el && el.focus) el.focus();
      }, 30);
      return function () {
        clearTimeout(t);
      };
    },
    [props.open],
  );
  if (!props.open) return null;
  return (
    <Modal
      title={props.title}
      width={props.width || "var(--modal-width-sm)"}
      onClose={props.onCancel}
      footer={[
        <Button key="c" onClick={props.onCancel}>
          {props.cancelLabel || "Cancel"}
        </Button>,
        <Button
          key="o"
          variant={props.tone === "primary" ? "primary" : "danger"}
          disabled={!ok || props.busy}
          onClick={function () {
            if (ok) props.onConfirm();
          }}
        >
          {props.confirmLabel || "Confirm"}
        </Button>,
      ]}
    >
      <div className="vl-confirm" ref={boxRef}>
        {props.children}
        {need ? (
          <label className="vl-confirm-type">
            <span>
              {"Type "}
              <b className="vl-mono">{need}</b>
              {" to confirm"}
            </span>
            <input
              ref={inputRef}
              className="vl-confirm-input"
              value={typed[0]}
              autoComplete="off"
              spellCheck={false}
              aria-label={"Type " + need + " to confirm"}
              onChange={function (e) {
                typed[1](e.target.value);
              }}
              onKeyDown={function (e) {
                if (e.key === "Enter" && ok) props.onConfirm();
              }}
            />
          </label>
        ) : null}
      </div>
    </Modal>
  );
}
