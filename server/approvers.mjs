/* The approver addresses of an approval request, checked the same way by the server (POST /api/approvals/request) and
   by the page (Prioritization), so the page says why before it sends. The address n8n will accept: one mailbox, no
   CR/LF header tricks, a dotted domain (BUG-P07-14). */
export const EMAIL_OK = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

/* { msg, manager, second }: msg is the reason ("" = fine), manager/second say which field it is about */
export function approverWhy(manager, second) {
  const m = String(manager || "").trim(),
    s = String(second || "").trim();
  if (!EMAIL_OK.test(m)) return { msg: "Valid approverEmail is required", manager: true, second: false };
  if (s && !EMAIL_OK.test(s)) return { msg: "The secondary approver's email isn't valid.", manager: false, second: true };
  if (s && s.toLowerCase() === m.toLowerCase()) return { msg: "The secondary approver has to be a different person.", manager: false, second: true };
  return { msg: "", manager: false, second: false };
}
