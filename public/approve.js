/* Confirm page for a mailed approval link: loading it changes nothing; the button records the decision
   (a same-origin JSON POST, so link scanners and prefetchers can't decide by following the link). */
(function () {
  var token = new URLSearchParams(location.search).get("token") || "";
  var $ = function (id) {
    return document.getElementById(id);
  };
  /* the heading once nothing is left to decide */
  var DONE = {
    approved: "Request approved",
    rejected: "Request rejected",
    cancelled: "Request cancelled",
    expired: "Request expired",
  };
  function say(text) {
    $("status").textContent = text;
  }
  function call(method, body) {
    return fetch(
      "/api/approvals/decide" +
        (method === "GET"
          ? "?format=json&token=" + encodeURIComponent(token)
          : ""),
      {
        method: method,
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: body ? JSON.stringify(body) : undefined,
        credentials: "same-origin",
      },
    ).then(function (r) {
      return r.json().then(
        function (d) {
          if (!r.ok)
            throw new Error(
              (d && d.error) || "Request failed (" + r.status + ")",
            );
          return d;
        },
        function () {
          throw new Error(
            "The server couldn't be reached (" +
              r.status +
              "). Try the link again.",
          );
        },
      );
    });
  }
  if (!token)
    return say(
      "This link has no approval token. Open it from the email again.",
    );
  call("GET").then(
    function (a) {
      var approve = a.decision === "approved";
      $("heading").textContent = approve
        ? "Approve this request?"
        : "Reject this request?";
      $("title").textContent = a.title;
      $("severity").textContent =
        String(a.severity || "").toUpperCase() + " · risk " + a.riskScore;
      $("asset").textContent = a.assetRef;
      $("requester").textContent = a.requestedBy;
      $("as").textContent =
        (a.decidingAs || "") +
        (a.role === "secondary" ? " (second approver: the request was escalated to you)" : "");
      /* the reasoning the mail carried, as text only */
      if (a.aiReasoning) {
        $("reasoning").textContent = a.aiReasoning;
        $("reasoning").hidden = false;
        $("reasoningHead").hidden = false;
      }
      $("details").hidden = false;
      if (a.status !== "pending" && a.status !== "escalated") {
        $("heading").textContent = DONE[a.status] || "Already decided";
        return say(
          "This request was already " +
            (a.status === "expired" ? "closed: its links ran out" : "decided (" + a.status + ")") +
            (a.decidedBy ? " by " + a.decidedBy : "") +
            (a.decidedAt ? " on " + new Date(a.decidedAt).toLocaleString() : "") +
            ". Nothing more to do.",
        );
      }
      say("Expires " + new Date(a.expiresAt).toLocaleString() + ".");
      $("dispositionBox").hidden = approve;
      $("confirm").textContent = approve ? "Approve" : "Reject";
      $("form").hidden = false;
      $("confirm").onclick = function () {
        $("confirm").disabled = true;
        say("Recording your decision…");
        call("POST", {
          token: token,
          reason: $("reason").value.trim() || undefined,
          disposition: approve ? undefined : $("disposition").value,
        }).then(
          function (r) {
            $("form").hidden = true;
            $("heading").textContent = DONE[r.status] || "Decision recorded";
            say(
              "Recorded: " +
                r.status +
                (r.ticket ? " · ticket " + r.ticket.external_ref : "") +
                (r.retest
                  ? " · retest due " +
                    new Date(r.retest.due_at).toLocaleDateString()
                  : "") +
                ". You can close this page.",
            );
          },
          function (e) {
            /* someone else decided meanwhile (the other approver, or another click) */
            if (/already decided/i.test(e.message)) {
              $("form").hidden = true;
              $("heading").textContent = "Already decided";
            } else $("confirm").disabled = false;
            say(e.message);
          },
        );
      };
    },
    function (e) {
      say(e.message);
    },
  );
})();
