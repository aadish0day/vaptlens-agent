import { AUTH } from "@/lib/auth";
import { P } from "@/lib/store";

/* wait for queued saves (so nothing typed in the last moment is lost), end the server session, reload.
   Resolves false (and doesn't reload) when the server couldn't end the session: the caller says so (BUG-P03-02).
   An explicit sign-out (not idle) also forgets who was here and where, for shared browsers (B-21). */
export function signOut(reason, idle?) {
  return P.idle()
    .then(function () {
      return AUTH.logout();
    })
    .then(function (ok) {
      if (!ok) return false;
      try {
        if (reason) sessionStorage.setItem("vaptlens.signedOut", reason);
        if (!idle) {
          localStorage.removeItem("vaptlens.lastUser");
          localStorage.removeItem("vaptlens.ws.current");
        }
      } catch (e) {}
      location.reload();
      return true;
    });
}

/* ================= Users (administrators) ================= */
