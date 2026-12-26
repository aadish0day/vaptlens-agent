import { api } from "@/lib/store";

/* ---------- VAPTLens accounts ----------
   Accounts, passwords and sessions live on the server (server/server.mjs). The browser only holds an HttpOnly
   session cookie it can't read; roles are enforced by the API on every request. */

export var ROLE_NAMES = [
  "Administrator",
  "Remediation Lead",
  "Security Auditor",
];

export var ROLE_HELP = {
  Administrator: "Everything, including users, policy and deleting workspaces",
  "Remediation Lead":
    "Triage, assign, raise tickets, upload scans; requests risk exceptions (an administrator approves)",
  "Security Auditor": "Read-only; can export reports",
};

/* same rules the server enforces (server/server.mjs passwordIssues) — shown live while typing */
export function passwordIssues(pw, username) {
  var out = [];
  if (pw.length < 12) out.push("at least 12 characters");
  if (pw.length > 256) out.push("at most 256 characters"); /* the server's limit (BUG-P03-03) */
  if (!(/\p{Ll}/u.test(pw) && /\p{Lu}/u.test(pw)) && !/\p{Lo}/u.test(pw))
    out.push("upper and lower case"); /* any script (B-19) */
  if (!/\p{N}/u.test(pw) && !/[^\p{L}\p{N}]/u.test(pw))
    out.push("a number or symbol");
  if (username && pw.toLowerCase().indexOf(String(username).toLowerCase()) >= 0)
    out.push("to leave out the username");
  if (/^(password|passw0rd|letmein|qwerty|12345)/i.test(pw))
    out.push("to be less common (it starts like a well-known password)");
  return out;
}

export function passwordScore(pw) {
  var s = 0;
  if (pw.length >= 12) s++;
  if (pw.length >= 16) s++;
  if ((/\p{Ll}/u.test(pw) && /\p{Lu}/u.test(pw)) || /\p{Lo}/u.test(pw)) s++;
  if (/\p{N}/u.test(pw)) s++;
  if (/[^\p{L}\p{N}]/u.test(pw)) s++;
  return Math.min(4, s);
}

export type User = { id: string; username: string; name: string; role: string };
export type ManagedUser = User & {
  disabled: boolean;
  mustChange: boolean;
  locked: boolean;
  createdAt: string;
  createdBy?: string;
  lastLogin?: string;
  tempPassword?: string;
};

export var AUTH = {
  user: null as User | null,
  /* everyone who can be @mentioned or assigned (active accounts) */
  directory: [] as User[],
  idleMinutes: 15,

  /* { setupNeeded } | { user, mustChange, idleMinutes } | { signedOut } */
  state: function () {
    return api("/api/auth/state").then(function (r) {
      if (r.user) {
        AUTH.user = r.user;
        AUTH.idleMinutes = r.idleMinutes || 15;
      }
      return r;
    });
  },
  setup: function (o: { username: string; name: string; password: string }) {
    return api("/api/auth/setup", { method: "POST", body: o }).then(
      function (r) {
        AUTH.user = r.user;
        return r;
      },
    );
  },
  login: function (username: string, password: string) {
    return api("/api/auth/login", {
      method: "POST",
      body: { username: username, password: password },
    }).then(function (r) {
      AUTH.user = r.user;
      /* the server's limit, not the 15-minute default, from the first minute (BUG-P03-09) */
      if (r.idleMinutes) AUTH.idleMinutes = r.idleMinutes;
      return r;
    });
  },
  /* resolves true once the server session is gone (401 = it already was), false if the server couldn't be told */
  logout: function () {
    return api("/api/auth/logout", { method: "POST", body: {} }).then(
      function () {
        AUTH.user = null;
        return true;
      },
      function (e) {
        if (e && e.status === 401) {
          AUTH.user = null;
          return true;
        }
        return false;
      },
    );
  },
  changePassword: function (current: string, next: string) {
    return api("/api/auth/password", {
      method: "POST",
      body: { current: current, next: next },
    });
  },
  loadDirectory: function () {
    return api("/api/users/directory").then(function (list) {
      AUTH.directory = list || [];
      return AUTH.directory;
    });
  },

  /* administrators */
  users: function (): Promise<ManagedUser[]> {
    return api("/api/users");
  },
  addUser: function (o: {
    username: string;
    name: string;
    role: string;
    password: string;
    mustChange?: boolean;
  }) {
    return api("/api/users", { method: "POST", body: o });
  },
  updateUser: function (
    id: string,
    patch: {
      name?: string;
      role?: string;
      disabled?: boolean;
      resetPassword?: boolean;
      unlock?: boolean;
    },
  ): Promise<ManagedUser> {
    return api("/api/users/" + encodeURIComponent(id), {
      method: "PATCH",
      body: patch,
    });
  },
  removeUser: function (id: string) {
    return api("/api/users/" + encodeURIComponent(id), { method: "DELETE" });
  },
  setIdle: function (m: number) {
    return api("/api/settings", {
      method: "PUT",
      body: { idleMinutes: m },
    }).then(function (r) {
      AUTH.idleMinutes = r.idleMinutes;
      return r;
    });
  },
};
