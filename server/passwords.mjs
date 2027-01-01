/* Password rules, shared by the server (enforced when a password is set) and the browser (shown while typing).
   Only new passwords are checked: existing ones keep working until their owner changes them. */
const COMMON = new Set(
  ("password letmein qwerty qwertyuiop asdfgh welcome admin administrator root iloveyou monkey dragon master changeme " +
    "sunshine football baseball superman batman trustno shadow princess secret login abc default vaptlens summer winter " +
    "spring autumn test guest hello").split(" "),
);
const LEET = { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t", "@": "a", $: "s" };

/* the password with runs of 3+ equal characters and of 4+ consecutive ones (abcd, 4321) cut to their first one */
function simplified(pw) {
  const c = [...pw.toLowerCase()];
  let out = "",
    i = 0;
  while (i < c.length) {
    let j = i + 1;
    const d = j < c.length ? c[j].codePointAt(0) - c[i].codePointAt(0) : 9;
    if (Math.abs(d) <= 1) while (j < c.length && c[j].codePointAt(0) - c[j - 1].codePointAt(0) === d) j++;
    out += c[i];
    i = j - i >= (d === 0 ? 3 : 4) ? j : i + 1;
  }
  return out;
}

export function passwordIssues(pw, username) {
  const out = [];
  if (typeof pw !== "string" || pw.length < 12) out.push("at least 12 characters");
  else {
    if (pw.length > 256) out.push("at most 256 characters");
    /* any script (B-19): cased letters need both cases; caseless scripts (CJK, Arabic…) count as mixed */
    if (!(/\p{Ll}/u.test(pw) && /\p{Lu}/u.test(pw)) && !/\p{Lo}/u.test(pw)) out.push("upper and lower case");
    if (!/\p{N}/u.test(pw) && !/[^\p{L}\p{N}]/u.test(pw)) out.push("a number or symbol");
    if (username && pw.toLowerCase().includes(String(username).toLowerCase())) out.push("to leave out the username");
    /* S6: passes the rules above but is easy to guess (aaaaaaaaaaA1, Abcdefgh1234, Welcome2026!) */
    const core = [...pw.toLowerCase().replace(/[\d\W_]+$/u, "")].map((ch) => LEET[ch] || ch).join("").replace(/[^\p{L}]/gu, "");
    if (/^(password|passw0rd|letmein|qwerty|12345)/i.test(pw) || COMMON.has(core))
      out.push("to be less common (it is a well-known password with a few changes)");
    else if (simplified(pw).length < 8) out.push("fewer repeats and runs (like aaaa or 1234)");
    else if (new Set(pw.toLowerCase()).size < 6) out.push("more different characters");
  }
  return out;
}

/* self-check: node server/passwords.mjs */
if (import.meta.url === "file://" + (globalThis.process?.argv?.[1] || "")) {
  const weak = ["aaaaaaaaaaA1", "Abcdefgh1234", "1234567890Ab", "Welcome2026!", "P@ssw0rd!2026", "Abc1Abc1Abc1", "Qwertyuiop1!", "Zzzzzzzzzzz9"];
  const ok = ["Tr0ub4dor&3x", "Perf-check-Passw0rd!x", "correct Horse 7 battery", "Vl-k3J_x9QpLmZ27a", "Lead-pass-2026!"];
  for (const w of weak) if (!passwordIssues(w).length) throw new Error("accepted " + w);
  for (const g of ok) if (passwordIssues(g).length) throw new Error("refused " + g + ": " + passwordIssues(g));
  console.log("passwords: ok");
}
