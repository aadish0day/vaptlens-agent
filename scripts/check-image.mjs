/* Every file the API image loads by a literal path is in it: from the sync stage's entry points (server.mjs, scripts/backup.mjs), each
   relative import (static, dynamic, new URL(…, import.meta.url)) must resolve to a file the Dockerfile's sync stage
   copies, at the path it copies it to. The image once lacked screens/fold/zip/csv.mjs (loaded with import()), so the
   server-mode screens and exports answered 500 ERR_MODULE_NOT_FOUND only in the built image. Run: node scripts/check-image.mjs */
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { posix } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const df = readFileSync(root + "Dockerfile", "utf8").split("\n");
const start = df.findIndex((l) => /^FROM\s+\S+\s+AS\s+sync\b/i.test(l));
if (start < 0) throw new Error("Dockerfile has no sync stage");
let end = df.findIndex((l, i) => i > start && /^FROM\s/i.test(l));
if (end < 0) end = df.length;
let workdir = "/";
const image = new Set(), /* image path → repo path (or null when it comes from another stage) */ from = new Map(), toImage = new Map();
const walk = (p) => (statSync(root + p).isDirectory() ? readdirSync(root + p).flatMap((f) => walk(posix.join(p, f))) : [p]);
for (const line of df.slice(start + 1, end)) {
  const w = /^WORKDIR\s+(\S+)/i.exec(line);
  if (w) workdir = posix.resolve(workdir, w[1]);
  if (!/^COPY\s/i.test(line)) continue;
  const toks = line.trim().split(/\s+/).slice(1);
  const other = toks.some((t) => /^--from=/.test(t));
  const args = toks.filter((t) => !t.startsWith("--"));
  const last = args.pop(),
    dest = posix.resolve(workdir, last),
    destDir = args.length > 1 || /\/$/.test(last);
  for (const src of args) {
    if (other) {
      image.add(posix.join(dest, posix.basename(src)));
      continue;
    }
    if (!existsSync(root + src)) throw new Error("Dockerfile copies " + src + ", which isn't in the repository");
    const isDir = statSync(root + src).isDirectory();
    for (const f of walk(src)) {
      const ip = isDir ? posix.join(dest, posix.relative(src, f)) : destDir ? posix.join(dest, posix.basename(f)) : dest;
      image.add(ip);
      from.set(ip, f);
      toImage.set(f, ip);
    }
  }
}
/* import specifiers; new URL("./x", import.meta.url); resolve/join(__dirname, "x") (intel.mjs's bundled feeds). A path
   built any other way (a variable, a template string) isn't seen: keep file paths literal */
const SPEC = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)["'](\.{1,2}\/[^"']+)["']|new URL\(\s*["'](\.{1,2}\/[^"']+)["']\s*,\s*import\.meta\.url|\b(?:resolve|join)\(\s*__dirname\s*,\s*["']([^"']+)["']/g;
const missing = [];
const seen = new Set();
const queue = ["server/server.mjs", "scripts/backup.mjs"].filter((f) => toImage.has(f) || missing.push(f + " (entry point) is not copied"));
while (queue.length) {
  const f = queue.shift();
  if (seen.has(f)) continue;
  seen.add(f);
  const ip = toImage.get(f);
  const src = readFileSync(root + f, "utf8").replace(/\/\*[\s\S]*?\*\/|(^|[^:"'])\/\/.*$/gm, "$1");
  /* new URL targets with the same file name in one file are alternatives (backup.mjs looks for server.mjs where the
     image puts it and where the repository has it): one of them is enough */
  const urls = new Map();
  for (const m of src.matchAll(SPEC)) {
    const spec = m[1] || m[2] || "./" + m[3],
      target = posix.join(posix.dirname(ip), spec),
      ok = image.has(target);
    if (m[2]) {
      const k = posix.basename(spec);
      const u = urls.get(k) || { ok: false, specs: [] };
      u.ok = u.ok || ok;
      u.specs.push(spec);
      urls.set(k, u);
    } else if (!ok) missing.push(f + " imports " + spec + " → " + target + ", not in the image");
    if (ok && from.get(target) && /\.m?js$/.test(target)) queue.push(from.get(target));
  }
  for (const [, u] of urls) if (!u.ok) missing.push(f + " opens " + u.specs.join(" or ") + ", not in the image");
}
if (missing.length) {
  console.error("The API image (Dockerfile, sync stage) is missing files the server loads:\n  " + [...new Set(missing)].join("\n  "));
  process.exit(1);
}
console.log("image check: " + seen.size + " server files, every relative import is in the image");
