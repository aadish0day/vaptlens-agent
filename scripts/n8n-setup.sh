#!/bin/sh
# Sets up n8n for VAPTLens in the running Docker stack: creates the SMTP (Mailpit) and webhook
# header credentials, imports the workflows from docker/n8n/workflows with those credentials
# filled in, publishes them, restarts n8n and checks that every workflow is active and every
# webhook answers. Safe to re-run: credentials and workflows have fixed ids, so a second run
# updates them instead of adding copies. Any failed step stops the script with a non-zero exit.
# Usage: docker compose up -d && npm run n8n:setup
set -eu
cd "$(dirname "$0")/.."

fail() {
  echo "n8n setup FAILED: $*" >&2
  exit 1
}

# the environment wins over .env (the test passes it that way)
SECRET=${N8N_WEBHOOK_SECRET:-$(grep '^N8N_WEBHOOK_SECRET=' .env 2>/dev/null | cut -d= -f2- || true)}
[ -n "$SECRET" ] || fail "N8N_WEBHOOK_SECRET is missing in .env (generate one: openssl rand -hex 24)"
docker compose ps --status running --services | grep -qx n8n || fail "n8n is not running: docker compose up -d"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/wf"

# Credentials (the secret goes in through the environment, not argv, so `ps` doesn't show it; never echoed). n8n encrypts them on import.
VL_SETUP_SECRET="$SECRET" node -e '
const secret = process.env.VL_SETUP_SECRET;
process.stdout.write(JSON.stringify([
  { id: "vlWebhookHdrAuth1", name: "VAPTLens Webhook Header Auth", type: "httpHeaderAuth",
    data: { name: "X-VAPTLens-Webhook-Secret", value: secret } },
  { id: "vlSmtpMailpit0001", name: "VAPTLens SMTP", type: "smtp",
    data: { user: "", password: "", host: "mailpit", port: 1025, secure: false, disableStartTls: true } },
]));' > "$TMP/creds.json"

# Workflows with the REPLACE_WITH_ placeholders pointed at those credentials.
for f in docker/n8n/workflows/*.json; do
  sed -e 's/REPLACE_WITH_VAPTLENS_WEBHOOK_HEADER_AUTH_ID/vlWebhookHdrAuth1/g' \
      -e 's/REPLACE_WITH_VAPTLENS_API_HEADER_AUTH_ID/vlWebhookHdrAuth1/g' \
      -e 's/REPLACE_WITH_VAPTLENS_SMTP_ID/vlSmtpMailpit0001/g' "$f" > "$TMP/wf/$(basename "$f")"
done
if grep -l 'REPLACE_WITH_' "$TMP"/wf/*.json; then
  fail "unknown credential placeholder in the files above; add it to this script"
fi
# What to publish and check: every workflow with a trigger of its own (the error-alerts one only has an
# Error Trigger and runs without being published), and the production path of every webhook node.
node -e '
const fs = require("fs"), path = require("path"), dir = process.argv[1];
const wfs = fs.readdirSync(dir).map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")));
const own = wfs.filter((w) => w.nodes.some((n) => /trigger|webhook/i.test(n.type) && n.type !== "n8n-nodes-base.errorTrigger"));
fs.writeFileSync(path.join(dir, "..", "publish"), own.map((w) => w.id).join(" "));
fs.writeFileSync(path.join(dir, "..", "errorOnly"), wfs.filter((w) => !own.includes(w)).map((w) => w.id).join(" "));
fs.writeFileSync(path.join(dir, "..", "hooks"), wfs.flatMap((w) => w.nodes.filter((n) => n.type === "n8n-nodes-base.webhook").map((n) => n.parameters.path)).join(" "));' "$TMP/wf"
PUBLISH=$(cat "$TMP/publish")
ERROR_ONLY=$(cat "$TMP/errorOnly")
HOOKS=$(cat "$TMP/hooks")
[ -n "$PUBLISH" ] || fail "no workflow with a trigger in docker/n8n/workflows"

# n8n's own output goes to a file: a pipe would hide its exit status
quiet() { grep -v 'license SDK' "$1" || true; }

# A first start runs n8n's database migrations; importing during them fails with SQLITE_BUSY.
docker compose exec -T n8n sh -c 'i=0; until wget -qO /dev/null http://localhost:5678/healthz/readiness 2>/dev/null; do i=$((i+1)); [ $i -lt 90 ] || exit 1; sleep 2; done' || fail "n8n isn't ready after 3 minutes"
docker compose exec -T n8n rm -rf /tmp/vl-setup || fail "couldn't clear /tmp/vl-setup in the n8n container"
docker compose cp "$TMP" n8n:/tmp/vl-setup >/dev/null || fail "couldn't copy the workflows into the n8n container"
if ! docker compose exec -T n8n sh -c '
  set -e
  n8n import:credentials --input=/tmp/vl-setup/creds.json
  n8n import:workflow --separate --input=/tmp/vl-setup/wf
  for id in '"$PUBLISH"'; do n8n publish:workflow --id="$id"; done
  for id in '"$ERROR_ONLY"'; do n8n publish:workflow --id="$id" || echo "not published: $id (runs without it: error trigger only)"; done
  rm -rf /tmp/vl-setup' >"$TMP/import.log" 2>&1; then
  quiet "$TMP/import.log" >&2
  fail "importing or publishing the workflows (n8n output above)"
fi
quiet "$TMP/import.log"
docker compose restart n8n >/dev/null || fail "couldn't restart n8n"

# n8n is back when /healthz answers (60 s at most)
i=0
until docker compose exec -T n8n node -e 'fetch("http://localhost:5678/healthz").then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))' >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || fail "n8n didn't come back within 60 s after the restart (docker compose logs n8n)"
  sleep 2
done

# every workflow published above is active after the restart
docker compose exec -T n8n n8n list:workflow --active=true --onlyId >"$TMP/active.log" 2>&1 || { quiet "$TMP/active.log" >&2; fail "couldn't list the active workflows"; }
for id in $PUBLISH; do
  grep -qx "$id" "$TMP/active.log" || fail "workflow $id is not active after the restart (docker compose logs n8n)"
done

# and each production webhook is registered: n8n answers a GET on a POST webhook with "not registered for GET"
# (registered) and on a missing one with "is not registered" (not running)
if [ -n "$HOOKS" ]; then
  docker compose exec -T n8n node -e '
(async () => {
  let bad = [];
  for (const p of process.argv.slice(1)) {
    const r = await fetch("http://localhost:5678/webhook/" + p).catch(() => null);
    const t = r ? await r.text() : "";
    if (!r || (r.status === 404 && !/not registered for GET/i.test(t))) bad.push(p);
  }
  if (bad.length) { console.error("webhook not registered: " + bad.join(", ")); process.exit(1); }
})();' $HOOKS || fail "a production webhook isn't registered (see above)"
fi

echo "n8n ready: http://localhost:5678 (create the owner account there on first visit). Active: $PUBLISH"
