#!/bin/sh
# Sets up n8n for VAPTLens in the running Docker stack: creates the SMTP (Mailpit) and webhook
# header credentials, imports the workflows from docker/n8n/workflows with those credentials
# filled in, publishes them and restarts n8n. Safe to re-run: credentials and workflows have
# fixed ids, so a second run updates them instead of adding copies.
# Usage: docker compose up -d && npm run n8n:setup
set -eu
cd "$(dirname "$0")/.."

SECRET=$(grep '^N8N_WEBHOOK_SECRET=' .env 2>/dev/null | cut -d= -f2- || true)
if [ -z "$SECRET" ]; then
  echo "N8N_WEBHOOK_SECRET is missing in .env (generate one: openssl rand -hex 24)" >&2
  exit 1
fi
docker compose ps --status running --services | grep -qx n8n || { echo "n8n is not running: docker compose up -d" >&2; exit 1; }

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
  echo "Unknown credential placeholder in the files above; add it to this script." >&2
  exit 1
fi
IDS=$(node -e '
const fs = require("fs"), path = require("path"), dir = process.argv[1];
console.log(fs.readdirSync(dir).map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")).id).join(" "));' "$TMP/wf")

docker compose exec -T n8n rm -rf /tmp/vl-setup
docker compose cp "$TMP" n8n:/tmp/vl-setup >/dev/null
docker compose exec -T n8n sh -c '
  set -e
  n8n import:credentials --input=/tmp/vl-setup/creds.json
  n8n import:workflow --separate --input=/tmp/vl-setup/wf
  # The error-alerts workflow only has an Error Trigger: it runs without being published.
  for id in '"$IDS"'; do n8n publish:workflow --id="$id" || echo "not published: $id (fine for vlErrorAlerts001)"; done
  rm -rf /tmp/vl-setup' 2>&1 | grep -v 'license SDK'
docker compose restart n8n >/dev/null
echo "n8n ready: http://localhost:5678 (create the owner account there on first visit)"
