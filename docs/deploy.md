# Deploy VAPTLens

Target: online by the end of March 2027, on one AWS server running the project's Docker Compose.

**Decided (1 Jan 2027): AWS for the server, DuckDNS for a free address.** Neither needs a new card or a college email.

Commands marked **server** run on the server, **laptop** on your own machine. Replace `vaptlens.duckdns.org` with the name you pick.
Prices, free limits and AWS menu names change: check them on the day.

## 0. Before any server

- [ ] `npm run build` and `npm test` pass.
- [ ] Try backup and restore with your largest data (a failure at 12 lab reports was fixed: fix log, "LAG (stage 6)").
- [ ] The code is merged into `main` on GitHub.
- [ ] No lab data, `qa-report/`, gap notes or `.env` is in the repository (it is public).

Then practise on your laptop with a fresh clone, following sections 3 to 5 with `VL_HOSTNAME=localhost`.

## 1. AWS account and server

AWS renames menus now and then. If a label differs, use the console's search box.

### Protect the account and the credit

- [ ] Sign in at `console.aws.amazon.com`. Account menu (top right) → **Security credentials** → **Assign MFA device**, use an authenticator app.
- [ ] **Billing and Cost Management → Credits**: write down the amount and the expiry date. The credit must still be valid at your viva.
- [ ] Note whether the account is on the **Free plan** or a paid plan. On the Free plan AWS does not charge you, but the account closes
  when the credit or the plan's time runs out, so both must last past your viva.
- [ ] **Billing → Budgets → Create budget** → Monthly cost budget, $20, your email.
- [ ] Also in Budgets, turn off "include credits" in the advanced options if offered. Otherwise the alert stays silent while credit pays.
- [ ] Top right, choose the region **Asia Pacific (Mumbai) ap-south-1**. Stay in it for every step below.

### Create the server

**EC2 → Instances → Launch instances**, then:

| Setting | Choose |
|---|---|
| Name | `vaptlens` |
| Image (AMI) | Ubuntu Server 24.04 LTS, **64-bit (x86)** |
| Instance type | `t3a.medium` (2 vCPU, 4 GB). `t3a.large` (8 GB) for all your lab data |
| Key pair | Create new, type ED25519, `.pem`. It downloads once: keep it safe |
| Network | **Create security group**: SSH from **My IP**; add HTTP from anywhere and HTTPS from anywhere |
| Storage | 60 GB, gp3, **Encrypted: yes** |
| Advanced → Termination protection | Enable |
| Advanced → Credit specification | Standard (no surprise charges for CPU bursts) |

Then **Launch instance**.

### Fixed address

- [ ] **EC2 → Elastic IPs → Allocate**, then **Actions → Associate** → instance `vaptlens`. This is `SERVER_IP` below.

**Laptop:**

```sh
mv ~/Downloads/your-key.pem ~/.ssh/ && chmod 600 ~/.ssh/your-key.pem
ssh -i ~/.ssh/your-key.pem ubuntu@SERVER_IP
```

If SSH stops working from another network, your IP changed: **Security groups** → edit the SSH rule → **My IP**.

### Cost and stopping

About $25–35 a month for the 4 GB server, disk and public address, roughly double for 8 GB (check the
[AWS pricing calculator](https://calculator.aws)). **Instance state → Stop** pauses the server charge; the disk and the Elastic IP
are still billed. When finished for good: take a backup, **terminate** the instance (turn termination protection off first),
**release** the Elastic IP, and check that no volumes or snapshots are left.

## 2. Prepare the server

**Laptop:**

```sh
ssh -i ~/.ssh/your-key.pem ubuntu@SERVER_IP
```

**Server:**

```sh
sudo apt update && sudo apt upgrade -y
sudo apt install -y unattended-upgrades git
sudo dpkg-reconfigure -plow unattended-upgrades

# 4 GB swap: the image build and large uploads need headroom
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab

curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker ubuntu && exit      # sign in again after this
```

## 3. Address (DuckDNS)

- [ ] Sign in at [duckdns.org](https://www.duckdns.org) with your GitHub account.
- [ ] Add a subdomain, for example `vaptlens` (pick another if it is taken). Your address is `<name>.duckdns.org`.
- [ ] In its **current ip** box, type the Elastic IP and press **update ip**.

The page also shows a token. It can repoint your address, so keep it private. The Elastic IP does not change, so no update script is needed.

**Laptop:** wait until this prints your server's address.

```sh
getent hosts vaptlens.duckdns.org
```

## 4. Install and configure

**Server:**

```sh
git clone https://github.com/aadish0day/vaptlens-agent.git
cd vaptlens-agent
cp .env.example .env && chmod 600 .env
for n in POSTGRES_PASSWORD VL_DB_PASSWORD N8N_WEBHOOK_SECRET; do echo "$n: $(openssl rand -hex 24)"; done
echo "N8N_ENCRYPTION_KEY: $(openssl rand -hex 16)"
nano .env
```

Set these in `.env`, using the values just printed:

```ini
POSTGRES_PASSWORD=...
VL_DB_USER=vaptlens_app
VL_DB_PASSWORD=...
VL_HOSTNAME=vaptlens.duckdns.org
VL_TLS=you@example.com          # gets a free Let's Encrypt certificate
ALLOWED_HOSTS=localhost,127.0.0.1
BIND_ADDR=127.0.0.1             # only Caddy (443/80) is public
COOKIE_SECURE=1
N8N_WEBHOOK_SECRET=...
N8N_ENCRYPTION_KEY=...
DBCONSOLE_PASSWORD=...          # a long one of your own
TZ=Asia/Kolkata
```

Save a copy of these values in a password manager. Losing `N8N_ENCRYPTION_KEY` makes n8n's saved logins unreadable.

## 5. Start

**Server:**

```sh
docker compose --profile https up -d --build
docker compose ps                  # everything healthy
docker compose logs caddy | tail   # certificate obtained
```

**Straight away**, open `https://vaptlens.duckdns.org` and create the administrator. Until you do, anyone who visits can.

## 6. Private tools

DB Studio (5050), n8n (5678) and the test mailbox (8025) listen on the server only. Reach them through a tunnel.

**Server** (only if you want DB Studio):

```sh
docker compose --profile db up -d --build dbconsole
```

**Laptop**, then open `http://localhost:5050`, `:5678` or `:8025`:

```sh
ssh -i ~/.ssh/your-key.pem -L 5050:127.0.0.1:5050 -L 5678:127.0.0.1:5678 -L 8025:127.0.0.1:8025 ubuntu@SERVER_IP
```

## 7. Approval emails

**Server:**

```sh
sh scripts/n8n-setup.sh
```

The built-in mailbox only catches mail. To send real mail, open n8n through the tunnel and change the
**VAPTLens SMTP** credential to your mail provider's SMTP server. Running the setup script again puts the test mailbox back.
Check that the links in a test email open from outside the server before relying on them.

## 8. Backups

**Server**, once: make a signing secret and keep a copy in your password manager.

```sh
openssl rand -hex 32 > ~/.vl-backup-secret && chmod 600 ~/.vl-backup-secret
cat > ~/backup.sh <<'EOF'
#!/bin/sh
set -e
cd /home/ubuntu/vaptlens-agent
mkdir -p /home/ubuntu/dumps && chmod 700 /home/ubuntu/dumps
# the app's own signed backup
docker compose exec -T -e BACKUP_SECRET="$(cat /home/ubuntu/.vl-backup-secret)" sync node scripts/backup.mjs backup
# a full database dump as well
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip > /home/ubuntu/dumps/db-$(date +%F).sql.gz
find /home/ubuntu/dumps -name 'db-*.sql.gz' -mtime +14 -delete
EOF
chmod 700 ~/backup.sh && ~/backup.sh
(crontab -l 2>/dev/null; echo '30 2 * * * /home/ubuntu/backup.sh >> /home/ubuntu/backup.log 2>&1') | crontab -
```

**Laptop**, weekly: copy them off the server. They contain password hashes, so keep them private.

```sh
scp -i ~/.ssh/your-key.pem 'ubuntu@SERVER_IP:dumps/*' ~/vaptlens-backups/
```

- [ ] Restore one dump into a throwaway Postgres on your laptop and check the data is there.

## 9. Check before showing anyone

- [ ] `https://` works with no warning, and `http://` redirects to it.
- [ ] From outside, ports 5050, 5678, 8025 and 5432 do not answer.
- [ ] Sign in from a phone on mobile data.
- [ ] One demo account per role (Administrator, Remediation Lead, Security Auditor).
- [ ] Upload sample reports only. **Never put your real scan results on a public server.**
- [ ] Triage, approve, export a report, restart the server, check the data is still there.

## 10. Update and go back

**Server:**

```sh
cd ~/vaptlens-agent
~/backup.sh
git rev-parse --short HEAD        # write this down
git pull
docker compose --profile https up -d --build
```

To go back: `git checkout <that commit>`, rebuild, and restore the backup taken before the update. A newer version can
save data that an older one cannot read, so going back without the restore is not safe.

## 11. Problems

| Symptom | What to do |
|---|---|
| No certificate | The domain must point to the server and ports 80 and 443 must be open. `docker compose logs caddy` |
| Error 421 in the browser | The name typed is not `VL_HOSTNAME` |
| Administrator locked out | `docker compose exec sync node server.mjs reset-password <username>` |
| Build stops, "killed" | Out of memory: check swap with `free -h` |
| Disk full | `docker system prune` removes unused images; never delete volumes |

## Review week

Freeze changes, take a backup, and keep the laptop copy ready in case the network or the server fails.

## If the AWS credit runs out

Oracle Cloud's Always Free server can run the same steps (ARM processor, not yet tried with this app). It asks for a credit card, or a
debit card that works like one; it refuses PIN-only, virtual and prepaid cards. Check its current free limits first.
