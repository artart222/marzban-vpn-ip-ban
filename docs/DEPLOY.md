# Deploy guide (general)

How to install **vpn-ip-ban** on a Linux server with Marzban + Xray behind Cloudflare.

## What you get

- Reads Xray access logs
- Counts unique public client IPs per Marzban username
- Optional Cloudflare IP Access Rules to block extras (no Xray restart, no Marzban user disable)
- Per-user limits via `limits.json`

## Prerequisites

1. Marzban running with Xray
2. VPN hostname **proxied** (orange cloud) on Cloudflare
3. Xray `trustedXForwardedFor` includes Cloudflare ranges (so logs show real client IPs)
4. Python 3.10+
5. Root (or sudo) on the server
6. For enforce mode: Cloudflare API token with:
   - Zone → Zone → Read
   - Zone → Firewall Services → Edit

## 1. Enable Xray access logging

`install.sh` can patch this for you (with backup + optional Marzban restart). Manual path:

In Marzban’s `xray_config.json` (often `/var/lib/marzban/xray_config.json`):

```json
"log": {
  "loglevel": "info",
  "access": "/var/lib/marzban/xray-access.log"
}
```

Restart Xray core / Marzban so new lines appear in the access log:

```bash
tail -f /var/lib/marzban/xray-access.log
```

Expected shape:

```text
from <CLIENT_IP>:0 accepted ... email: <id>.<username>
```

## 2. Install

### Option A — Interactive installer (recommended)

From a git clone:

```bash
sudo ./install.sh
```

The script will:

1. Copy app files to `/opt/vpn-ip-ban` (override via prompt / `INSTALL_DIR`)
2. Ask for `xray_config.json` path and whether to set `log.access` (with backup)
3. Optionally restart Marzban (docker compose or `marzban.service`)
4. Prompt for Cloudflare API token + zone ID (optional verify against the zone API)
5. Prompt for `ENFORCE` (**default `0`**; refuses `1` without token/zone)
6. Install and start `vpn-enforcer.service` (disables `vpn-observer` if present)

```bash
sudo ./uninstall.sh   # stop unit; optional CF rule cleanup + remove /opt
```

### Option B — Manual

```bash
sudo mkdir -p /opt/vpn-ip-ban
cd /opt/vpn-ip-ban

# from a git clone of this repo:
sudo cp -a common.py policy.py observer.py enforcer.py cloudflare_api.py \
  config.env.example limits.json.example \
  /opt/vpn-ip-ban/

sudo cp config.env.example /opt/vpn-ip-ban/config.env
sudo cp limits.json.example /opt/vpn-ip-ban/limits.json
sudo chmod +x /opt/vpn-ip-ban/*.py
```

## 3. Configure

If you used `install.sh`, most of this is already prompted. Otherwise edit `/opt/vpn-ip-ban/config.env`:

| Variable | Notes |
|----------|--------|
| `LOG_PATH` | Must match Xray access log path |
| `ENFORCE` | Start with `0` (dry-run) |
| `CLOUDFLARE_API_TOKEN` | Required only when `ENFORCE=1` |
| `CLOUDFLARE_ZONE_ID` | Zone of the proxied VPN domain |
| `LIMIT` | Fallback default if `limits.json` missing |
| `LIMITS_PATH` | Usually `limits.json` |
| `WINDOW_SECONDS` | Historical cleanup window (default `900`) |
| `ACTIVE_WINDOW_SECONDS` | Concurrent “active” window (default `60`) |
| `OVER_LIMIT_GRACE_SECONDS` | Time over persistent-active limit before block (default `90`) |
| `MAX_CF_BLOCKS_PER_TICK` | Hard cap on new CF rules per tick (default `2`) |
| `BLOCK_TTL_SECONDS` | Auto-expire CF blocks (default `1800`) |
| `NOTES_PREFIX` | Default `vpn-ip-ban` — only these CF rules are managed |

Edit `/opt/vpn-ip-ban/limits.json`:

```json
{
  "default": 1,
  "users": {
    "SomeUser": 3
  },
  "except_users": []
}
```

Usernames must match Marzban exactly (case-sensitive). File reloads every tick.

## 4. systemd

`install.sh` already installs and starts the unit. Manual path:

```bash
sudo cp systemd/vpn-enforcer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vpn-enforcer.service
sudo journalctl -fu vpn-enforcer
```

Confirm dry-run lines like:

```text
user=alice limit=1 observed_ips=2 persistent_active=2 churn=low decision=concurrent_sharing enforce=0
user=bob limit=1 observed_ips=57 persistent_active=1 churn=high decision=cgnat_churn enforce=0
```

Optional: do **not** run `vpn-observer` at the same time (duplicate log readers).

## 5. Turn on Cloudflare enforce

1. Fill `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE_ID`
2. Set `ENFORCE=1`
3. `sudo systemctl restart vpn-enforcer`
4. In Cloudflare → Security → WAF → Tools / IP Access Rules, confirm rules with notes `vpn-ip-ban user=...`
5. Test: second IP on one account should fail at the edge; other users stay up

## 6. Day-to-day

```bash
# live decisions
journalctl -fu vpn-enforcer

# change limits (no restart needed)
sudo nano /opt/vpn-ip-ban/limits.json

# change env (restart needed)
sudo nano /opt/vpn-ip-ban/config.env
sudo systemctl restart vpn-enforcer
```

## Security notes

- Never commit `config.env` (tokens)
- Prefer zone-scoped API token (one zone only)
- Keep `ENFORCE=0` until dry-run looks correct

## Related

- [Emergency disable (general)](DISABLE.md)
