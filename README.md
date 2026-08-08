# vpn-ip-ban

Limit unique public client IPs per [Marzban](https://github.com/Gozargah/Marzban) / Xray user by watching the access log and (optionally) blocking extras with **Cloudflare zone IP Access Rules**.

Designed for VLESS + WebSocket + TLS behind Cloudflare (real client IP via Xray `trustedXForwardedFor`). Does **not** disable Marzban users and does **not** restart Xray.

## Status

| Component | State |
|-----------|--------|
| Observer (`observer.py`) | Implemented (dry-run report) |
| Enforcer (`enforcer.py`) | Implemented |
| Per-user limits (`limits.json`) | Implemented |
| Cloudflare IP Access Rules | Implemented (`ENFORCE=0\|1`) |

## Documentation

| Guide | Audience |
|-------|----------|
| [docs/DEPLOY.md](docs/DEPLOY.md) | Deploy |
| [docs/DISABLE.md](docs/DISABLE.md) | Emergency disable |

## Requirements

- Python 3.10+ (stdlib only)
- Marzban with Xray access logging enabled
- Proxied (orange-cloud) hostname on Cloudflare
- For enforce mode: API token with **Zone → Firewall Services → Edit** (and Zone Read)

### Enable access log (Marzban `xray_config.json`)

```json
"log": {
  "loglevel": "info",
  "access": "/var/lib/marzban/xray-access.log"
}
```

Example log line:

```text
from 203.0.113.10:0 accepted tcp:1.1.1.1:443 [VLESS WS TLS >> DIRECT] email: 4.alice
```

## Behavior

Detects **simultaneous account sharing** (multiple persistent IPs active at once), not “many unique IPs in a time window” (which false-triggers on mobile CGNAT churn).

- Tracks per-IP `first_seen` / `last_seen` / ticks seen inside historical `WINDOW_SECONDS` (cleanup only).
- **Active:** seen within `ACTIVE_WINDOW_SECONDS`.
- **Persistent:** seen across ≥ `PERSISTENCE_MIN_TICKS` and age ≥ `PERSISTENCE_SECONDS`.
- Enforcement count = **persistent + active** IPs (not all observed IPs).
- **High churn** (`new_ips` in `CHURN_WINDOW_SECONDS` ≥ threshold) with persistent-active ≤ limit → `decision=cgnat_churn`, **no blocks**.
- Sharing requires persistent-active > limit, overlap ≥ `PERSISTENCE_OVERLAP_SECONDS`, and grace ≥ `OVER_LIMIT_GRACE_SECONDS`.
- Only persistent extras are candidates; ephemeral CGNAT IPs are never blocked.
- Cloudflare caps: `MAX_CF_BLOCKS_PER_TICK`, `MAX_CF_BLOCKS_PER_USER_HOUR`; blocks expire after `BLOCK_TTL_SECONDS`.
- Limit from [`limits.json`](limits.json): `default`, `users`, `except_users`.
- `ENFORCE=0`: full decision logging, zero Cloudflare API calls.
- `limits.json` reloads every tick.

### `limits.json`

```json
{
  "default": 1,
  "users": {
    "alice": 3,
    "bob": 2
  },
  "except_users": ["admin"]
}
```

Usernames must match Marzban names exactly (case-sensitive).

## Install

Interactive (recommended):

```bash
sudo ./install.sh
```

Prompts for Xray access-log path (optional `xray_config.json` patch + Marzban restart), Cloudflare token/zone (optional verify), and `ENFORCE` (**defaults to `0`**). Re-runs update code and can refresh config keys without wiping `limits.json`.

```bash
sudo ./uninstall.sh
```

Manual:

```bash
sudo mkdir -p /opt/vpn-ip-ban
sudo cp -a common.py policy.py observer.py enforcer.py cloudflare_api.py \
  config.env.example limits.json.example /opt/vpn-ip-ban/
sudo cp config.env.example /opt/vpn-ip-ban/config.env
sudo cp limits.json.example /opt/vpn-ip-ban/limits.json
# edit config.env and limits.json
sudo chmod +x /opt/vpn-ip-ban/*.py

sudo cp systemd/vpn-enforcer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl disable --now vpn-observer.service 2>/dev/null || true
sudo systemctl enable --now vpn-enforcer.service
```

## Config (`config.env`)

| Variable | Default | Meaning |
|----------|---------|---------|
| `LIMIT` | `1` | Fallback default if `limits.json` missing |
| `LIMITS_PATH` | `limits.json` | Per-user limits file |
| `WINDOW_SECONDS` | `900` | Historical cleanup window (not the limit metric) |
| `ACTIVE_WINDOW_SECONDS` | `60` | IP counts as currently active |
| `PERSISTENCE_SECONDS` / `PERSISTENCE_MIN_TICKS` | `20` / `2` | Must persist before counting toward limit |
| `CHURN_WINDOW_SECONDS` / `HIGH_CHURN_IPS_PER_MINUTE` | `60` / `6` | Mobile churn detector |
| `CHURN_ESTABLISHED_SECONDS` | `600` | During high churn, only stable IPs this old (outside pools) count |
| `CHURN_POOL_MIN_IPS` | `8` | Distinct IPs in one `/16` → treat as CGNAT pool (excluded from sharing) |
| `PERSISTENCE_OVERLAP_SECONDS` | `60` | Concurrent overlap before sharing |
| `OVER_LIMIT_GRACE_SECONDS` | `90` | Time over limit before blocks |
| `MAX_CF_BLOCKS_PER_TICK` / `_USER_HOUR` | `2` / `5` | Cloudflare safety caps |
| `BLOCK_TTL_SECONDS` | `1800` | Auto-expire CF blocks |
| `LOG_PATH` | `/var/lib/marzban/xray-access.log` | Xray access log |
| `PRINT_INTERVAL` | `30` | Seconds between evaluations |
| `ENFORCE` | `0` | `0` dry-run, `1` call Cloudflare |
| `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ZONE_ID` | empty | Cloudflare credentials |
| `NOTES_PREFIX` | `vpn-ip-ban` | Only manage rules with these notes |
| `STATE_PATH` | `state.json` | Local map of blocked IP → rule id |

## Usage

```bash
journalctl -fu vpn-enforcer
```

Example dry-run lines:

```text
user=bob limit=1 observed_ips=57 recent_ips=12 persistent_ips=1 persistent_active=1 \
  new_ips_60s=11 churn=high decision=cgnat_churn enforce=0
user=alice limit=1 observed_ips=2 recent_ips=2 persistent_ips=2 persistent_active=2 \
  churn=low decision=concurrent_sharing over_limit_for=91s allow=[A] candidates=[B] enforce=0
```

Foreground:

```bash
cp config.env.example config.env
cp limits.json.example limits.json
python3 enforcer.py
```

## Layout

```text
vpn-ip-ban/
├── install.sh
├── uninstall.sh
├── common.py
├── policy.py
├── observer.py
├── enforcer.py
├── cloudflare_api.py
├── limits.json / limits.json.example
├── config.env.example
├── tests/
├── docs/
├── systemd/
├── LICENSE
└── README.md
```

## Notes

- Private / reserved IPs are ignored.
- Marzban email may look like `4.alice`; the numeric prefix is stripped.
- Existing WebSocket sessions may linger briefly after a CF block; new handshakes from that IP fail at the edge.
- Hostname must be Cloudflare-proxied for Access Rules to apply.

## Roadmap

1. Sync orphaned `vpn-ip-ban` rules from Cloudflare on startup.
