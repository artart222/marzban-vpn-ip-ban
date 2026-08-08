# Emergency disable (general)

How to stop **vpn-ip-ban** quickly if blocks are wrong, users are locked out, or Cloudflare rules pile up.

Work top-down: stop creating new blocks first, then clear existing blocks.

## Level 0 — Dry-run only (softest)

Stops new Cloudflare API calls; process still runs and logs.

```bash
sudo sed -i 's/^ENFORCE=.*/ENFORCE=0/' /opt/vpn-ip-ban/config.env
sudo systemctl restart vpn-enforcer
```

Or edit `config.env` by hand and restart.

Check:

```bash
journalctl -u vpn-enforcer -n 20 --no-pager
# should show enforce=0
```

## Level 1 — Stop the service

No more decisions, no new rules.

```bash
sudo systemctl disable --now vpn-enforcer
```

Confirm:

```bash
systemctl is-active vpn-enforcer   # inactive
```

VPN (Xray/Marzban) keeps running; only the limiter stops.

## Level 2 — Remove Cloudflare blocks created by this tool

Rules are tagged with notes starting with `NOTES_PREFIX` (default `vpn-ip-ban`).

### Option A — Cloudflare dashboard

1. Cloudflare → domain → **Security** → **WAF** → **Tools** (IP Access Rules)  
   or Security → WAF → IP Access Rules (UI varies)
2. Filter / search notes containing `vpn-ip-ban`
3. Delete those rules

### Option B — API (example)

List zone rules, delete those whose `notes` start with `vpn-ip-ban`:

```bash
export CF_TOKEN="..."
export ZONE_ID="..."

curl -s -H "Authorization: Bearer $CF_TOKEN" \
  "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/firewall/access_rules/rules?per_page=100" \
  | python3 -c '
import json,sys,os,urllib.request
data=json.load(sys.stdin)
token=os.environ["CF_TOKEN"]; zone=os.environ["ZONE_ID"]
for r in data.get("result") or []:
    notes=(r.get("notes") or "")
    if not notes.startswith("vpn-ip-ban"):
        continue
    rid=r["id"]; ip=r.get("configuration",{}).get("value")
    print("deleting", ip, rid)
    req=urllib.request.Request(
      f"https://api.cloudflare.com/client/v4/zones/{zone}/firewall/access_rules/rules/{rid}",
      method="DELETE",
      headers={"Authorization": f"Bearer {token}"},
    )
    urllib.request.urlopen(req)
'
```

### Option C — Clear local state

After deleting CF rules (or if state is stale):

```bash
sudo rm -f /opt/vpn-ip-ban/state.json
```

Prevents the enforcer from thinking old `rule_id`s still exist.

## Level 3 — Raise limits temporarily

If the service must stay up but nobody should be blocked:

```json
{
  "default": 100,
  "users": {},
  "except_users": []
}
```

Or put everyone in `except_users`. With `ENFORCE=0` this is unnecessary for safety.

## Level 4 — Uninstall

```bash
sudo ./uninstall.sh
```

Or manually:

```bash
sudo systemctl disable --now vpn-enforcer
sudo rm -f /etc/systemd/system/vpn-enforcer.service
sudo systemctl daemon-reload
# optional: remove install
# sudo rm -rf /opt/vpn-ip-ban
```

Clear remaining `vpn-ip-ban` IP Access Rules in Cloudflare (Level 2), or answer yes when `uninstall.sh` offers API cleanup.
## What this tool does *not* change

- It does **not** disable Marzban users
- It does **not** modify Xray routing by itself
- Stopping it does **not** require restarting Marzban for VPN to work

If users still cannot connect after clearing CF rules, check Cloudflare firewall/WAF elsewhere and Marzban user status separately.

## Related

- [Deploy guide (general)](DEPLOY.md)
