#!/usr/bin/env bash
# Uninstall vpn-ip-ban service (optional: remove files / Cloudflare rules).
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/vpn-ip-ban}"
UNIT_DST="/etc/systemd/system/vpn-enforcer.service"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
warn() { echo "warning: $*" >&2; }

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "run as root (sudo ./uninstall.sh)"
  fi
}

yes_no() {
  local q="$1"
  local def="${2:-N}"
  local hint ans
  if [[ "$def" == "Y" || "$def" == "y" ]]; then
    hint="Y/n"
  else
    hint="y/N"
  fi
  read -r -p "$q [$hint]: " ans || true
  ans="${ans:-$def}"
  case "$ans" in
    Y|y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

get_env_key() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  python3 - "$file" "$key" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
key = sys.argv[2]
for raw in path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    k, v = line.split("=", 1)
    if k.strip() == key:
        print(v.strip().strip('"').strip("'"))
        break
PY
}

clear_cloudflare_rules() {
  local token="$1" zone="$2" prefix="$3"
  [[ -n "$token" && -n "$zone" ]] || die "token/zone required to clear rules"
  prefix="${prefix:-vpn-ip-ban}"
  info "Deleting Cloudflare IP Access Rules with notes starting with '${prefix}'…"
  python3 - "$token" "$zone" "$prefix" <<'PY'
import json, sys, urllib.error, urllib.parse, urllib.request

token, zone, prefix = sys.argv[1], sys.argv[2], sys.argv[3]
base = f"https://api.cloudflare.com/client/v4/zones/{zone}/firewall/access_rules/rules"
headers = {
    "Authorization": f"Bearer {token}",
    "Content-Type": "application/json",
}

def request(method, url):
    req = urllib.request.Request(url, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw) if raw else {}

deleted = 0
page = 1
while True:
    qs = urllib.parse.urlencode({"page": page, "per_page": 100})
    payload = request("GET", f"{base}?{qs}")
    batch = payload.get("result") or []
    if not batch:
        break
    for rule in batch:
        notes = rule.get("notes") or ""
        if not notes.startswith(prefix):
            continue
        rid = rule["id"]
        ip = (rule.get("configuration") or {}).get("value")
        request("DELETE", f"{base}/{rid}")
        print(f"deleted {ip} {rid}")
        deleted += 1
    info = payload.get("result_info") or {}
    total_pages = int(info.get("total_pages") or page)
    if page >= total_pages:
        break
    page += 1
print(f"removed {deleted} rule(s)")
PY
}

main() {
  need_root

  echo "vpn-ip-ban uninstaller"
  echo

  if [[ -f "$UNIT_DST" ]] || systemctl list-unit-files 2>/dev/null | grep -q '^vpn-enforcer\.service'; then
    info "Stopping vpn-enforcer"
    systemctl disable --now vpn-enforcer.service 2>/dev/null || true
    rm -f "$UNIT_DST"
    systemctl daemon-reload
    info "Removed systemd unit"
  else
    info "vpn-enforcer.service not installed"
  fi

  systemctl disable --now vpn-observer.service 2>/dev/null || true

  local cfg="${INSTALL_DIR}/config.env"
  if [[ -f "$cfg" ]] && yes_no "Delete Cloudflare rules tagged by this tool?" "N"; then
    local token zone prefix
    token="$(get_env_key "$cfg" "CLOUDFLARE_API_TOKEN")"
    zone="$(get_env_key "$cfg" "CLOUDFLARE_ZONE_ID")"
    prefix="$(get_env_key "$cfg" "NOTES_PREFIX")"
    prefix="${prefix:-vpn-ip-ban}"
    if [[ -z "$token" || -z "$zone" ]]; then
      warn "Missing token/zone in ${cfg}; skip CF cleanup or delete rules in the dashboard"
    else
      clear_cloudflare_rules "$token" "$zone" "$prefix"
      rm -f "${INSTALL_DIR}/state.json" "${INSTALL_DIR}/state.json.tmp"
    fi
  fi

  if [[ -d "$INSTALL_DIR" ]]; then
    if yes_no "Remove install directory ${INSTALL_DIR}?" "N"; then
      rm -rf "$INSTALL_DIR"
      info "Removed ${INSTALL_DIR}"
    else
      info "Left ${INSTALL_DIR} in place (config/state preserved)"
    fi
  fi

  echo
  info "Done"
  echo "Note: Marzban xray_config.json access logging was not reverted."
  echo "VPN keeps running; only the limiter was removed."
}

main "$@"
