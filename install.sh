#!/usr/bin/env bash
# Interactive installer for vpn-ip-ban (Marzban + Cloudflare IP Access Rules).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${INSTALL_DIR:-/opt/vpn-ip-ban}"
DEFAULT_XRAY_CONFIG="/var/lib/marzban/xray_config.json"
DEFAULT_LOG_PATH="/var/lib/marzban/xray-access.log"
DEFAULT_MARZBAN_DIR="/opt/marzban"
UNIT_SRC="${REPO_DIR}/systemd/vpn-enforcer.service"
UNIT_DST="/etc/systemd/system/vpn-enforcer.service"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
warn() { echo "warning: $*" >&2; }

need_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "run as root (sudo ./install.sh)"
  fi
}

need_python() {
  command -v python3 >/dev/null 2>&1 || die "python3 not found"
  python3 - <<'PY' || die "python 3.10+ required"
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY
}

prompt() {
  # prompt "Question" "default" -> writes answer to REPLY-like via echo
  local q="$1"
  local d="${2-}"
  local ans
  if [[ -n "$d" ]]; then
    read -r -p "$q [$d]: " ans || true
    echo "${ans:-$d}"
  else
    read -r -p "$q: " ans || true
    echo "$ans"
  fi
}

prompt_secret() {
  local q="$1"
  local d="${2-}"
  local ans
  if [[ -n "$d" ]]; then
    read -r -s -p "$q [stored/default hidden]: " ans || true
    echo >&2
    if [[ -z "$ans" ]]; then
      echo "$d"
    else
      echo "$ans"
    fi
  else
    read -r -s -p "$q (empty to skip): " ans || true
    echo >&2
    echo "$ans"
  fi
}

yes_no() {
  # yes_no "Question" "Y"|"N" -> exit 0 for yes
  local q="$1"
  local def="${2:-Y}"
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

set_env_key() {
  local file="$1" key="$2" value="$3"
  python3 - "$file" "$key" "$value" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
key, value = sys.argv[2], sys.argv[3]
lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
out = []
found = False
for line in lines:
    raw = line.strip()
    if raw.startswith("#") or "=" not in raw:
        out.append(line)
        continue
    k = raw.split("=", 1)[0].strip()
    if k == key:
        out.append(f"{key}={value}")
        found = True
    else:
        out.append(line)
if not found:
    if out and out[-1].strip():
        out.append("")
    out.append(f"{key}={value}")
path.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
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

copy_app_files() {
  info "Installing files to ${INSTALL_DIR}"
  mkdir -p "$INSTALL_DIR"
  local f
  for f in common.py policy.py observer.py enforcer.py cloudflare_api.py \
           config.env.example limits.json.example; do
    [[ -f "${REPO_DIR}/${f}" ]] || die "missing ${REPO_DIR}/${f}"
    cp -a "${REPO_DIR}/${f}" "${INSTALL_DIR}/"
  done
  chmod +x "${INSTALL_DIR}"/*.py
}

ensure_limits() {
  if [[ ! -f "${INSTALL_DIR}/limits.json" ]]; then
    cp -a "${INSTALL_DIR}/limits.json.example" "${INSTALL_DIR}/limits.json"
    info "Created ${INSTALL_DIR}/limits.json from example"
  else
    info "Keeping existing ${INSTALL_DIR}/limits.json"
  fi
}

patch_xray_config() {
  local cfg_path="$1"
  local log_path="$2"
  [[ -f "$cfg_path" ]] || die "xray config not found: ${cfg_path}"

  local backup="${cfg_path}.bak.vpn-ip-ban.$(date +%Y%m%d%H%M%S)"
  cp -a "$cfg_path" "$backup"
  info "Backed up xray config to ${backup}"

  python3 - "$cfg_path" "$log_path" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
log_path = sys.argv[2]
data = json.loads(path.read_text(encoding="utf-8"))
if not isinstance(data, dict):
    raise SystemExit("xray_config.json root must be an object")
log = data.get("log")
if not isinstance(log, dict):
    log = {}
log.setdefault("loglevel", "info")
log["access"] = log_path
data["log"] = log
path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"set log.access={log_path}")
PY
}

restart_marzban() {
  local dir="$1"
  if [[ ! -d "$dir" ]]; then
    warn "Marzban dir not found (${dir}); restart Xray/Marzban yourself"
    return 1
  fi
  if [[ -f "${dir}/docker-compose.yml" ]] || [[ -f "${dir}/compose.yml" ]]; then
    if command -v docker >/dev/null 2>&1; then
      info "Restarting Marzban via docker compose in ${dir}"
      if docker compose version >/dev/null 2>&1; then
        (cd "$dir" && docker compose restart)
      elif command -v docker-compose >/dev/null 2>&1; then
        (cd "$dir" && docker-compose restart)
      else
        warn "docker compose not available; restart Marzban manually"
        return 1
      fi
      return 0
    fi
  fi
  if systemctl list-unit-files 2>/dev/null | grep -q '^marzban\.service'; then
    info "Restarting marzban.service"
    systemctl restart marzban
    return 0
  fi
  warn "Could not auto-restart Marzban; restart it so access logging applies"
  return 1
}

verify_cloudflare() {
  local token="$1" zone="$2"
  [[ -n "$token" && -n "$zone" ]] || return 1
  info "Verifying Cloudflare token/zone…"
  python3 - "$token" "$zone" <<'PY'
import json, sys, urllib.error, urllib.request
token, zone = sys.argv[1], sys.argv[2]
url = f"https://api.cloudflare.com/client/v4/zones/{zone}"
req = urllib.request.Request(
    url,
    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    method="GET",
)
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))
except urllib.error.HTTPError as e:
    body = e.read().decode("utf-8", "replace")[:300]
    print(f"Cloudflare check failed: HTTP {e.code}: {body}", file=sys.stderr)
    raise SystemExit(1)
except Exception as e:
    print(f"Cloudflare check failed: {e}", file=sys.stderr)
    raise SystemExit(1)
if not payload.get("success"):
    print(f"Cloudflare check failed: {payload.get('errors')}", file=sys.stderr)
    raise SystemExit(1)
name = (payload.get("result") or {}).get("name") or zone
print(f"OK — zone {name} ({zone})")
PY
}

install_systemd() {
  [[ -f "$UNIT_SRC" ]] || die "missing ${UNIT_SRC}"
  # Rewrite WorkingDirectory / ExecStart / EnvironmentFile if INSTALL_DIR != default
  if [[ "$INSTALL_DIR" == "/opt/vpn-ip-ban" ]]; then
    cp -a "$UNIT_SRC" "$UNIT_DST"
  else
    sed -e "s|/opt/vpn-ip-ban|${INSTALL_DIR}|g" "$UNIT_SRC" >"$UNIT_DST"
  fi
  systemctl daemon-reload
  systemctl disable --now vpn-observer.service 2>/dev/null || true
  systemctl enable --now vpn-enforcer.service
  info "vpn-enforcer.service enabled and started"
}

write_config() {
  local log_path="$1" token="$2" zone="$3" enforce="$4"
  local cfg="${INSTALL_DIR}/config.env"
  if [[ ! -f "$cfg" ]]; then
    cp -a "${INSTALL_DIR}/config.env.example" "$cfg"
    info "Created ${cfg} from example"
  else
    info "Updating keys in existing ${cfg}"
  fi
  set_env_key "$cfg" "LOG_PATH" "$log_path"
  set_env_key "$cfg" "CLOUDFLARE_API_TOKEN" "$token"
  set_env_key "$cfg" "CLOUDFLARE_ZONE_ID" "$zone"
  set_env_key "$cfg" "ENFORCE" "$enforce"
  chmod 600 "$cfg"
}

main() {
  need_root
  need_python

  echo "vpn-ip-ban installer"
  echo "Repo:    ${REPO_DIR}"
  echo

  INSTALL_DIR="$(prompt "Install directory" "$INSTALL_DIR")"
  [[ -n "$INSTALL_DIR" ]] || die "install directory required"

  copy_app_files
  ensure_limits

  echo
  info "Xray access log setup"
  local xray_cfg log_path
  xray_cfg="$(prompt "Path to Marzban xray_config.json" "$DEFAULT_XRAY_CONFIG")"
  log_path="$(prompt "Access log path (LOG_PATH)" "$DEFAULT_LOG_PATH")"

  local do_patch=0
  if [[ -f "$xray_cfg" ]]; then
    local current
    current="$(python3 - "$xray_cfg" <<'PY' 2>/dev/null || true
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
data = json.loads(p.read_text(encoding="utf-8"))
log = data.get("log") if isinstance(data, dict) else None
if isinstance(log, dict) and log.get("access"):
    print(log["access"])
PY
)"
    if [[ -n "$current" ]]; then
      info "Current log.access in config: ${current}"
    else
      info "No log.access set in ${xray_cfg}"
    fi
    if yes_no "Patch xray_config.json to set log.access=${log_path}?" "Y"; then
      do_patch=1
    fi
  else
    warn "xray_config.json not found at ${xray_cfg}"
    if yes_no "Continue without patching Xray config?" "Y"; then
      :
    else
      die "aborted"
    fi
  fi

  if [[ "$do_patch" -eq 1 ]]; then
    patch_xray_config "$xray_cfg" "$log_path"
    local marzban_dir
    marzban_dir="$(prompt "Marzban compose directory (for restart)" "$DEFAULT_MARZBAN_DIR")"
    if yes_no "Restart Marzban/Xray now so logging takes effect?" "Y"; then
      restart_marzban "$marzban_dir" || true
    else
      warn "Restart Marzban later or access log may stay empty"
    fi
  fi

  if [[ -f "$log_path" ]]; then
    info "Access log exists: ${log_path}"
  else
    warn "Access log not found yet: ${log_path}"
    warn "After Xray restart with log.access set, new lines should appear there"
  fi

  echo
  info "Cloudflare setup (optional; leave empty for dry-run)"
  local existing_token existing_zone
  existing_token="$(get_env_key "${INSTALL_DIR}/config.env" "CLOUDFLARE_API_TOKEN" || true)"
  existing_zone="$(get_env_key "${INSTALL_DIR}/config.env" "CLOUDFLARE_ZONE_ID" || true)"

  local token zone
  if [[ -n "$existing_token" ]]; then
    token="$(prompt_secret "CLOUDFLARE_API_TOKEN (Enter keeps existing)" "$existing_token")"
  else
    token="$(prompt_secret "CLOUDFLARE_API_TOKEN")"
  fi
  zone="$(prompt "CLOUDFLARE_ZONE_ID" "${existing_zone}")"

  if [[ -n "$token" && -n "$zone" ]]; then
    if yes_no "Verify Cloudflare token against this zone now?" "Y"; then
      if ! verify_cloudflare "$token" "$zone"; then
        warn "Verification failed"
        if ! yes_no "Continue anyway?" "N"; then
          die "aborted"
        fi
      fi
    fi
  elif [[ -n "$token" || -n "$zone" ]]; then
    warn "Token and zone ID are both needed for ENFORCE=1; continuing with what you entered"
  fi

  echo
  info "Enforce mode (default stays dry-run)"
  local enforce="0"
  local enforce_ans
  enforce_ans="$(prompt "Set ENFORCE (0=dry-run, 1=block via Cloudflare)" "0")"
  case "$enforce_ans" in
    1)
      if [[ -z "$token" || -z "$zone" ]]; then
        warn "ENFORCE=1 requires CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID — forcing ENFORCE=0"
        enforce="0"
      else
        enforce="1"
      fi
      ;;
    0|"")
      enforce="0"
      ;;
    *)
      warn "Unrecognized ENFORCE value '${enforce_ans}'; using 0"
      enforce="0"
      ;;
  esac

  write_config "$log_path" "$token" "$zone" "$enforce"

  echo
  install_systemd

  echo
  info "Done"
  echo "  Install:  ${INSTALL_DIR}"
  echo "  Config:   ${INSTALL_DIR}/config.env  (ENFORCE=${enforce})"
  echo "  Limits:   ${INSTALL_DIR}/limits.json"
  echo "  Log path: ${log_path}"
  echo
  echo "Watch:  journalctl -fu vpn-enforcer"
  if [[ "$enforce" == "0" ]]; then
    echo "Tip:   keep ENFORCE=0 until dry-run lines look right, then re-run installer or edit config.env"
  fi
}

main "$@"
