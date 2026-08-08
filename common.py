#!/usr/bin/env python3
"""Shared helpers for vpn-ip-ban observer and enforcer."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Set

from policy import IpRecord, observe_ip, prune_store

LINE_RE = re.compile(
    r"from\s+(?P<ip>[0-9a-fA-F:.]+):\d+\s+accepted.*?email:\s*(?P<email>\S+)"
)

DEFAULT_CONFIG: Dict[str, Any] = {
    "LIMIT": 1,
    "WINDOW_SECONDS": 900,
    "ACTIVE_WINDOW_SECONDS": 60,
    "PERSISTENCE_SECONDS": 20,
    "PERSISTENCE_MIN_TICKS": 2,
    "STABLE_SECONDS": 60,
    "STABLE_MIN_TICKS": 3,
    "CHURN_WINDOW_SECONDS": 60,
    "HIGH_CHURN_IPS_PER_MINUTE": 6,
    "CHURN_ESTABLISHED_SECONDS": 600,
    "CHURN_POOL_MIN_IPS": 8,
    "PERSISTENCE_OVERLAP_SECONDS": 60,
    "OVER_LIMIT_GRACE_SECONDS": 90,
    "MAX_CF_BLOCKS_PER_TICK": 2,
    "MAX_CF_BLOCKS_PER_USER_HOUR": 5,
    "BLOCK_TTL_SECONDS": 1800,
    "LOG_PATH": "/var/lib/marzban/xray-access.log",
    "PRINT_INTERVAL": 30,
    "ENFORCE": 0,
    "CLOUDFLARE_API_TOKEN": "",
    "CLOUDFLARE_ZONE_ID": "",
    # Legacy: kept for older config.env files; prefer OVER_LIMIT_GRACE_SECONDS
    "GRACE_CHECKS": 2,
    "NOTES_PREFIX": "vpn-ip-ban",
    "STATE_PATH": "state.json",
    "LIMITS_PATH": "limits.json",
}

INT_KEYS = {
    "LIMIT",
    "WINDOW_SECONDS",
    "ACTIVE_WINDOW_SECONDS",
    "PERSISTENCE_SECONDS",
    "PERSISTENCE_MIN_TICKS",
    "STABLE_SECONDS",
    "STABLE_MIN_TICKS",
    "CHURN_WINDOW_SECONDS",
    "HIGH_CHURN_IPS_PER_MINUTE",
    "CHURN_ESTABLISHED_SECONDS",
    "CHURN_POOL_MIN_IPS",
    "PERSISTENCE_OVERLAP_SECONDS",
    "OVER_LIMIT_GRACE_SECONDS",
    "MAX_CF_BLOCKS_PER_TICK",
    "MAX_CF_BLOCKS_PER_USER_HOUR",
    "BLOCK_TTL_SECONDS",
    "PRINT_INTERVAL",
    "ENFORCE",
    "GRACE_CHECKS",
}


def load_config(path: Path) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if not path.is_file():
        return cfg
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key not in cfg:
            continue
        if key in INT_KEYS:
            cfg[key] = int(val) if val else 0
        else:
            cfg[key] = val
    return cfg


def load_limits(path: Path, fallback_default: int = 1) -> dict:
    """Load per-user limits. Reloaded each tick so edits apply without restart.

    Format:
      {"default": 1, "users": {"alice": 3}, "except_users": ["admin"]}
    """
    limits: dict[str, Any] = {
        "default": max(1, int(fallback_default)),
        "users": {},
        "except_users": [],
    }
    if not path.is_file():
        return limits
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return limits
    if not isinstance(data, dict):
        return limits
    if "default" in data:
        try:
            limits["default"] = max(1, int(data["default"]))
        except (TypeError, ValueError):
            pass
    users = data.get("users") or {}
    if isinstance(users, dict):
        cleaned: dict[str, int] = {}
        for name, val in users.items():
            try:
                cleaned[str(name)] = max(1, int(val))
            except (TypeError, ValueError):
                continue
        limits["users"] = cleaned
    except_users = data.get("except_users") or []
    if isinstance(except_users, list):
        limits["except_users"] = [str(u) for u in except_users]
    return limits


def limit_for(user: str, limits: dict) -> int | None:
    """Return max concurrent persistent IPs for user, or None if unlimited."""
    except_set: Set[str] = set(limits.get("except_users") or [])
    if user in except_set:
        return None
    users = limits.get("users") or {}
    if user in users:
        return int(users[user])
    return int(limits.get("default", 1))


def pick_allowed_ips(ips: Dict[str, float] | Dict[str, IpRecord], n: int) -> List[str]:
    """Keep the N most recently seen IPs (supports legacy float map or IpRecord)."""
    if n <= 0:
        return []
    items: List[tuple[str, float]] = []
    for ip, val in ips.items():
        if isinstance(val, IpRecord):
            items.append((ip, val.last_seen))
        else:
            items.append((ip, float(val)))
    items.sort(key=lambda item: item[1], reverse=True)
    return [ip for ip, _ in items[:n]]


def parse_username(email: str) -> str | None:
    # Marzban access log: "4.alice" or plain "alice"
    if "." in email:
        prefix, rest = email.split(".", 1)
        if prefix.isdigit() and rest:
            return rest
    return email or None


def is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def prune(store: dict, now: float, window: int) -> None:
    """Prune IPs whose last_seen is outside the historical window."""
    prune_store(store, now, window)


def follow_log(path: Path):
    """Yield new lines; wait if file missing; reopen on truncate/replace."""
    inode = None
    fh = None
    while True:
        if not path.is_file():
            if fh is not None:
                fh.close()
                fh = None
                inode = None
            time.sleep(1)
            continue
        try:
            st = path.stat()
        except OSError:
            time.sleep(1)
            continue
        if fh is None or inode != st.st_ino:
            if fh is not None:
                fh.close()
            fh = path.open("r", encoding="utf-8", errors="replace")
            inode = st.st_ino
            fh.seek(0, os.SEEK_END)
        line = fh.readline()
        if line:
            yield line
            continue
        try:
            st2 = path.stat()
            if st2.st_ino != inode or st2.st_size < fh.tell():
                fh.close()
                fh = None
                inode = None
                continue
        except OSError:
            fh.close()
            fh = None
            inode = None
            continue
        time.sleep(0.25)


def apply_log_line(store: dict, line: str, now: float) -> None:
    m = LINE_RE.search(line)
    if not m:
        return
    ip = m.group("ip")
    user = parse_username(m.group("email"))
    if user and is_public_ip(ip):
        observe_ip(store, user, ip, now)
