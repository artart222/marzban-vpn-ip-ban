#!/usr/bin/env python3
"""VPN IP enforcer: block concurrent extra client IPs via Cloudflare Access Rules."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Set

from cloudflare_api import CloudflareClient, CloudflareError
from common import (
    apply_log_line,
    follow_log,
    limit_for,
    load_config,
    load_limits,
    prune,
)
from policy import (
    CONCURRENT_SHARING,
    IpRecord,
    apply_block_safety_caps,
    evaluate_user,
    format_decision_log,
    mark_tick_observations,
    parse_blocked_at_ts,
    policy_from_config,
)


def load_state(path: Path) -> dict:
    if not path.is_file():
        return {"blocked": {}, "block_events": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"blocked": {}, "block_events": []}
    if not isinstance(data, dict):
        return {"blocked": {}, "block_events": []}
    if not isinstance(data.get("blocked"), dict):
        data["blocked"] = {}
    if not isinstance(data.get("block_events"), list):
        data["block_events"] = []
    return data


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def _user_block_times_from_state(state: dict, now: float) -> Dict[str, List[float]]:
    hour_ago = now - 3600.0
    out: Dict[str, List[float]] = {}
    for ev in state.get("block_events") or []:
        if not isinstance(ev, dict):
            continue
        user = str(ev.get("user") or "")
        try:
            ts = float(ev.get("ts") or 0)
        except (TypeError, ValueError):
            continue
        if not user or ts < hour_ago:
            continue
        out.setdefault(user, []).append(ts)
    return out


def _record_block_event(state: dict, user: str, ip: str, now: float) -> None:
    events = state.setdefault("block_events", [])
    events.append({"user": user, "ip": ip, "ts": now})
    # Keep last 24h only
    cutoff = now - 86400.0
    state["block_events"] = [
        e for e in events if isinstance(e, dict) and float(e.get("ts") or 0) >= cutoff
    ]


def run_tick(
    *,
    store: Dict[str, Dict[str, IpRecord]],
    limits: dict,
    now: float,
    cfg_policy,
    enforce: bool,
    cf: Optional[CloudflareClient],
    notes_prefix: str,
    state: dict,
    state_path: Path,
    over_limit_since: Dict[str, float],
) -> Dict[str, float]:
    """One evaluation tick. Returns updated over_limit_since map."""
    mark_tick_observations(store)
    prune(store, now, cfg_policy.window_seconds)

    blocked: dict = state.setdefault("blocked", {})
    enforce_i = int(enforce)

    print(
        f"--- {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))} "
        f"enforce={enforce_i} default_limit={limits['default']} ---",
        flush=True,
    )

    if not store:
        print("no active users in window", flush=True)

    decisions = []
    new_over: Dict[str, float] = {}
    desired_blocks: Dict[str, str] = {}  # ip -> user
    currently_allowed: Dict[str, Set[str]] = {}

    for user in sorted(store.keys()):
        records = store[user]
        user_limit = limit_for(user, limits)
        prev = over_limit_since.get(user)
        decision, ols = evaluate_user(
            user, records, user_limit, now, cfg_policy, prev
        )
        decisions.append(decision)
        if ols is not None:
            new_over[user] = ols
        currently_allowed[user] = set(decision.allowed)
        print(format_decision_log(decision, enforce_i), flush=True)

        if decision.decision == CONCURRENT_SHARING:
            for ip in decision.candidates:
                # Hard rule: never block ephemeral — candidates are persistent_active only
                desired_blocks[ip] = user

    # Expire TTL blocks
    for ip in list(blocked.keys()):
        meta = blocked.get(ip) or {}
        blocked_ts = parse_blocked_at_ts(meta, fallback=0.0)
        if blocked_ts and (now - blocked_ts) >= cfg_policy.block_ttl_seconds:
            user = meta.get("user", "?")
            rule_id = meta.get("rule_id")
            reason = "block_ttl_expired"
            if enforce and cf and rule_id:
                try:
                    cf.unblock_rule(str(rule_id))
                    print(
                        f"user={user} unblocked={ip} rule_id={rule_id} reason={reason}",
                        flush=True,
                    )
                except CloudflareError as e:
                    print(
                        f"user={user} unblock_failed={ip} rule_id={rule_id} err={e}",
                        flush=True,
                    )
                    continue
            else:
                print(
                    f"user={user} would_unblock={ip} rule_id={rule_id} reason={reason}",
                    flush=True,
                )
            del blocked[ip]
            save_state(state_path, state)

    # Unblock IPs no longer desired (and not re-selected this tick)
    for ip in list(blocked.keys()):
        if ip in desired_blocks:
            continue
        meta = blocked.get(ip) or {}
        user = meta.get("user", "?")
        rule_id = meta.get("rule_id")
        reason = "left_policy_or_under_limit"
        if enforce and cf and rule_id:
            try:
                cf.unblock_rule(str(rule_id))
                print(
                    f"user={user} unblocked={ip} rule_id={rule_id} reason={reason}",
                    flush=True,
                )
                del blocked[ip]
                save_state(state_path, state)
            except CloudflareError as e:
                print(
                    f"user={user} unblock_failed={ip} rule_id={rule_id} err={e}",
                    flush=True,
                )
        else:
            print(
                f"user={user} would_unblock={ip} rule_id={rule_id} reason={reason}",
                flush=True,
            )
            if ip in blocked:
                del blocked[ip]
                save_state(state_path, state)

    # Recompute allowed immediately before block actions (stale-candidate protection)
    fresh_allowed: Dict[str, Set[str]] = {}
    for user in sorted(store.keys()):
        user_limit = limit_for(user, limits)
        decision, _ = evaluate_user(
            user, store[user], user_limit, now, cfg_policy, new_over.get(user)
        )
        fresh_allowed[user] = set(decision.allowed)

    # Filter already blocked and apply safety caps
    pending = [
        (ip, user)
        for ip, user in desired_blocks.items()
        if ip not in blocked and ip not in fresh_allowed.get(user, set())
    ]

    user_block_times = _user_block_times_from_state(state, now)
    approved, suppressions = apply_block_safety_caps(
        pending,
        now=now,
        cfg=cfg_policy,
        blocks_this_tick=0,
        user_block_times=user_block_times,
        currently_allowed=fresh_allowed,
    )
    for s in suppressions:
        print(format_decision_log(s, enforce_i), flush=True)

    for ip, user in approved:
        # Final stale check
        if ip in fresh_allowed.get(user, set()):
            print(
                f"user={user} skip_block={ip} reason=now_allowed",
                flush=True,
            )
            continue
        notes = f"{notes_prefix} user={user}"
        if enforce and cf:
            try:
                rule_id = cf.block_ip(ip, notes)
                blocked[ip] = {
                    "rule_id": rule_id,
                    "user": user,
                    "blocked_at": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)
                    ),
                    "blocked_at_ts": now,
                    "notes": notes,
                }
                _record_block_event(state, user, ip, now)
                save_state(state_path, state)
                print(f"user={user} blocked={ip} rule_id={rule_id}", flush=True)
            except CloudflareError as e:
                print(f"user={user} block_failed={ip} err={e}", flush=True)
        else:
            print(f"user={user} would_block={ip} notes={notes}", flush=True)

    return new_over


def main() -> int:
    base = Path(__file__).resolve().parent
    cfg = load_config(base / "config.env")
    policy = policy_from_config(cfg)
    fallback_limit = int(cfg["LIMIT"])
    interval = policy.print_interval
    enforce = int(cfg["ENFORCE"]) == 1
    notes_prefix = str(cfg["NOTES_PREFIX"]).strip() or "vpn-ip-ban"
    log_path = Path(str(cfg["LOG_PATH"]))
    state_path = Path(str(cfg["STATE_PATH"]))
    if not state_path.is_absolute():
        state_path = base / state_path
    limits_path = Path(str(cfg["LIMITS_PATH"]))
    if not limits_path.is_absolute():
        limits_path = base / limits_path

    token = str(cfg["CLOUDFLARE_API_TOKEN"]).strip()
    zone_id = str(cfg["CLOUDFLARE_ZONE_ID"]).strip()
    cf: CloudflareClient | None = None
    if enforce:
        if not token or not zone_id:
            print(
                "ENFORCE=1 but CLOUDFLARE_API_TOKEN or CLOUDFLARE_ZONE_ID missing; "
                "refusing to start",
                flush=True,
            )
            return 1
        cf = CloudflareClient(token, zone_id)

    state = load_state(state_path)
    over_limit_since: Dict[str, float] = {}
    store: Dict[str, Dict[str, IpRecord]] = {}
    next_tick = time.time() + interval

    print(
        f"vpn-enforcer starting log={log_path} limits={limits_path} "
        f"fallback_limit={fallback_limit} window={policy.window_seconds}s "
        f"active={policy.active_window_seconds}s "
        f"persist={policy.persistence_seconds}s/{policy.persistence_min_ticks}ticks "
        f"overlap={policy.persistence_overlap_seconds}s "
        f"grace={policy.over_limit_grace_seconds}s "
        f"interval={interval}s enforce={int(enforce)} "
        f"cf_cap_tick={policy.max_cf_blocks_per_tick} "
        f"cf_cap_user_hour={policy.max_cf_blocks_per_user_hour} "
        f"block_ttl={policy.block_ttl_seconds}s state={state_path}",
        flush=True,
    )

    for line in follow_log(log_path):
        now = time.time()
        apply_log_line(store, line, now)

        if now < next_tick:
            continue

        limits = load_limits(limits_path, fallback_default=fallback_limit)
        over_limit_since = run_tick(
            store=store,
            limits=limits,
            now=now,
            cfg_policy=policy,
            enforce=enforce,
            cf=cf,
            notes_prefix=notes_prefix,
            state=state,
            state_path=state_path,
            over_limit_since=over_limit_since,
        )
        sys.stdout.flush()
        next_tick = now + interval

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("vpn-enforcer stopped", flush=True)
        raise SystemExit(0)
