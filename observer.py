#!/usr/bin/env python3
"""Read-only VPN IP observer: report client IPs per user (no disable)."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Dict

from common import (
    apply_log_line,
    follow_log,
    limit_for,
    load_config,
    load_limits,
    prune,
)
from policy import (
    IpRecord,
    format_decision_log,
    mark_tick_observations,
    policy_from_config,
    evaluate_user,
)


def main() -> int:
    base = Path(__file__).resolve().parent
    cfg = load_config(base / "config.env")
    policy = policy_from_config(cfg)
    fallback_limit = int(cfg["LIMIT"])
    window = policy.window_seconds
    interval = policy.print_interval
    log_path = Path(str(cfg["LOG_PATH"]))
    limits_path = Path(str(cfg["LIMITS_PATH"]))
    if not limits_path.is_absolute():
        limits_path = base / limits_path

    store: Dict[str, Dict[str, IpRecord]] = {}
    next_print = time.time() + interval
    over_limit_since: Dict[str, float] = {}

    print(
        f"vpn-observer starting log={log_path} limits={limits_path} "
        f"fallback_limit={fallback_limit} window={window}s interval={interval}s",
        flush=True,
    )

    for line in follow_log(log_path):
        now = time.time()
        apply_log_line(store, line, now)

        if now >= next_print:
            mark_tick_observations(store)
            prune(store, now, window)
            limits = load_limits(limits_path, fallback_default=fallback_limit)
            print(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')} ---", flush=True)
            if not store:
                print("no active users in window", flush=True)
            new_over: Dict[str, float] = {}
            for user in sorted(store.keys()):
                user_limit = limit_for(user, limits)
                decision, ols = evaluate_user(
                    user,
                    store[user],
                    user_limit,
                    now,
                    policy,
                    over_limit_since.get(user),
                )
                if ols is not None:
                    new_over[user] = ols
                print(format_decision_log(decision, 0), flush=True)
            over_limit_since = new_over
            next_print = now + interval

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("vpn-observer stopped", flush=True)
        raise SystemExit(0)
