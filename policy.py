#!/usr/bin/env python3
"""Concurrent-sharing policy for vpn-ip-ban (stdlib only)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


# Decision states
WITHIN_LIMIT = "within_limit"
CGNAT_CHURN = "cgnat_churn"
INSUFFICIENT_OVERLAP = "insufficient_overlap"
OVER_LIMIT_GRACE = "over_limit_grace"
CONCURRENT_SHARING = "concurrent_sharing"
ENFORCEMENT_SUPPRESSED = "enforcement_suppressed"
UNLIMITED = "unlimited"


@dataclass
class IpRecord:
    first_seen: float
    last_seen: float
    ticks_seen: int = 0
    seen_this_interval: bool = False


@dataclass
class PolicyConfig:
    window_seconds: int = 900
    active_window_seconds: int = 60
    persistence_seconds: int = 20
    persistence_min_ticks: int = 2
    stable_seconds: int = 60
    stable_min_ticks: int = 3
    churn_window_seconds: int = 60
    high_churn_ips_per_minute: int = 6
    # During high churn, only stable IPs this old (first_seen) outside churn pools count.
    churn_established_seconds: int = 600
    # Unique IPs in one IPv4 /16 (or IPv6 /48) to treat that block as a CGNAT/churn pool.
    churn_pool_min_ips: int = 8
    persistence_overlap_seconds: int = 60
    over_limit_grace_seconds: int = 90
    max_cf_blocks_per_tick: int = 2
    max_cf_blocks_per_user_hour: int = 5
    block_ttl_seconds: int = 1800
    print_interval: int = 30


@dataclass
class UserDecision:
    user: str
    limit: Optional[int]
    decision: str
    reason: str = ""
    observed_ips: int = 0
    recent_ips: int = 0
    persistent_ips: int = 0
    persistent_active_ips: int = 0
    stable_ips: int = 0
    new_ips_60s: int = 0
    churn: str = "low"
    over_limit_for: float = 0.0
    allowed: List[str] = field(default_factory=list)
    candidates: List[str] = field(default_factory=list)
    prefix24_summary: str = ""


def policy_from_config(cfg: dict) -> PolicyConfig:
    """Build PolicyConfig from load_config() dict."""

    def _int(key: str, default: int) -> int:
        raw = cfg.get(key, default)
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    print_interval = max(1, _int("PRINT_INTERVAL", 30))
    # Prefer OVER_LIMIT_GRACE_SECONDS; legacy GRACE_CHECKS * PRINT_INTERVAL as fallback
    # only when OVER_LIMIT_GRACE_SECONDS is absent from the merged config defaults path.
    over_grace = max(0, _int("OVER_LIMIT_GRACE_SECONDS", 90))
    if cfg.get("_use_legacy_grace"):
        over_grace = max(0, _int("GRACE_CHECKS", 2) * print_interval)

    return PolicyConfig(
        window_seconds=max(1, _int("WINDOW_SECONDS", 900)),
        active_window_seconds=max(1, _int("ACTIVE_WINDOW_SECONDS", 60)),
        persistence_seconds=max(0, _int("PERSISTENCE_SECONDS", 20)),
        persistence_min_ticks=max(1, _int("PERSISTENCE_MIN_TICKS", 2)),
        stable_seconds=max(0, _int("STABLE_SECONDS", 60)),
        stable_min_ticks=max(1, _int("STABLE_MIN_TICKS", 3)),
        churn_window_seconds=max(1, _int("CHURN_WINDOW_SECONDS", 60)),
        high_churn_ips_per_minute=max(1, _int("HIGH_CHURN_IPS_PER_MINUTE", 6)),
        churn_established_seconds=max(0, _int("CHURN_ESTABLISHED_SECONDS", 600)),
        churn_pool_min_ips=max(2, _int("CHURN_POOL_MIN_IPS", 8)),
        persistence_overlap_seconds=max(0, _int("PERSISTENCE_OVERLAP_SECONDS", 60)),
        over_limit_grace_seconds=over_grace,
        max_cf_blocks_per_tick=max(0, _int("MAX_CF_BLOCKS_PER_TICK", 2)),
        max_cf_blocks_per_user_hour=max(0, _int("MAX_CF_BLOCKS_PER_USER_HOUR", 5)),
        block_ttl_seconds=max(1, _int("BLOCK_TTL_SECONDS", 1800)),
        print_interval=print_interval,
    )


def observe_ip(store: Dict[str, Dict[str, IpRecord]], user: str, ip: str, now: float) -> None:
    user_map = store.setdefault(user, {})
    rec = user_map.get(ip)
    if rec is None:
        user_map[ip] = IpRecord(first_seen=now, last_seen=now, ticks_seen=0, seen_this_interval=True)
    else:
        rec.last_seen = now
        rec.seen_this_interval = True


def mark_tick_observations(store: Dict[str, Dict[str, IpRecord]]) -> None:
    """Increment ticks_seen once per evaluation interval for IPs observed since last tick."""
    for user_map in store.values():
        for rec in user_map.values():
            if rec.seen_this_interval:
                rec.ticks_seen += 1
                rec.seen_this_interval = False


def prune_store(store: Dict[str, Dict[str, IpRecord]], now: float, window_seconds: int) -> None:
    cutoff = now - window_seconds
    empty_users: List[str] = []
    for user, user_map in store.items():
        expired = [ip for ip, rec in user_map.items() if rec.last_seen < cutoff]
        for ip in expired:
            del user_map[ip]
        if not user_map:
            empty_users.append(user)
    for user in empty_users:
        del store[user]


def is_active(rec: IpRecord, now: float, active_window: int) -> bool:
    return (now - rec.last_seen) <= active_window


def is_persistent(rec: IpRecord, now: float, cfg: PolicyConfig) -> bool:
    return (
        rec.ticks_seen >= cfg.persistence_min_ticks
        and (now - rec.first_seen) >= cfg.persistence_seconds
    )


def is_stable(rec: IpRecord, now: float, cfg: PolicyConfig) -> bool:
    return (
        is_active(rec, now, cfg.active_window_seconds)
        and rec.ticks_seen >= cfg.stable_min_ticks
        and (now - rec.first_seen) >= cfg.stable_seconds
    )


def prefix24_counts(ips: Iterable[str]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            key = str(net)
        else:
            net = ipaddress.ip_network(f"{ip}/64", strict=False)
            key = str(net)
        counts[key] = counts.get(key, 0) + 1
    return counts


def coarse_pool_prefix(ip: str) -> Optional[str]:
    """IPv4 /16 or IPv6 /48 — used to detect CGNAT/carrier pools (not as a device id)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{ip}/16", strict=False))
    return str(ipaddress.ip_network(f"{ip}/48", strict=False))


def detect_churn_pools(ips: Iterable[str], min_ips: int) -> set:
    """Return coarse prefixes that contain enough distinct IPs to look like a pool."""
    counts: Dict[str, int] = {}
    for ip in ips:
        key = coarse_pool_prefix(ip)
        if not key:
            continue
        counts[key] = counts.get(key, 0) + 1
    return {net for net, n in counts.items() if n >= min_ips}


def in_churn_pool(ip: str, pools: set) -> bool:
    key = coarse_pool_prefix(ip)
    return key is not None and key in pools


def format_prefix24_summary(ips: Iterable[str], limit: int = 5) -> str:
    counts = prefix24_counts(ips)
    if not counts:
        return ""
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return ",".join(f"{net}:{n}" for net, n in ranked)


def choose_most_recent(
    records: Dict[str, IpRecord], ips: Sequence[str], n: int
) -> List[str]:
    if n <= 0:
        return []
    ranked = sorted(ips, key=lambda ip: records[ip].last_seen, reverse=True)
    return ranked[:n]


def evaluate_user(
    user: str,
    records: Dict[str, IpRecord],
    user_limit: Optional[int],
    now: float,
    cfg: PolicyConfig,
    over_limit_since: Optional[float],
) -> Tuple[UserDecision, Optional[float]]:
    """Evaluate one user. Returns (decision, new_over_limit_since)."""
    observed = list(records.keys())
    recent = [ip for ip, rec in records.items() if is_active(rec, now, cfg.active_window_seconds)]
    persistent = [ip for ip, rec in records.items() if is_persistent(rec, now, cfg)]
    persistent_active = [
        ip for ip in persistent if is_active(records[ip], now, cfg.active_window_seconds)
    ]
    stable = [ip for ip, rec in records.items() if is_stable(rec, now, cfg)]
    new_ips = [
        ip
        for ip, rec in records.items()
        if (now - rec.first_seen) <= cfg.churn_window_seconds
    ]
    new_count = len(new_ips)
    # Scale threshold to churn window (default 60s => per-minute)
    threshold = max(
        1,
        int(
            round(
                cfg.high_churn_ips_per_minute
                * (cfg.churn_window_seconds / 60.0)
            )
        ),
    )
    churn_high = new_count >= threshold
    churn_label = "high" if churn_high else "low"
    p24 = format_prefix24_summary(observed)

    # Dominant CGNAT/carrier pools (many distinct IPs in one /16) — never treat as devices
    pools = detect_churn_pools(observed, cfg.churn_pool_min_ips) | detect_churn_pools(
        recent, cfg.churn_pool_min_ips
    )
    pool_noise = bool(pools)

    # Long-lived stable paths outside churn pools
    established = [
        ip
        for ip in stable
        if (now - records[ip].first_seen) >= cfg.churn_established_seconds
        and not in_churn_pool(ip, pools)
    ]
    non_pool_persistent_active = [
        ip for ip in persistent_active if not in_churn_pool(ip, pools)
    ]

    base = UserDecision(
        user=user,
        limit=user_limit,
        decision=WITHIN_LIMIT,
        observed_ips=len(observed),
        recent_ips=len(recent),
        persistent_ips=len(persistent),
        persistent_active_ips=len(persistent_active),
        stable_ips=len(stable),
        new_ips_60s=new_count,
        churn=churn_label,
        prefix24_summary=p24,
    )

    if user_limit is None:
        base.decision = UNLIMITED
        base.allowed = sorted(recent)
        return base, None

    # High churn and/or detected pool spray: only non-pool paths count as devices
    if churn_high or pool_noise:
        concurrent = established if churn_high else non_pool_persistent_active
        if len(concurrent) <= user_limit:
            if churn_high or len(persistent_active) > user_limit:
                base.decision = CGNAT_CHURN
                base.reason = (
                    "cgnat_pool_excluded"
                    if pool_noise
                    else "cgnat_no_established_excess"
                )
            else:
                base.decision = WITHIN_LIMIT
            base.allowed = choose_most_recent(
                records,
                concurrent or non_pool_persistent_active or recent,
                user_limit,
            )
            return base, None
    else:
        concurrent = persistent_active

    if len(concurrent) <= user_limit:
        base.decision = WITHIN_LIMIT
        base.allowed = choose_most_recent(records, concurrent, user_limit)
        if not base.allowed and recent:
            base.allowed = choose_most_recent(records, recent, user_limit)
        return base, None

    # Over concurrent limit
    if over_limit_since is None:
        over_limit_since = now
    over_for = max(0.0, now - over_limit_since)
    base.over_limit_for = over_for

    overlap_ok = over_for >= cfg.persistence_overlap_seconds
    grace_ok = over_for >= cfg.over_limit_grace_seconds

    allowed = choose_most_recent(records, concurrent, user_limit)
    extras = sorted(
        (ip for ip in concurrent if ip not in set(allowed)),
        key=lambda ip: records[ip].last_seen,
        reverse=True,
    )
    # Hard safety: never candidate a pool IP
    extras = [ip for ip in extras if not in_churn_pool(ip, pools)]
    base.allowed = allowed

    if not extras:
        # Only pool noise was over-limit; treat as CGNAT churn / within
        base.decision = CGNAT_CHURN if churn_high or pool_noise else WITHIN_LIMIT
        if base.decision == CGNAT_CHURN:
            base.reason = "cgnat_pool_candidates_stripped"
        base.candidates = []
        return base, None

    if not overlap_ok:
        base.decision = INSUFFICIENT_OVERLAP
        return base, over_limit_since

    if not grace_ok:
        base.decision = OVER_LIMIT_GRACE
        return base, over_limit_since

    base.decision = CONCURRENT_SHARING
    if churn_high or pool_noise:
        base.reason = "non_pool_overlap"
    base.candidates = extras
    return base, over_limit_since


def apply_block_safety_caps(
    candidates: Sequence[Tuple[str, str]],
    *,
    now: float,
    cfg: PolicyConfig,
    blocks_this_tick: int,
    user_block_times: Dict[str, List[float]],
    currently_allowed: Dict[str, set],
) -> Tuple[List[Tuple[str, str]], List[UserDecision]]:
    """Filter (ip, user) candidates by tick/hour caps and never-block-allowed.

    Returns (approved_actions, suppression_notes as UserDecision-like logs).
    """
    approved: List[Tuple[str, str]] = []
    suppressions: List[UserDecision] = []
    tick_budget = cfg.max_cf_blocks_per_tick
    hour_ago = now - 3600.0

    # Clean old history
    for user, times in list(user_block_times.items()):
        user_block_times[user] = [t for t in times if t >= hour_ago]

    remaining_tick = max(0, tick_budget - blocks_this_tick)
    if remaining_tick <= 0 and candidates:
        suppressions.append(
            UserDecision(
                user="*",
                limit=None,
                decision=ENFORCEMENT_SUPPRESSED,
                reason="cloudflare_safety_cap_tick",
                candidates=[ip for ip, _ in candidates],
            )
        )
        return [], suppressions

    suppressed_users: Dict[str, List[str]] = {}
    for ip, user in candidates:
        if ip in currently_allowed.get(user, set()):
            continue  # never block currently allowed
        if remaining_tick <= 0:
            suppressed_users.setdefault(user, []).append(ip)
            continue
        recent = user_block_times.get(user) or []
        if len(recent) >= cfg.max_cf_blocks_per_user_hour:
            suppressed_users.setdefault(user, []).append(ip)
            continue
        approved.append((ip, user))
        remaining_tick -= 1
        user_block_times.setdefault(user, []).append(now)

    for user, ips in suppressed_users.items():
        suppressions.append(
            UserDecision(
                user=user,
                limit=None,
                decision=ENFORCEMENT_SUPPRESSED,
                reason="cloudflare_safety_cap",
                candidates=ips,
            )
        )
    return approved, suppressions


def format_decision_log(d: UserDecision, enforce: int) -> str:
    if d.decision == UNLIMITED:
        return (
            f"user={d.user} limit=unlimited observed_ips={d.observed_ips} "
            f"recent_ips={d.recent_ips} decision={d.decision} enforce={enforce}"
        )
    if d.decision == ENFORCEMENT_SUPPRESSED:
        cands = ",".join(d.candidates[:10])
        more = f"+{len(d.candidates) - 10}" if len(d.candidates) > 10 else ""
        return (
            f"user={d.user} decision={d.decision} reason={d.reason} "
            f"candidates=[{cands}{more}] enforce={enforce}"
        )
    parts = [
        f"user={d.user}",
        f"limit={d.limit}",
        f"observed_ips={d.observed_ips}",
        f"recent_ips={d.recent_ips}",
        f"persistent_ips={d.persistent_ips}",
        f"persistent_active={d.persistent_active_ips}",
        f"stable_ips={d.stable_ips}",
        f"new_ips_60s={d.new_ips_60s}",
        f"churn={d.churn}",
        f"decision={d.decision}",
    ]
    if d.reason:
        parts.append(f"reason={d.reason}")
    if d.over_limit_for > 0:
        parts.append(f"over_limit_for={int(d.over_limit_for)}s")
    if d.allowed:
        parts.append(f"allow=[{', '.join(d.allowed)}]")
    if d.candidates:
        # Cap candidate list in log to avoid CGNAT floods
        shown = d.candidates[:5]
        suffix = f" +{len(d.candidates) - 5} more" if len(d.candidates) > 5 else ""
        parts.append(f"candidates=[{', '.join(shown)}{suffix}]")
    if d.prefix24_summary and d.observed_ips >= 5:
        parts.append(f"prefixes24=[{d.prefix24_summary}]")
    parts.append(f"enforce={enforce}")
    return " ".join(parts)


def parse_blocked_at_ts(meta: dict, fallback: float = 0.0) -> float:
    if "blocked_at_ts" in meta:
        try:
            return float(meta["blocked_at_ts"])
        except (TypeError, ValueError):
            pass
    return fallback
