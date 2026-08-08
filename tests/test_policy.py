#!/usr/bin/env python3
"""Deterministic tests for concurrent-sharing policy and enforcer tick."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from enforcer import run_tick
from policy import (
    CONCURRENT_SHARING,
    ENFORCEMENT_SUPPRESSED,
    INSUFFICIENT_OVERLAP,
    CGNAT_CHURN,
    OVER_LIMIT_GRACE,
    PolicyConfig,
    WITHIN_LIMIT,
    IpRecord,
    apply_block_safety_caps,
    evaluate_user,
    mark_tick_observations,
    observe_ip,
    policy_from_config,
)


def cfg(**kwargs) -> PolicyConfig:
    base = PolicyConfig(
        window_seconds=900,
        active_window_seconds=60,
        persistence_seconds=20,
        persistence_min_ticks=2,
        stable_seconds=60,
        stable_min_ticks=3,
        churn_window_seconds=60,
        high_churn_ips_per_minute=6,
        churn_established_seconds=600,
        churn_pool_min_ips=8,
        persistence_overlap_seconds=60,
        over_limit_grace_seconds=90,
        max_cf_blocks_per_tick=2,
        max_cf_blocks_per_user_hour=5,
        block_ttl_seconds=1800,
        print_interval=30,
    )
    for k, v in kwargs.items():
        setattr(base, k, v)
    return base


def tick_observe(
    store: Dict[str, Dict[str, IpRecord]],
    user: str,
    ips: List[str],
    now: float,
) -> None:
    for ip in ips:
        observe_ip(store, user, ip, now)
    mark_tick_observations(store)


class FakeCF:
    def __init__(self) -> None:
        self.blocks: List[Tuple[str, str]] = []
        self.unblocks: List[str] = []
        self._n = 0

    def block_ip(self, ip: str, notes: str) -> str:
        self._n += 1
        rid = f"rule-{self._n}"
        self.blocks.append((ip, notes))
        return rid

    def unblock_rule(self, rule_id: str) -> None:
        self.unblocks.append(rule_id)


class TestPolicyBasics(unittest.TestCase):
    def test_single_stable_home_ip(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        ip = "203.0.113.10"
        t = 1_000_000.0
        pc = cfg()
        for i in range(5):
            tick_observe(store, user, [ip], t + i * 30)
        now = t + 4 * 30
        d, ols = evaluate_user(user, store[user], 1, now, pc, None)
        self.assertEqual(d.decision, WITHIN_LIMIT)
        self.assertEqual(d.persistent_active_ips, 1)
        self.assertEqual(ols, None)
        self.assertEqual(d.candidates, [])

    def test_cgnat_churn(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "bob"
        pc = cfg()
        t0 = 2_000_000.0
        # One persistent IP seen across many ticks
        sticky = "203.0.113.10"
        for i in range(6):
            now = t0 + i * 30
            # burst of new CGNAT IPs each tick + sticky
            burst = [f"100.64.26.{(i * 10 + j) % 250}" for j in range(10)]
            tick_observe(store, user, [sticky] + burst, now)
        now = t0 + 5 * 30
        d, ols = evaluate_user(user, store[user], 1, now, pc, None)
        self.assertGreaterEqual(d.observed_ips, 50)
        self.assertGreaterEqual(d.new_ips_60s, 6)
        self.assertEqual(d.churn, "high")
        self.assertLessEqual(d.persistent_active_ips, 1)
        self.assertEqual(d.decision, CGNAT_CHURN)
        self.assertEqual(d.candidates, [])
        self.assertIsNone(ols)

    def test_inflated_persistent_during_cgnat_still_cgnat(self) -> None:
        """CGNAT IPs that each hit 2–3 ticks must not become concurrent_sharing."""
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "carol"
        pc = cfg(churn_established_seconds=180, churn_pool_min_ips=8)
        t0 = 2_500_000.0
        # Simulate ~40 pool IPs each becoming "persistent/stable-ish" over ~90s,
        # plus a continuous spray of brand-new IPs (high churn).
        pool = [f"100.64.26.{i}" for i in range(40)]
        for i in range(5):
            now = t0 + i * 30
            # Keep re-observing the pool so ticks_seen grows, plus 15 unique new IPs
            fresh = [f"100.64.27.{(i * 20 + j) % 250}" for j in range(15)]
            tick_observe(store, user, pool + fresh, now)
        now = t0 + 4 * 30
        d, ols = evaluate_user(user, store[user], 1, now, pc, now - 500)
        self.assertEqual(d.churn, "high")
        self.assertGreater(d.persistent_active_ips, 1)
        self.assertEqual(d.decision, CGNAT_CHURN)
        self.assertEqual(d.candidates, [])
        self.assertIsNone(ols)  # over-limit timer reset

    def test_aged_cgnat_pool_still_cgnat_even_when_established_age_met(self) -> None:
        """Pool IPs older than CHURN_ESTABLISHED_SECONDS must still be excluded."""
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "dave"
        pc = cfg(churn_established_seconds=180, churn_pool_min_ips=8)
        t0 = 2_800_000.0
        pool = [f"100.64.26.{i}" for i in range(20)] + [
            f"100.64.27.{i}" for i in range(20)
        ]
        # Age the pool past established threshold while staying active
        for i in range(12):
            now = t0 + i * 30
            fresh = [f"100.64.26.{(100 + i * 5 + j) % 250}" for j in range(10)]
            tick_observe(store, user, pool + fresh, now)
        now = t0 + 11 * 30  # 330s > 180
        d, ols = evaluate_user(user, store[user], 1, now, pc, now - 200)
        self.assertEqual(d.decision, CGNAT_CHURN)
        self.assertEqual(d.candidates, [])
        self.assertIsNone(ols)

    def test_two_established_homes_during_churn_still_sharing(self) -> None:
        """Home A + Home B stay up while a CGNAT spray happens → still sharing."""
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "dave"
        home_a, home_b = "203.0.113.20", "198.51.100.30"
        pc = cfg(churn_established_seconds=180, churn_pool_min_ips=8)
        t0 = 3_500_000.0
        # Establish both homes for >180s
        for i in range(10):
            tick_observe(store, user, [home_a, home_b], t0 + i * 30)
        # Then keep homes + high churn spray
        over = None
        d = None
        for i in range(8):
            now = t0 + 10 * 30 + i * 30
            spray = [f"100.64.26.{(i * 10 + j) % 200}" for j in range(12)]
            tick_observe(store, user, [home_a, home_b] + spray, now)
            d, over = evaluate_user(user, store[user], 1, now, pc, over)
        assert d is not None
        self.assertEqual(d.churn, "high")
        self.assertEqual(d.decision, CONCURRENT_SHARING)
        self.assertTrue(set(d.candidates).issubset({home_a, home_b}))
        self.assertTrue(set(d.allowed).issubset({home_a, home_b}))
        # Spray IPs must never be candidates
        for ip in d.candidates:
            self.assertFalse(ip.startswith("100.64."))

    def test_pool_noise_after_churn_rate_drops_still_excluded(self) -> None:
        """After spray slows, leftover pool IPs in window must not count as devices."""
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "dave"
        home = "203.0.113.20"
        pc = cfg(churn_established_seconds=180, churn_pool_min_ips=8)
        t0 = 4_000_000.0
        pool = [f"100.64.26.{i}" for i in range(15)]
        for i in range(6):
            tick_observe(store, user, [home] + pool, t0 + i * 30)
        # No new IPs — churn rate low — but pool still in observed set
        now = t0 + 5 * 30
        d, _ = evaluate_user(user, store[user], 1, now, pc, None)
        self.assertEqual(d.churn, "low")
        self.assertGreater(d.persistent_active_ips, 1)
        # Pool IPs ignored → not concurrent_sharing (cgnat_churn or within_limit)
        self.assertIn(d.decision, (WITHIN_LIMIT, CGNAT_CHURN))
        self.assertEqual(d.candidates, [])
        self.assertTrue(d.allowed)
        self.assertTrue(
            home in d.allowed or d.allowed[0].startswith("203.0.113.")
        )

    def test_two_stable_simultaneous_ips(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a, b = "203.0.113.1", "198.51.100.2"
        pc = cfg()
        t0 = 3_000_000.0
        over = None
        d = None
        for i in range(8):
            now = t0 + i * 30
            tick_observe(store, user, [a, b], now)
            d, over = evaluate_user(user, store[user], 1, now, pc, over)
        assert d is not None
        # 7*30 = 210s over limit once both persistent (~tick 1+)
        self.assertEqual(d.decision, CONCURRENT_SHARING)
        self.assertEqual(d.persistent_active_ips, 2)
        self.assertEqual(len(d.candidates), 1)
        self.assertTrue(set(d.allowed) | set(d.candidates) == {a, b})

    def test_transient_second_ip(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a, b = "203.0.113.1", "198.51.100.9"
        pc = cfg()
        t0 = 4_000_000.0
        for i in range(4):
            tick_observe(store, user, [a], t0 + i * 30)
        # B appears once
        tick_observe(store, user, [a, b], t0 + 4 * 30)
        now = t0 + 4 * 30
        d, _ = evaluate_user(user, store[user], 1, now, pc, None)
        self.assertIn(d.decision, (WITHIN_LIMIT, CGNAT_CHURN))
        self.assertNotIn(b, d.candidates)
        self.assertLessEqual(d.persistent_active_ips, 1)

    def test_sequential_ips_not_sharing(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a, b = "203.0.113.1", "198.51.100.2"
        pc = cfg(active_window_seconds=60)
        t0 = 5_000_000.0
        # A alone for a while
        for i in range(4):
            tick_observe(store, user, [a], t0 + i * 30)
        # Gap so A leaves active window, then only B
        t_b = t0 + 4 * 30 + 90
        for i in range(4):
            tick_observe(store, user, [b], t_b + i * 30)
        now = t_b + 3 * 30
        d, _ = evaluate_user(user, store[user], 1, now, pc, None)
        self.assertNotEqual(d.decision, CONCURRENT_SHARING)
        self.assertLessEqual(d.persistent_active_ips, 1)

    def test_limit_two_three_ips(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        ips = ["203.0.113.1", "198.51.100.2", "192.0.2.3"]
        pc = cfg()
        t0 = 6_000_000.0
        over = None
        d = None
        for i in range(8):
            now = t0 + i * 30
            tick_observe(store, user, ips, now)
            d, over = evaluate_user(user, store[user], 2, now, pc, over)
        assert d is not None
        self.assertEqual(d.decision, CONCURRENT_SHARING)
        self.assertEqual(d.persistent_active_ips, 3)
        self.assertEqual(len(d.allowed), 2)
        self.assertEqual(len(d.candidates), 1)

    def test_insufficient_overlap_and_grace(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a, b = "203.0.113.1", "198.51.100.2"
        pc = cfg(persistence_overlap_seconds=60, over_limit_grace_seconds=90)
        t0 = 7_000_000.0
        # Make both persistent quickly
        tick_observe(store, user, [a, b], t0)
        tick_observe(store, user, [a, b], t0 + 30)
        # First moment over limit
        d, over = evaluate_user(user, store[user], 1, t0 + 30, pc, None)
        self.assertIn(d.decision, (INSUFFICIENT_OVERLAP, OVER_LIMIT_GRACE))
        self.assertEqual(d.candidates, [])
        # After 60s overlap but before 90s grace
        d2, over2 = evaluate_user(user, store[user], 1, t0 + 30 + 60, pc, over)
        # Need to keep them active
        observe_ip(store, user, a, t0 + 30 + 60)
        observe_ip(store, user, b, t0 + 30 + 60)
        mark_tick_observations(store)
        d2, over2 = evaluate_user(user, store[user], 1, t0 + 30 + 60, pc, over)
        self.assertEqual(d2.decision, OVER_LIMIT_GRACE)
        # After grace
        observe_ip(store, user, a, t0 + 30 + 90)
        observe_ip(store, user, b, t0 + 30 + 90)
        mark_tick_observations(store)
        d3, _ = evaluate_user(user, store[user], 1, t0 + 30 + 90, pc, over2)
        self.assertEqual(d3.decision, CONCURRENT_SHARING)


class TestSafetyCaps(unittest.TestCase):
    def test_cloudflare_safety_cap_tick(self) -> None:
        pc = cfg(max_cf_blocks_per_tick=2, max_cf_blocks_per_user_hour=100)
        candidates = [(f"203.0.113.{i}", "alice") for i in range(20)]
        approved, suppressions = apply_block_safety_caps(
            candidates,
            now=1_000.0,
            cfg=pc,
            blocks_this_tick=0,
            user_block_times={},
            currently_allowed={"alice": set()},
        )
        self.assertEqual(len(approved), 2)
        self.assertTrue(any(s.decision == ENFORCEMENT_SUPPRESSED for s in suppressions))

    def test_never_block_currently_allowed(self) -> None:
        pc = cfg(max_cf_blocks_per_tick=5)
        approved, _ = apply_block_safety_caps(
            [("198.51.100.2", "alice"), ("203.0.113.1", "alice")],
            now=1_000.0,
            cfg=pc,
            blocks_this_tick=0,
            user_block_times={},
            currently_allowed={"alice": {"198.51.100.2"}},
        )
        self.assertEqual(approved, [("203.0.113.1", "alice")])

    def test_stale_candidate_becomes_allowed(self) -> None:
        """B was candidate; before action B is in currently_allowed — not blocked."""
        pc = cfg()
        approved, _ = apply_block_safety_caps(
            [("198.51.100.2", "alice")],
            now=1_000.0,
            cfg=pc,
            blocks_this_tick=0,
            user_block_times={},
            currently_allowed={"alice": {"198.51.100.2"}},
        )
        self.assertEqual(approved, [])


class TestEnforcerTick(unittest.TestCase):
    def _sharing_store(self, t0: float) -> Dict[str, Dict[str, IpRecord]]:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a, b = "203.0.113.1", "198.51.100.2"
        for i in range(8):
            tick_observe(store, user, [a, b], t0 + i * 30)
        return store

    def test_enforce_zero_no_cf_mutations(self) -> None:
        t0 = 8_000_000.0
        store = self._sharing_store(t0)
        now = t0 + 7 * 30
        pc = cfg()
        cf = FakeCF()
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            state: dict = {"blocked": {}, "block_events": []}
            # Build over_limit_since as if already past grace
            over = {"alice": now - 120}
            run_tick(
                store=store,
                limits={"default": 1, "users": {}, "except_users": []},
                now=now,
                cfg_policy=pc,
                enforce=False,
                cf=cf,  # even if provided, enforce=False must not call
                notes_prefix="vpn-ip-ban",
                state=state,
                state_path=state_path,
                over_limit_since=over,
            )
        self.assertEqual(cf.blocks, [])
        self.assertEqual(cf.unblocks, [])

    def test_enforce_caps_cf_blocks(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        # 5 persistent overlapping IPs, limit=1 => 4 candidates, cap=2
        ips = [f"203.0.113.{i}" for i in range(1, 6)]
        t0 = 9_000_000.0
        for i in range(8):
            tick_observe(store, user, ips, t0 + i * 30)
        now = t0 + 7 * 30
        pc = cfg(max_cf_blocks_per_tick=2, max_cf_blocks_per_user_hour=10)
        cf = FakeCF()
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            state: dict = {"blocked": {}, "block_events": []}
            run_tick(
                store=store,
                limits={"default": 1, "users": {}, "except_users": []},
                now=now,
                cfg_policy=pc,
                enforce=True,
                cf=cf,
                notes_prefix="vpn-ip-ban",
                state=state,
                state_path=state_path,
                over_limit_since={"alice": now - 120},
            )
        self.assertLessEqual(len(cf.blocks), 2)
        self.assertEqual(len(cf.blocks), 2)

    def test_block_ttl_expires(self) -> None:
        pc = cfg(block_ttl_seconds=1800)
        cf = FakeCF()
        now = 10_000_000.0
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            state = {
                "blocked": {
                    "203.0.113.99": {
                        "rule_id": "old-rule",
                        "user": "alice",
                        "blocked_at_ts": now - 1801,
                        "notes": "vpn-ip-ban user=alice",
                    }
                },
                "block_events": [],
            }
            run_tick(
                store={},
                limits={"default": 1, "users": {}, "except_users": []},
                now=now,
                cfg_policy=pc,
                enforce=True,
                cf=cf,
                notes_prefix="vpn-ip-ban",
                state=state,
                state_path=state_path,
                over_limit_since={},
            )
            self.assertEqual(cf.unblocks, ["old-rule"])
            self.assertNotIn("203.0.113.99", state["blocked"])

    def test_stale_candidate_skip_in_run_tick(self) -> None:
        """Recompute allowed before block: if only one persistent active remains, no block."""
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a, b = "203.0.113.1", "198.51.100.2"
        t0 = 11_000_000.0
        for i in range(8):
            tick_observe(store, user, [a, b], t0 + i * 30)
        # B goes quiet long enough to leave active window; only A active
        now = t0 + 7 * 30 + 90
        observe_ip(store, user, a, now)
        mark_tick_observations(store)
        pc = cfg()
        cf = FakeCF()
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            state: dict = {"blocked": {}, "block_events": []}
            run_tick(
                store=store,
                limits={"default": 1, "users": {}, "except_users": []},
                now=now,
                cfg_policy=pc,
                enforce=True,
                cf=cf,
                notes_prefix="vpn-ip-ban",
                state=state,
                state_path=state_path,
                over_limit_since={"alice": now - 200},
            )
        self.assertEqual(cf.blocks, [])

    def test_ephemeral_never_blocked(self) -> None:
        store: Dict[str, Dict[str, IpRecord]] = {}
        user = "alice"
        a = "203.0.113.1"
        t0 = 12_000_000.0
        for i in range(5):
            tick_observe(store, user, [a], t0 + i * 30)
        # 40 ephemeral one-shot IPs
        now = t0 + 5 * 30
        ephemerals = [f"100.64.26.{i}" for i in range(40)]
        tick_observe(store, user, [a] + ephemerals, now)
        d, _ = evaluate_user(user, store[user], 1, now, cfg(), None)
        self.assertEqual(d.decision, CGNAT_CHURN)
        cf = FakeCF()
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "state.json"
            run_tick(
                store=store,
                limits={"default": 1, "users": {}, "except_users": []},
                now=now,
                cfg_policy=cfg(),
                enforce=True,
                cf=cf,
                notes_prefix="vpn-ip-ban",
                state={"blocked": {}, "block_events": []},
                state_path=state_path,
                over_limit_since={},
            )
        self.assertEqual(cf.blocks, [])


class TestConfig(unittest.TestCase):
    def test_policy_from_config_defaults(self) -> None:
        from common import DEFAULT_CONFIG

        p = policy_from_config(DEFAULT_CONFIG)
        self.assertEqual(p.window_seconds, 900)
        self.assertEqual(p.active_window_seconds, 60)
        self.assertEqual(p.over_limit_grace_seconds, 90)
        self.assertEqual(p.max_cf_blocks_per_tick, 2)
        self.assertEqual(p.block_ttl_seconds, 1800)


if __name__ == "__main__":
    unittest.main()
