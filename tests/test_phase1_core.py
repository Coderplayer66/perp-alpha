"""Unit & behavioral verification tests for PerpAlpha Phase 1 core."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.core.cov_shrinkage import ledoit_wolf_diag_shrinkage
from perp_alpha.core.stats_audit import (
    compute_crypto_metrics,
    crypto_bars_per_year,
    verify_zero_lookahead_perturbation,
)
from perp_alpha.execution.carry_executor import DualLegCarryExecutor, LegFillReceipt, LegQuote
from perp_alpha.execution.queue_sim import MakerFillModel, compute_tiered_isolated_liq_price
from perp_alpha.execution.state_store import ExecutionStateStore
from perp_alpha.strategies.cross_venue_carry import VenueFundingQuote, scan_carry_opportunities
from perp_alpha.strategies.crypto_cta_v4 import CryptoCTAConfig, compute_cta_v4_weights


class TestPhase1Core(unittest.TestCase):
    def test_true_ledoit_wolf_adapts_to_sample_size(self) -> None:
        rng = np.random.default_rng(7)
        # Small T -> higher optimal shrinkage delta; Large T -> lower optimal delta
        small_x = rng.normal(0.0, 0.02, size=(20, 10))
        large_x = rng.normal(0.0, 0.02, size=(2000, 10))
        # Inject strong true correlation in large_x so target != true cov
        factor = rng.normal(0.0, 0.02, size=(2000, 1))
        large_x = large_x + factor

        cov_s, delta_s = ledoit_wolf_diag_shrinkage(small_x)
        cov_l, delta_l = ledoit_wolf_diag_shrinkage(large_x)
        self.assertEqual(cov_s.shape, (10, 10))
        self.assertEqual(cov_l.shape, (10, 10))
        self.assertGreater(delta_s, delta_l)
        self.assertNotAlmostEqual(delta_l, 0.35, places=2)  # Definitely not hardcoded 0.35!
        # Positive semi-definite check
        self.assertGreater(float(np.min(np.linalg.eigvalsh(cov_s))), 0.0)

    def test_crypto_365_day_calendar_consistency(self) -> None:
        # Fixes PrismQuant's 1d=252 bug
        self.assertEqual(crypto_bars_per_year("1d"), 365.0)
        self.assertEqual(crypto_bars_per_year("1h"), 365.0 * 24.0)
        rets = np.full(365 * 24, 0.00005)
        m = compute_crypto_metrics(rets, interval="1h", n_trials=1)
        self.assertAlmostEqual(m["days"], 365.0, places=1)

    def test_cta_v4_zero_lookahead_behavioral_proof(self) -> None:
        rng = np.random.default_rng(123)
        px = 100.0 * np.exp(np.cumsum(rng.normal(0.0001, 0.01, size=(600, 6)), axis=0))
        cfg = CryptoCTAConfig(interval="1h", rebalance_bars=12)
        res = verify_zero_lookahead_perturbation(
            lambda m: compute_cta_v4_weights(m, cfg=cfg, is_end_idx=300)[0],
            px,
            cut_index=380,
        )
        self.assertTrue(res["passed"], f"Lookahead leaked! max_diff={res['max_abs_diff']}")

    def test_sqlite_wal_idempotency_and_terminal_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ExecutionStateStore(Path(tmp) / "exec.db")
            created1, row1 = store.create_order_idempotent(
                client_order_id="ord_001",
                venue="binance",
                symbol="BTCUSDT",
                strategy="cta_v4",
                side="BUY",
                order_type="LIMIT_MAKER",
                quantity=0.05,
                limit_price=95000.0,
            )
            created2, row2 = store.create_order_idempotent(
                client_order_id="ord_001",
                venue="binance",
                symbol="BTCUSDT",
                strategy="cta_v4",
                side="BUY",
                order_type="LIMIT_MAKER",
                quantity=0.05,
                limit_price=95000.0,
            )
            self.assertTrue(created1)
            self.assertFalse(created2)
            self.assertEqual(row1["client_order_id"], row2["client_order_id"])

            store.transition_order("ord_001", "FILLED", filled_qty=0.05, avg_fill_price=94990.0)
            with self.assertRaises(RuntimeError):
                store.transition_order("ord_001", "CANCELED")

    def test_dual_leg_carry_legging_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ExecutionStateStore(Path(tmp) / "carry.db")
            calls: list[tuple[str, str, str, bool]] = []

            def fake_place(venue, symbol, side, order_type, qty, px, reduce_only, coid):
                calls.append((venue, side, order_type, reduce_only))
                if "legA" in coid:
                    return LegFillReceipt(True, "exA", qty, 180.0, 0.36)
                if "legB" in coid:
                    # Simulate Leg B exchange failure!
                    return LegFillReceipt(False, "", 0.0, 0.0, 0.0, error="INSUFFICIENT_MARGIN")
                # Unwind Leg A succeeds
                return LegFillReceipt(True, "exU", qty, 179.9, 0.90)

            exe = DualLegCarryExecutor(store, fake_place)
            out = exe.execute_pair_entry(
                pair_id="pair_sol_1",
                mode="CROSS_VENUE_PERP",
                long_leg=LegQuote("bybit", "SOLUSDT", 179.95, 180.05, top_depth_usd=20_000.0),
                short_leg=LegQuote("binance", "SOLUSDT", 180.00, 180.10, top_depth_usd=100_000.0),
                target_notional_usd=3000.0,
            )
            self.assertFalse(out["ok"])
            self.assertEqual(out["status"], "LEGGING_RECOVERED")
            # Confirm Leg A (bybit BUY) -> Leg B (binance SELL) -> Emergency Unwind (bybit SELL reduce_only=True)
            self.assertEqual(calls[0][0], "bybit")
            self.assertEqual(calls[1][0], "binance")
            self.assertEqual(calls[2], ("bybit", "SELL", "MARKET", True))

    def test_cross_venue_carry_scanner_beats_cost(self) -> None:
        quotes = [
            VenueFundingQuote("binance", "SUIUSDT", -0.00025, 14_400, 3.20, 3.20),
            VenueFundingQuote("bybit", "SUIUSDT", 0.00035, 14_400, 3.205, 3.20),
        ]
        opps = scan_carry_opportunities(quotes)
        self.assertGreaterEqual(len(opps), 1)
        self.assertEqual(opps[0].mode, "CROSS_VENUE_PERP")
        self.assertEqual(opps[0].long_venue, "binance")
        self.assertEqual(opps[0].short_venue, "bybit")
        self.assertGreater(opps[0].net_apy_on_capital_pct, 50.0)

    def test_queue_sim_decoupled_and_tiered_mmr(self) -> None:
        liq_small = compute_tiered_isolated_liq_price(100_000.0, "LONG", 10_000.0, 3.0)
        liq_huge = compute_tiered_isolated_liq_price(100_000.0, "LONG", 5_000_000.0, 3.0)
        self.assertLess(liq_small, liq_huge)  # Larger notional -> higher MMR -> tighter liq price
        fm = MakerFillModel(stress_multiplier=2.0)
        self.assertGreater(fm.effective_one_way_cost_bps(order_notional_usd=5000, bar_dollar_volume_usd=1_000_000), 4.0)


if __name__ == "__main__":
    unittest.main()
