"""Phase 2 execution, safety reconciler, 3-venue WS, Telegram bot & runner tests."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.execution.maker_chaser import BookTop, MakerChaser, OrderStatusSnapshot
from perp_alpha.execution.private_streams import (
    build_bybit_v5_ws_auth_payload,
    build_okx_v5_ws_login_payload,
    parse_bybit_v5_private_event,
    parse_okx_v5_private_event,
)
from perp_alpha.execution.reconciler import (
    ExchangePosition,
    ExchangeStopOrder,
    VenueHealth,
    reconcile_and_guard,
)
from perp_alpha.execution.venue_bridge import ThreeVenueExecutionBridge
from perp_alpha.ops.telegram_bot import TelegramController
from perp_alpha.runner import PerpAlphaRunner, load_portfolio_config
from perp_alpha.strategies.cross_venue_carry import VenueFundingQuote


class TestPhase2Execution(unittest.TestCase):
    def test_maker_chaser_reprices_and_falls_back_to_taker(self) -> None:
        now = [0.0]
        books = [BookTop(100.0, 100.1), BookTop(100.5, 100.6), BookTop(100.5, 100.6)]
        book_idx = [0]

        def get_book(_sym):
            i = min(book_idx[0], len(books) - 1)
            book_idx[0] += 1
            return books[i]

        def place_maker(_s, _side, qty, _px, cid):
            return OrderStatusSnapshot(cid, "OPEN", 0.0, 0.0, 0.0)

        def query(_s, oid):
            return OrderStatusSnapshot(oid, "OPEN", 0.0, 0.0, 0.0)

        def cancel(_s, oid):
            # Half filled as Maker before cancel!
            return OrderStatusSnapshot(oid, "CANCELED", 0.5, 100.0, 0.01)

        def place_taker(_s, _side, qty, cid):
            return OrderStatusSnapshot(cid, "FILLED", qty, 100.6, 0.05)

        def fake_sleep(dt):
            now[0] += dt

        chaser = MakerChaser(
            get_book_fn=get_book,
            place_post_only_fn=place_maker,
            query_order_fn=query,
            cancel_order_fn=cancel,
            place_taker_fn=place_taker,
            sleep_fn=fake_sleep,
            clock_fn=lambda: now[0],
        )
        res = chaser.execute(
            symbol="SOLUSDT", side="BUY", target_qty=2.0, base_client_id="c1",
            max_chase_sec=6.0, poll_interval_sec=3.0, reprice_bps=2.0,
        )
        self.assertTrue(res.ok)
        self.assertGreater(res.maker_filled_qty, 0.0)
        self.assertGreater(res.taker_filled_qty, 0.0)
        self.assertAlmostEqual(res.filled_qty, 2.0, places=5)
        self.assertGreaterEqual(res.reprice_count, 1)

    def test_reconciler_repairs_naked_cta_stop_and_guards_margin(self) -> None:
        repaired_calls: list[tuple] = []

        def fake_stop(venue, sym, side, qty, stop_px):
            repaired_calls.append((venue, sym, side, qty, stop_px))
            return True

        rep = reconcile_and_guard(
            expected_positions=[
                ExchangePosition("binance", "BTCUSDT", "LONG", 0.1, 95000.0, 96000.0, strategy_tag="cta"),
            ],
            actual_positions=[
                ExchangePosition("binance", "BTCUSDT", "LONG", 0.1, 95000.0, 96000.0, strategy_tag="cta"),
                ExchangePosition("bybit", "ETHUSDT", "SHORT", 1.0, 3200.0, 3250.0, strategy_tag="carry"),
            ],
            active_stops=[],  # Naked BTCUSDT CTA position!
            venue_health=[
                VenueHealth("binance", 10000.0, 0.15),
                VenueHealth("bybit", 10000.0, 0.75),  # Critical MMR -> must engage KILL_SWITCH!
            ],
            place_emergency_stop_fn=fake_stop,
            emergency_stop_dist_pct=4.0,
        )
        self.assertFalse(rep.ok)
        self.assertTrue(rep.engage_kill_switch)
        self.assertEqual(len(rep.missing_stops), 1)
        self.assertEqual(len(repaired_calls), 1)
        # Emergency stop for LONG BTCUSDT @ 96000 with 4% dist -> SELL @ 92160
        self.assertEqual(repaired_calls[0][0:3], ("binance", "BTCUSDT", "SELL"))
        self.assertAlmostEqual(repaired_calls[0][4], 92160.0, places=2)

    def test_bybit_and_okx_private_ws_auth_and_parsers(self) -> None:
        bb_auth = build_bybit_v5_ws_auth_payload("key1", "sec1", expires_ms=1700000000000)
        self.assertEqual(bb_auth["op"], "auth")
        self.assertEqual(len(bb_auth["args"][2]), 64)  # SHA256 hex

        bb_evs = parse_bybit_v5_private_event({
            "topic": "order",
            "data": [{"symbol": "SOLUSDT", "orderLinkId": "cid1", "orderId": "o1", "side": "Buy", "orderStatus": "Filled", "cumExecQty": "10", "avgPrice": "180.5", "cumExecFee": "0.36"}],
        })
        self.assertEqual(len(bb_evs), 1)
        self.assertEqual(bb_evs[0].status, "FILLED")

        ok_auth = build_okx_v5_ws_login_payload("k2", "s2", "pass2", timestamp_sec=1700000000)
        self.assertEqual(ok_auth["op"], "login")
        ok_evs = parse_okx_v5_private_event({
            "arg": {"channel": "positions"},
            "data": [{"instId": "ETH-USDT-SWAP", "pos": "-2.5", "posSide": "net", "avgPx": "3200", "upl": "45.2"}],
        })
        self.assertEqual(len(ok_evs), 1)
        self.assertEqual(ok_evs[0].symbol, "ETHUSDT")
        self.assertEqual(ok_evs[0].side, "SHORT")
        self.assertAlmostEqual(ok_evs[0].quantity, 2.5)

    def test_telegram_whitelist_and_kill_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ks = Path(tmp) / "KILL_SWITCH"
            bot = TelegramController(bot_token="", allowed_chat_ids={999}, kill_switch_path=ks)
            denied = bot.handle_command(chat_id=111, text="/kill")
            self.assertFalse(denied["ok"])
            self.assertFalse(ks.exists())

            allowed = bot.handle_command(chat_id=999, text="/kill")
            self.assertTrue(allowed["ok"])
            self.assertTrue(ks.exists())

    def test_runner_live_preflight_blocks_withdrawal_scope(self) -> None:
        cfg = load_portfolio_config(Path(__file__).resolve().parents[1] / "config" / "portfolio_30k_template.yaml")
        with tempfile.TemporaryDirectory() as tmp:
            runner = PerpAlphaRunner(config=cfg, runtime_dir=Path(tmp), live_mode=True)

            def fake_audit(venue, **_kw):
                if venue == "bybit":
                    return SimpleNamespace(ok=False, withdrawal_enabled=True, reason="WITHDRAWAL_ENABLED")
                return SimpleNamespace(ok=True, withdrawal_enabled=False, reason="ok")

            ok, failures = runner.preflight_live_gates(
                venue_credentials={
                    "binance": {"api_key": "a", "api_secret": "b"},
                    "bybit": {"api_key": "c", "api_secret": "d"},
                    "okx": {"api_key": "e", "api_secret": "f", "passphrase": "g"},
                },
                audit_fn=fake_audit,
            )
            self.assertFalse(ok)
            self.assertTrue(any("API_SCOPE_BLOCKED:bybit" in f for f in failures))

            # Clean paper cycle
            cycle = runner.run_single_cycle(
                funding_quotes=[
                    VenueFundingQuote("binance", "SUIUSDT", -0.0002, 14_400, 3.20, 3.20),
                    VenueFundingQuote("bybit", "SUIUSDT", 0.00035, 14_400, 3.205, 3.20),
                ]
            )
            self.assertTrue(cycle["reconcile_ok"])
            self.assertGreaterEqual(len(cycle["eligible_carry_opps"]), 1)

    def test_vendor_prism_standalone_zero_coupling(self) -> None:
        import perp_alpha.vendor_prism.security.sovereign_vault  # noqa: F401
        import perp_alpha.vendor_prism.venues.perps.binance_perp  # noqa: F401
        import perp_alpha.vendor_prism.venues.perps.bybit_perp  # noqa: F401
        import perp_alpha.vendor_prism.venues.perps.okx_perp  # noqa: F401

        bad = [m for m in sys.modules if m.startswith(("quant_system", "sklearn"))]
        self.assertEqual(bad, [], f"Unwanted coupling leaked: {bad}")

    def test_three_venue_bridge_dry_run_and_kill_switch_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ks = Path(tmp) / "KILL_SWITCH"
            bridge = ThreeVenueExecutionBridge(kill_switch_path=ks, dry_run=True, max_leverage=3)
            rec = bridge.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT_MAKER", 0.05, 95000.0, False, "c1")
            self.assertTrue(rec.ok)
            self.assertGreater(rec.fee_usd, 0.0)

            # Engage KILL_SWITCH -> non-reduceOnly blocked, reduceOnly exit allowed!
            ks.write_text("STOP", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                bridge.place_carry_leg_order("bybit", "ETHUSDT", "BUY", "LIMIT_MAKER", 1.0, 3200.0, False, "c2")
            rec_exit = bridge.place_carry_leg_order("bybit", "ETHUSDT", "SELL", "MARKET", 1.0, 3200.0, True, "c3")
            self.assertTrue(rec_exit.ok)
            self.assertTrue(bridge.place_emergency_stop("okx", "SOLUSDT", "SELL", 10.0, 170.0))

    def test_daemon_24x7_loop_runs_cycles_and_emits_daily_digest(self) -> None:
        cfg = load_portfolio_config(Path(__file__).resolve().parents[1] / "config" / "portfolio_30k_template.yaml")
        now = [0.0]

        def fake_sleep(dt):
            now[0] += dt

        with tempfile.TemporaryDirectory() as tmp:
            runner = PerpAlphaRunner(config=cfg, runtime_dir=Path(tmp), live_mode=False)
            history = runner.run_daemon(
                max_cycles=3,
                reconcile_interval_sec=30.0,
                carry_scan_interval_sec=60.0,
                quote_provider=lambda: [
                    VenueFundingQuote("binance", "SOLUSDT", 0.0004, 28_800, 180.5, 180.4),
                    VenueFundingQuote("bybit", "SOLUSDT", 0.0001, 28_800, 180.4, 180.4),
                ],
                sleep_fn=fake_sleep,
                clock_fn=lambda: now[0],
            )
            self.assertEqual(len(history), 3)
            self.assertTrue(all(h["reconcile_ok"] for h in history))
            self.assertTrue(history[0].get("daily_digest_emitted", False))
            self.assertGreaterEqual(len(history[0]["eligible_carry_opps"]), 1)


if __name__ == "__main__":
    unittest.main()
