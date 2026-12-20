"""Hermetic unit tests for PerpAlpha <-> QuantGuard HTTP client & GuardedExecutionBridge."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import time
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from perp_alpha.execution.quant_guard_client import (
    GuardedExecutionBridge,
    QuantGuardClient,
    QuantGuardConfig,
)
from perp_alpha.execution.reconciler import reconcile_and_guard
from perp_alpha.execution.venue_bridge import ThreeVenueExecutionBridge
from perp_alpha.runner import PerpAlphaRunner, load_portfolio_config


class TestQuantGuardClientIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pa_qg_")
        self.tmp_dir = Path(self._tmp.name)
        self.ks_path = self.tmp_dir / "KILL_SWITCH"
        self.token = "qg_super_secret_cta_token_12345"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_gateway_execute_allow_filled_and_no_caller_quote_sent(self) -> None:
        captured: dict = {}

        def handler(req: httpx.Request) -> httpx.Response:
            captured["auth"] = req.headers.get("Authorization")
            captured["path"] = req.url.path
            captured["body"] = json.loads(req.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "actor": "agent:perp_alpha_cta",
                    "decision": {"action": "ALLOW", "reason_code": "ALL_LOCKS_PASSED"},
                    "execution": {
                        "ok": True,
                        "status": "FILLED",
                        "order_id": "paper_ord_42",
                        "fill_price": 100005.0,
                        "notional_usd": 500.0,
                    },
                },
            )

        client = QuantGuardClient(
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token, mode="gateway_execute"),
            transport=httpx.MockTransport(handler),
        )
        bridge = GuardedExecutionBridge(client=client, kill_switch_path=self.ks_path, max_leverage=2)
        try:
            rec = bridge.place_carry_leg_order(
                "binance:perp", "BTCUSDT", "BUY", "LIMIT_MAKER",
                0.005, 100000.0, False, "cid_cta_1", stop_loss_price=96500.0,
            )
        finally:
            client.close()

        self.assertTrue(rec.ok)
        self.assertEqual(rec.exchange_order_id, "paper_ord_42")
        self.assertAlmostEqual(rec.avg_price, 100005.0)
        self.assertEqual(captured["auth"], f"Bearer {self.token}")
        self.assertEqual(captured["path"], "/api/v1/orders")
        # Never sends caller-controlled actor, quote, or account
        self.assertNotIn("actor", captured["body"])
        self.assertNotIn("quote", captured["body"])
        self.assertNotIn("account", captured["body"])
        self.assertEqual(captured["body"]["venue"], "binance")
        self.assertEqual(captured["body"]["client_order_id"], "cid_cta_1")

    def test_hitl_hold_triggers_notification_and_returns_not_filled(self) -> None:
        notified: list[dict] = []

        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "decision": {
                        "action": "HOLD_FOR_HUMAN_APPROVAL",
                        "reason_code": "HITL_APPROVAL_REQUIRED",
                        "proposal_id": "prop_999",
                        "message": "Queued for TOTP approval",
                    },
                    "execution": None,
                },
            )

        client = QuantGuardClient(
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token),
            transport=httpx.MockTransport(handler),
        )
        bridge = GuardedExecutionBridge(
            client=client,
            kill_switch_path=self.ks_path,
            on_hitl_hold=lambda dec: notified.append(dec),
        )
        try:
            rec = bridge.place_carry_leg_order(
                "binance", "BTCUSDT", "BUY", "LIMIT", 0.025, 100000.0, False, "cid_hitl_1"
            )
        finally:
            client.close()

        self.assertFalse(rec.ok)
        self.assertEqual(rec.error, "HOLD_FOR_HUMAN_APPROVAL:prop_999")
        self.assertEqual(len(notified), 1)
        self.assertEqual(notified[0]["proposal_id"], "prop_999")

    def test_kill_switch_reject_syncs_local_file_and_local_ks_syncs_gateway(self) -> None:
        calls: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            calls.append(req.url.path)
            if req.url.path == "/api/v1/orders":
                return httpx.Response(
                    200,
                    json={
                        "ok": False,
                        "decision": {
                            "action": "REJECT",
                            "reason_code": "KILL_SWITCH_ACTIVE",
                            "message": "Remote KS armed",
                        },
                        "execution": None,
                    },
                )
            return httpx.Response(200, json={"ok": True, "kill_switch": {"active": True}})

        client = QuantGuardClient(
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token),
            transport=httpx.MockTransport(handler),
        )
        bridge = GuardedExecutionBridge(client=client, kill_switch_path=self.ks_path)
        try:
            rec1 = bridge.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100000.0, False, "cid_ks_1")
            self.assertFalse(rec1.ok)
            self.assertEqual(rec1.error, "REJECT:KILL_SWITCH_ACTIVE")
            self.assertTrue(self.ks_path.exists())

            # Next open order sees local KILL_SWITCH and calls /api/v1/kill
            rec2 = bridge.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100000.0, False, "cid_ks_2")
            self.assertFalse(rec2.ok)
            self.assertEqual(rec2.error, "KILL_SWITCH_ACTIVE")
            self.assertIn("/api/v1/kill", calls)
        finally:
            client.close()

    def test_fail_closed_on_401_403_network_error_and_token_redacted(self) -> None:
        inner = ThreeVenueExecutionBridge(kill_switch_path=self.ks_path, dry_run=True)

        # 403 must NOT retry and must NEVER fall back to inner_bridge
        attempts = [0]

        def h_403(req: httpx.Request) -> httpx.Response:
            attempts[0] += 1
            return httpx.Response(403, json={"ok": False, "error": "SCOPE_DENIED", "detail": self.token})

        c403 = QuantGuardClient(
            QuantGuardConfig(
                base_url="http://qg.local",
                bearer_token=self.token,
                mode="pretrade_gate",
                allow_unsafe_pretrade_gate=True,
            ),
            transport=httpx.MockTransport(h_403),
        )
        b403 = GuardedExecutionBridge(client=c403, kill_switch_path=self.ks_path, inner_bridge=inner)
        try:
            r403 = b403.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100000.0, False, "cid_403")
        finally:
            c403.close()
        self.assertFalse(r403.ok)
        self.assertEqual(attempts[0], 1)
        self.assertNotIn(self.token, r403.error)

        # Transient timeout with client_order_id retries ONCE and succeeds on attempt 2
        retry_count = [0]

        def h_retry(req: httpx.Request) -> httpx.Response:
            retry_count[0] += 1
            if retry_count[0] == 1:
                raise httpx.ReadTimeout(f"timeout with {self.token}", request=req)
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "decision": {"action": "ALLOW", "reason_code": "ALL_LOCKS_PASSED"},
                    "execution": {"ok": True, "status": "FILLED", "order_id": "ord_retry_ok", "fill_price": 100000.0, "notional_usd": 500.0},
                },
            )

        c_ret = QuantGuardClient(
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token, max_retries_idempotent=1),
            transport=httpx.MockTransport(h_retry),
        )
        b_ret = GuardedExecutionBridge(client=c_ret, kill_switch_path=self.ks_path)
        try:
            r_ok = b_ret.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100000.0, False, "cid_retry_1")
        finally:
            c_ret.close()
        self.assertTrue(r_ok.ok)
        self.assertEqual(retry_count[0], 2)
        self.assertEqual(r_ok.exchange_order_id, "ord_retry_ok")

    def test_pretrade_gate_delegates_to_inner_bridge_only_on_allow(self) -> None:
        inner = ThreeVenueExecutionBridge(kill_switch_path=self.ks_path, dry_run=True)

        def h_allow(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True, "decision": {"action": "ALLOW", "reason_code": "ALL_LOCKS_PASSED"}})

        with self.assertRaises(ValueError):
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token, mode="pretrade_gate")
        self.assertNotIn(self.token, repr(QuantGuardConfig(bearer_token=self.token)))

        c_ok = QuantGuardClient(
            QuantGuardConfig(
                base_url="http://qg.local",
                bearer_token=self.token,
                mode="pretrade_gate",
                allow_unsafe_pretrade_gate=True,
            ),
            transport=httpx.MockTransport(h_allow),
        )
        b_ok = GuardedExecutionBridge(client=c_ok, kill_switch_path=self.ks_path, inner_bridge=inner)
        try:
            rec = b_ok.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT_MAKER", 0.005, 100000.0, False, "cid_pg_1")
        finally:
            c_ok.close()
        self.assertTrue(rec.ok)
        self.assertTrue(rec.exchange_order_id.startswith("DRY_binance_"))

    def test_positions_snapshot_feeds_reconcile_and_guard(self) -> None:
        def h_pos(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "executor_mode": "PAPER",
                    "positions": [
                        {"venue": "binance", "symbol": "BTCUSDT", "side": "BUY", "qty": 0.005, "entry_price": 100000.0}
                    ],
                    "open_stops": [
                        {"venue": "binance", "symbol": "BTCUSDT", "side": "SELL", "qty": 0.005, "trigger_price": 96500.0}
                    ],
                },
            )

        client = QuantGuardClient(
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token),
            transport=httpx.MockTransport(h_pos),
        )
        bridge = GuardedExecutionBridge(client=client, kill_switch_path=self.ks_path)
        try:
            positions, stops, health = bridge.fetch_exchange_snapshot()
        finally:
            client.close()

        self.assertEqual(len(positions), 1)
        self.assertEqual(positions[0].side, "LONG")
        self.assertEqual(len(stops), 1)
        report = reconcile_and_guard(
            expected_positions=positions,
            actual_positions=positions,
            active_stops=stops,
            venue_health=health,
            place_emergency_stop_fn=lambda *a: True,
        )
        self.assertTrue(report.ok)
        self.assertEqual(report.missing_stops, [])

    def test_end_to_end_wire_compatibility_with_real_quant_guard_handler(self) -> None:
        """Exercise real QuantGuard HTTP handler in-process (zero sockets) via MockTransport."""
        qg_src = ROOT.parent / "quant_guard" / "src"
        if not qg_src.exists():
            self.skipTest("Sibling quant_guard repo not present")
        sys.path.insert(0, str(qg_src))

        from quant_guard.auth import ClientRecord, ClientRegistry, hash_token
        from quant_guard.execution.router import ExecutionRouter, PaperExecutor, PaperLedger
        from quant_guard.firewall.order_firewall import MarketQuote, OrderFirewall
        from quant_guard.firewall.proposal_store import ProposalStore
        from quant_guard.gateway.http_server import GatewayContext, create_handler_class
        from quant_guard.market.provider import StaticMarketData
        from quant_guard.policy import load_policy

        store = ProposalStore(self.tmp_dir / "qg_e2e.db", hmac_key="e2e-wire-hmac-key")
        try:
            fw = OrderFirewall(load_policy(), store)
            now = time.time()
            md = StaticMarketData({"BTCUSDT": MarketQuote("BTCUSDT", 99995.0, 100005.0, 100000.0, now - 0.5, 0.0001)})
            ledger = PaperLedger(store, initial_equity_usd=10_000.0, market_data=md)
            router = ExecutionRouter(firewall=fw, market_data=md, account_provider=ledger, executor=PaperExecutor(ledger))
            reg = ClientRegistry([
                ClientRecord("pa-cta", "agent:perp_alpha_cta", "agent", frozenset({"evaluate", "submit", "kill", "read_status"}), hash_token(self.token))
            ])
            h_cls = create_handler_class(
                GatewayContext(firewall=fw, read_only=False, clients=reg, router=router, ledger=ledger, executor_mode="PAPER", market_data_mode="STATIC")
            )

            def dispatch_transport(request: httpx.Request) -> httpx.Response:
                handler = object.__new__(h_cls)
                handler.path = request.url.raw_path.decode("ascii")
                handler.command = request.method
                handler.request_version = "HTTP/1.1"
                handler.client_address = ("127.0.0.1", 0)
                handler.close_connection = True
                raw = request.content or b""
                hdrs = Message()
                for k, v in request.headers.items():
                    hdrs[k] = v
                if raw:
                    hdrs["Content-Length"] = str(len(raw))
                handler.headers = hdrs
                handler.rfile = io.BytesIO(raw)
                handler.wfile = io.BytesIO()
                status_box = [200]
                resp_hdrs: dict[str, str] = {}
                handler.send_response = lambda code, msg=None: status_box.__setitem__(0, int(code))
                handler.send_header = lambda k, v: resp_hdrs.__setitem__(k, v)
                handler.end_headers = lambda: None
                if request.method == "GET":
                    handler.do_GET()
                else:
                    handler.do_POST()
                return httpx.Response(status_box[0], headers=resp_hdrs, content=handler.wfile.getvalue())

            client = QuantGuardClient(
                QuantGuardConfig(base_url="http://quant-guard:8790", bearer_token=self.token),
                transport=httpx.MockTransport(dispatch_transport),
            )
            bridge = GuardedExecutionBridge(client=client, kill_switch_path=self.ks_path, max_leverage=2)
            try:
                self.assertTrue(client.healthz())
                rec = bridge.place_carry_leg_order(
                    "binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100020.0, False, "cid_e2e_wire_1", stop_loss_price=96500.0
                )
                self.assertTrue(rec.ok, msg=f"Unexpected error: {rec.error}")
                self.assertAlmostEqual(rec.avg_price, 100005.0)
                positions, stops, _ = bridge.fetch_exchange_snapshot()
                self.assertEqual(len(positions), 1)
                self.assertEqual(len(stops), 1)

                # Now exercise HOLD -> local symbol pause -> reconcile PENDING -> approve -> reconcile APPROVED
                rec_hold = bridge.place_carry_leg_order(
                    "binance", "BTCUSDT", "BUY", "LIMIT", 0.025, 100020.0, False, "cid_e2e_hold_1", stop_loss_price=96500.0
                )
                self.assertFalse(rec_hold.ok)
                self.assertTrue(rec_hold.error.startswith("HOLD_FOR_HUMAN_APPROVAL:"))
                pid = rec_hold.error.split(":", 1)[1]
                self.assertTrue(bridge.has_pending_hold("binance", "BTCUSDT"))

                # Second new open on same symbol is blocked locally while HOLD is pending
                rec_paused = bridge.place_carry_leg_order(
                    "binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100020.0, False, "cid_e2e_hold_2", stop_loss_price=96500.0
                )
                self.assertFalse(rec_paused.ok)
                self.assertEqual(rec_paused.error, f"SYMBOL_HOLD_PENDING:{pid}")

                # Reconcile while still PENDING -> remains paused
                ev_pending = bridge.reconcile_pending_holds()
                self.assertEqual(len(ev_pending), 1)
                self.assertEqual(ev_pending[0]["status"], "PENDING")
                self.assertTrue(bridge.has_pending_hold("binance", "BTCUSDT"))

                # Operator approves proposal -> gateway executes it
                app_res = router.decide_and_execute_proposal(
                    proposal_id=pid,
                    approve=True,
                    approver="human:operator",
                    require_totp=False,
                    note="e2e test approve",
                )
                self.assertTrue(app_res["ok"])

                # Reconcile via real GET /api/v1/proposals?proposal_id=<pid> -> unlocks
                ev_done = bridge.reconcile_pending_holds()
                self.assertEqual(len(ev_done), 1)
                self.assertEqual(ev_done[0]["status"], "APPROVED")
                self.assertTrue(ev_done[0]["executed"])
                self.assertFalse(bridge.has_pending_hold("binance", "BTCUSDT"))

                self.assertTrue(store.verify_audit_chain()["ok"])
            finally:
                client.close()
        finally:
            store.close()

    def test_hold_pauses_symbol_allows_reduce_only_and_reconciles_to_unlock(self) -> None:
        proposal_state = {"status": "PENDING", "executed": False, "fail_network": False}
        order_calls: list[dict] = []

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/api/v1/orders":
                body = json.loads(req.content.decode("utf-8"))
                order_calls.append(body)
                if body.get("reduce_only"):
                    return httpx.Response(
                        200,
                        json={
                            "ok": True,
                            "decision": {"action": "ALLOW_REDUCE_ONLY_ESCAPE", "reason_code": "REDUCE_ONLY_ESCAPE"},
                            "execution": {"ok": True, "status": "FILLED", "order_id": "ord_ro_1", "fill_price": 100000.0},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "ok": True,
                        "decision": {
                            "action": "HOLD_FOR_HUMAN_APPROVAL",
                            "reason_code": "HITL_APPROVAL_REQUIRED",
                            "proposal_id": "prop_hold_42",
                        },
                        "execution": None,
                    },
                )
            if req.url.path == "/api/v1/proposals":
                if proposal_state["fail_network"]:
                    raise httpx.ConnectError("gateway down", request=req)
                return httpx.Response(
                    200,
                    json={
                        "ok": True,
                        "proposal": {
                            "proposal_id": "prop_hold_42",
                            "status": proposal_state["status"],
                            "executed": proposal_state["executed"],
                            "decision_note": "operator action",
                        },
                    },
                )
            return httpx.Response(404, json={"ok": False})

        client = QuantGuardClient(
            QuantGuardConfig(base_url="http://qg.local", bearer_token=self.token),
            transport=httpx.MockTransport(handler),
        )
        bridge = GuardedExecutionBridge(client=client, kill_switch_path=self.ks_path)
        try:
            # 1. First open triggers HOLD and records pending hold
            r1 = bridge.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT", 0.025, 100000.0, False, "cid_h1")
            self.assertFalse(r1.ok)
            self.assertEqual(r1.error, "HOLD_FOR_HUMAN_APPROVAL:prop_hold_42")
            self.assertTrue(bridge.has_pending_hold("binance", "BTCUSDT"))

            # 2. Second non-reduce-only open on same symbol is blocked locally (no extra HTTP call)
            r2 = bridge.place_carry_leg_order("binance", "BTCUSDT", "BUY", "LIMIT", 0.005, 100000.0, False, "cid_h2")
            self.assertFalse(r2.ok)
            self.assertEqual(r2.error, "SYMBOL_HOLD_PENDING:prop_hold_42")
            self.assertEqual(len(order_calls), 1)

            # 3. reduce_only=True escape hatch MUST bypass local HOLD pause
            r3 = bridge.place_carry_leg_order("binance", "BTCUSDT", "SELL", "MARKET", 0.005, 100000.0, True, "cid_ro")
            self.assertTrue(r3.ok)
            self.assertEqual(r3.exchange_order_id, "ord_ro_1")
            self.assertEqual(len(order_calls), 2)

            # 4. Reconcile while PENDING -> stays paused
            ev1 = bridge.reconcile_pending_holds()
            self.assertEqual(ev1[0]["status"], "PENDING")
            self.assertTrue(bridge.has_pending_hold("binance", "BTCUSDT"))

            # 5. Reconcile when gateway unreachable -> fail-closed, stays paused
            proposal_state["fail_network"] = True
            ev2 = bridge.reconcile_pending_holds()
            self.assertEqual(ev2[0]["status"], "UNREACHABLE")
            self.assertTrue(bridge.has_pending_hold("binance", "BTCUSDT"))

            # 6. Reconcile when REJECTED -> unlocks symbol
            proposal_state["fail_network"] = False
            proposal_state["status"] = "REJECTED"
            ev3 = bridge.reconcile_pending_holds()
            self.assertEqual(ev3[0]["status"], "REJECTED")
            self.assertFalse(bridge.has_pending_hold("binance", "BTCUSDT"))
        finally:
            client.close()

    def test_runner_daemon_switch_default_off_and_fail_closed(self) -> None:
        tpl_cfg = load_portfolio_config(ROOT / "config" / "portfolio_30k_template.yaml")
        self.assertFalse(tpl_cfg["quant_guard"]["enabled"])
        self.assertGreaterEqual(float(tpl_cfg["quant_guard"]["timeout_sec"]), 15.0)
        self.assertGreaterEqual(QuantGuardConfig().timeout_sec, 15.0)

        # Default OFF: even if URL & TOKEN exist in env, runner stays on ThreeVenueExecutionBridge
        with patch.dict(
            os.environ,
            {
                "QUANT_GUARD_URL": "http://127.0.0.1:8790",
                "QUANT_GUARD_TOKEN": self.token,
                "QUANT_GUARD_ENABLED": "",
            },
            clear=False,
        ):
            runner_off = PerpAlphaRunner(config=tpl_cfg, runtime_dir=self.tmp_dir / "rt_off", live_mode=False)
            self.assertIsInstance(runner_off.bridge, ThreeVenueExecutionBridge)

        # Enabled in config WITHOUT token -> fail-closed RuntimeError
        cfg_on = {**tpl_cfg, "quant_guard": {**tpl_cfg["quant_guard"], "enabled": True}}
        with patch.dict(os.environ, {"QUANT_GUARD_TOKEN": "", "QUANT_GUARD_ENABLED": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                PerpAlphaRunner(config=cfg_on, runtime_dir=self.tmp_dir / "rt_fail", live_mode=False)

        # Enabled in config WITH token -> GuardedExecutionBridge is wired
        with patch.dict(os.environ, {"QUANT_GUARD_TOKEN": self.token, "QUANT_GUARD_ENABLED": ""}, clear=False):
            runner_on = PerpAlphaRunner(config=cfg_on, runtime_dir=self.tmp_dir / "rt_on", live_mode=False)
            try:
                self.assertIsInstance(runner_on.bridge, GuardedExecutionBridge)
                self.assertEqual(runner_on.bridge.pending_holds, {})
            finally:
                runner_on.bridge.client.close()


if __name__ == "__main__":
    unittest.main()
