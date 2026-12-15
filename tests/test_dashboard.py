"""Hermetic socket-free tests for PerpAlpha loopback-only visual dashboard HTTP API & KILL safety."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.dashboard.server import build_overview_payload, make_dashboard_handler
from perp_alpha.execution.state_store import ExecutionStateStore


def _dispatch_handler(
    handler_cls: type,
    method: str,
    path: str,
    body_obj: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Invoke BaseHTTPRequestHandler in-memory without binding any TCP socket."""
    body_bytes = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
    inst = object.__new__(handler_cls)
    inst.path = path
    inst.command = method
    inst.request_version = "HTTP/1.1"
    inst.headers = {"Content-Length": str(len(body_bytes))}
    inst.rfile = io.BytesIO(body_bytes)
    inst.wfile = io.BytesIO()
    status_holder: list[int] = [200]
    resp_headers: dict[str, str] = {}

    inst.send_response = lambda code, *_a: status_holder.__setitem__(0, int(code))
    inst.send_header = lambda k, v: resp_headers.__setitem__(str(k), str(v))
    inst.end_headers = lambda: None

    if method == "GET":
        inst.do_GET()
    elif method == "POST":
        inst.do_POST()
    else:
        raise ValueError(method)
    return status_holder[0], resp_headers, inst.wfile.getvalue()


class TestDashboardServer(unittest.TestCase):
    def test_dashboard_html_overview_events_and_kill_brake(self) -> None:
        cfg_path = Path(__file__).resolve().parents[1] / "config" / "portfolio_30k_template.yaml"
        with tempfile.TemporaryDirectory() as tmp:
            rt = Path(tmp)
            store = ExecutionStateStore(rt / "perp_alpha.sqlite3")
            store.append_audit(
                "RUNNER_CYCLE",
                "INFO",
                {
                    "ts_utc": "2026-12-15T04:00:00+00:00",
                    "mode": "PAPER",
                    "cycle": 12,
                    "reconcile_ok": True,
                    "position_drifts": 0,
                    "eligible_carry_opps": [
                        {
                            "symbol": "SOLUSDT",
                            "mode": "CROSS_VENUE_PERP",
                            "long_venue": "bybit",
                            "short_venue": "binance",
                            "gross_apy_pct": 32.0,
                            "net_apy_on_capital_pct": 28.5,
                            "basis_spread_bps": 4.2,
                        }
                    ],
                },
            )
            (rt / "backtest-365d.json").write_text(
                json.dumps({"verdict": "PASS_FOR_PHASE3_MICRO_LIVE", "go_live_gates": {"zero_lookahead_passed": True}}),
                encoding="utf-8",
            )

            # Direct overview payload check
            ov_direct = build_overview_payload(runtime_dir=rt, config_path=cfg_path)
            self.assertEqual(ov_direct["mode"], "PAPER")
            self.assertEqual(len(ov_direct["carry_opportunities"]), 1)

            handler_cls = make_dashboard_handler(runtime_dir=rt, config_path=cfg_path)

            # 1) HTML page + CSP header
            st_html, hdrs, raw_html = _dispatch_handler(handler_cls, "GET", "/")
            self.assertEqual(st_html, 200)
            self.assertIn("PerpAlpha", raw_html.decode("utf-8"))
            self.assertIn("Content-Security-Policy", hdrs)

            # 2) /api/overview JSON
            st_ov, _, raw_ov = _dispatch_handler(handler_cls, "GET", "/api/overview")
            self.assertEqual(st_ov, 200)
            ov = json.loads(raw_ov.decode("utf-8"))
            self.assertFalse(ov["kill_switch"]["active"])
            self.assertEqual(ov["backtest_report"]["verdict"], "PASS_FOR_PHASE3_MICRO_LIVE")

            # 3) /api/events JSON
            st_ev, _, raw_ev = _dispatch_handler(handler_cls, "GET", "/api/events?limit=10")
            self.assertEqual(st_ev, 200)
            self.assertEqual(json.loads(raw_ev.decode("utf-8"))["total_events"], 1)

            # 4) POST /api/kill rejects missing/wrong confirmation
            st_bad, _, _ = _dispatch_handler(handler_cls, "POST", "/api/kill", {"confirm": "nope"})
            self.assertEqual(st_bad, 400)
            self.assertFalse((rt / "KILL_SWITCH").exists())

            # 5) POST /api/kill engages KILL_SWITCH on exact "KILL" (local admin mode)
            st_ok, _, raw_ok = _dispatch_handler(handler_cls, "POST", "/api/kill", {"confirm": "KILL"})
            self.assertEqual(st_ok, 200)
            self.assertTrue(json.loads(raw_ok.decode("utf-8"))["kill_switch_active"])
            self.assertTrue((rt / "KILL_SWITCH").exists())

            # 6) Public read-only mode physically blocks POST /api/kill with 403
            ro_cls = make_dashboard_handler(runtime_dir=rt, config_path=cfg_path, read_only=True)
            st_ro, _, raw_ro = _dispatch_handler(ro_cls, "POST", "/api/kill", {"confirm": "KILL"})
            self.assertEqual(st_ro, 403)
            self.assertEqual(json.loads(raw_ro.decode("utf-8"))["error"], "READ_ONLY_PUBLIC_MODE")
            st_ro_ov, _, raw_ro_ov = _dispatch_handler(ro_cls, "GET", "/api/overview")
            self.assertEqual(st_ro_ov, 200)
            self.assertTrue(json.loads(raw_ro_ov.decode("utf-8"))["read_only"])


if __name__ == "__main__":
    unittest.main()
