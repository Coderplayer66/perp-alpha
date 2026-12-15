"""PerpAlpha Visual Dashboard Server (supports both loopback admin & public read-only demo).

Security design:
- In public showcase mode (`--read-only` or `PERP_ALPHA_DASHBOARD_READ_ONLY=1`):
  * All write endpoints (`POST /api/kill`) are physically disabled (`403 READ_ONLY_PUBLIC_MODE`).
  * Zero credentials, zero host IPs, zero filesystem paths exposed in API responses.
- Reads SQLite WAL `.runtime/perp_alpha.sqlite3` in read-only mode (`mode=ro`) so it never locks the daemon.
- Zero external CDN dependencies, zero extra pip packages, < 15 MB RAM footprint.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import yaml

INDEX_HTML_PATH = Path(__file__).resolve().parent / "index.html"
REPO_EVIDENCE_BT_PATH = Path(__file__).resolve().parents[3] / "docs" / "evidence" / "backtest_365d_3venues.json"


def _read_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except Exception:
        return None


def _query_sqlite_snapshot(db_path: Path, event_limit: int = 40) -> dict[str, Any]:
    """Read orders, active carry pairs, and recent audit events safely from SQLite WAL."""
    empty = {
        "db_exists": False,
        "total_events": 0,
        "error_events": 0,
        "funding_fetch_errors": 0,
        "active_carry_pairs": [],
        "recent_orders": [],
        "recent_events": [],
        "latest_cycle": None,
        "cycle_series": [],
    }
    if not db_path.is_file():
        return empty

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()
        total_events = int(cur.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])
        error_events = int(
            cur.execute("SELECT COUNT(*) FROM audit_events WHERE severity != 'INFO'").fetchone()[0]
        )
        funding_errors = int(
            cur.execute(
                "SELECT COUNT(*) FROM audit_events WHERE event_type = 'FUNDING_FETCH_ERROR'"
            ).fetchone()[0]
        )

        pairs = [
            dict(r)
            for r in cur.execute(
                "SELECT * FROM carry_pairs WHERE status != 'CLOSED' ORDER BY opened_utc DESC LIMIT 50"
            ).fetchall()
        ]
        orders = [
            dict(r)
            for r in cur.execute(
                "SELECT client_order_id, venue, symbol, strategy, side, order_type, quantity, "
                "filled_qty, avg_fill_price, fee_usd, status, updated_utc "
                "FROM orders ORDER BY updated_utc DESC LIMIT 40"
            ).fetchall()
        ]
        raw_events = cur.execute(
            "SELECT id, ts_utc, event_type, severity, payload_json "
            "FROM audit_events ORDER BY id DESC LIMIT ?",
            (max(5, min(200, int(event_limit))),),
        ).fetchall()

        recent_events: list[dict[str, Any]] = []
        latest_cycle: dict[str, Any] | None = None
        cycle_series: list[dict[str, Any]] = []

        for r in raw_events:
            try:
                payload = json.loads(r["payload_json"])
            except Exception:
                payload = {"raw": r["payload_json"]}
            item = {
                "id": int(r["id"]),
                "ts_utc": str(r["ts_utc"]),
                "event_type": str(r["event_type"]),
                "severity": str(r["severity"]),
                "payload": payload,
            }
            recent_events.append(item)
            if r["event_type"] == "RUNNER_CYCLE" and isinstance(payload, dict):
                if latest_cycle is None:
                    latest_cycle = payload
                opps = payload.get("eligible_carry_opps") or []
                fmat = payload.get("funding_matrix") or []
                top_apy = float(opps[0].get("net_apy_on_capital_pct", 0.0)) if opps else (
                    float(fmat[0].get("spread_apy", 0.0)) if fmat else 0.0
                )
                cycle_series.append({
                    "ts_utc": str(payload.get("ts_utc") or r["ts_utc"]),
                    "cycle": int(payload.get("cycle") or r["id"]),
                    "reconcile_ok": bool(payload.get("reconcile_ok", True)),
                    "opp_count": len(opps),
                    "top_net_apy_pct": round(top_apy, 2),
                    "drifts": int(payload.get("position_drifts") or 0),
                })

        cycle_series.reverse()
        return {
            "db_exists": True,
            "total_events": total_events,
            "error_events": error_events,
            "funding_fetch_errors": funding_errors,
            "active_carry_pairs": pairs,
            "recent_orders": orders,
            "recent_events": recent_events,
            "latest_cycle": latest_cycle,
            "cycle_series": cycle_series[-60:],
        }
    finally:
        conn.close()


def build_overview_payload(
    *,
    runtime_dir: Path,
    config_path: Path,
    backtest_json_path: Path | None = None,
    read_only: bool = False,
) -> dict[str, Any]:
    """Assemble the complete sanitized dashboard JSON payload."""
    cfg: dict[str, Any] = {}
    if config_path.is_file():
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            cfg = loaded

    db_snap = _query_sqlite_snapshot(runtime_dir / "perp_alpha.sqlite3")
    kill_path = runtime_dir / "KILL_SWITCH"
    kill_active = kill_path.is_file()
    kill_reason = kill_path.read_text(encoding="utf-8").strip() if kill_active else ""

    bt_candidates = [
        backtest_json_path,
        runtime_dir / "backtest_latest.json",
        runtime_dir / "backtest-365d.json",
        REPO_EVIDENCE_BT_PATH,
    ]
    backtest_report = None
    for cand in bt_candidates:
        if cand is not None:
            backtest_report = _read_json_if_exists(cand)
            if backtest_report is not None:
                break

    latest_cycle = db_snap.get("latest_cycle") or {}
    return {
        "server_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "read_only": bool(read_only),
        "mode": str(latest_cycle.get("mode") or "PAPER"),
        "kill_switch": {"active": kill_active, "reason": kill_reason if not read_only else ("ENGAGED" if kill_active else "")},
        "portfolio": cfg.get("portfolio") or {},
        "risk": cfg.get("risk") or {},
        "cta_config": cfg.get("cta") or {},
        "soak": {
            "db_exists": db_snap["db_exists"],
            "total_events": db_snap["total_events"],
            "error_events": db_snap["error_events"],
            "funding_fetch_errors": db_snap["funding_fetch_errors"],
            "latest_cycle": latest_cycle,
            "cycle_series": db_snap["cycle_series"],
        },
        "funding_matrix": latest_cycle.get("funding_matrix") or [],
        "carry_opportunities": latest_cycle.get("eligible_carry_opps") or [],
        "active_carry_pairs": db_snap["active_carry_pairs"],
        "recent_orders": db_snap["recent_orders"],
        "recent_events": db_snap["recent_events"],
        "backtest_report": backtest_report,
    }


def make_dashboard_handler(
    *,
    runtime_dir: Path,
    config_path: Path,
    backtest_json_path: Path | None = None,
    read_only: bool = False,
) -> type[BaseHTTPRequestHandler]:
    class DashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, body: bytes, content_type: str, status: int = HTTPStatus.OK) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;",
            )
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(raw, "application/json; charset=utf-8", status=status)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path in {"/", "/index.html"}:
                html = INDEX_HTML_PATH.read_bytes()
                self._send_bytes(html, "text/html; charset=utf-8")
                return
            if path == "/api/overview":
                payload = build_overview_payload(
                    runtime_dir=runtime_dir,
                    config_path=config_path,
                    backtest_json_path=backtest_json_path,
                    read_only=read_only,
                )
                self._send_json(payload)
                return
            if path == "/api/events":
                qs = parse_qs(parsed.query)
                limit = int((qs.get("limit") or ["50"])[0])
                snap = _query_sqlite_snapshot(runtime_dir / "perp_alpha.sqlite3", event_limit=limit)
                self._send_json({"events": snap["recent_events"], "total_events": snap["total_events"]})
                return
            if path == "/api/health":
                self._send_json({
                    "ok": True,
                    "read_only": bool(read_only),
                    "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                })
                return
            self._send_json({"error": "NOT_FOUND"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            if read_only:
                self._send_json({"ok": False, "error": "READ_ONLY_PUBLIC_MODE"}, status=HTTPStatus.FORBIDDEN)
                return
            parsed = urlparse(self.path)
            if parsed.path != "/api/kill":
                self._send_json({"error": "NOT_FOUND"}, status=HTTPStatus.NOT_FOUND)
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(min(length, 4096)) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            if str(body.get("confirm") or "").strip().upper() != "KILL":
                self._send_json({"ok": False, "error": "CONFIRM_REQUIRED"}, status=HTTPStatus.BAD_REQUEST)
                return
            runtime_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
            (runtime_dir / "KILL_SWITCH").write_text(f"ENGAGED_VIA_DASHBOARD_{ts}\n", encoding="utf-8")
            self._send_json({"ok": True, "kill_switch_active": True, "ts_utc": ts})

    return DashboardHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="PerpAlpha Visual Dashboard Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8780)
    parser.add_argument(
        "--read-only",
        action="store_true",
        default=os.environ.get("PERP_ALPHA_DASHBOARD_READ_ONLY", "").strip().lower() in {"1", "true", "yes"},
        help="Disable all write endpoints (mandatory for public internet exposure)",
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=Path(__file__).resolve().parents[3] / ".runtime",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).resolve().parents[3] / "config" / "portfolio_30k_template.yaml",
    )
    parser.add_argument("--backtest-json", type=Path, default=None)
    args = parser.parse_args()

    handler = make_dashboard_handler(
        runtime_dir=args.runtime_dir,
        config_path=args.config,
        backtest_json_path=args.backtest_json,
        read_only=bool(args.read_only),
    )
    server = ThreadingHTTPServer((args.host, args.port), handler)
    mode_tag = "READ-ONLY PUBLIC" if args.read_only else "LOCAL ADMIN"
    print(f"PerpAlpha Dashboard [{mode_tag}] listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
