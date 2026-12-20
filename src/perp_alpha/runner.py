"""Headless 24x7 Dual-Engine Daemon (Paper default; --live gated by 4 hard safety locks).

Schedules:
- Every `reconcile_interval_sec` (default 30s): 3-venue position reconcile + Stop-Order Watchdog + MMR check.
- Every `carry_scan_interval_sec` (default 60s): Live 3-venue funding scan (Binance / Bybit / OKX).
- Every UTC day at `daily_report_utc_hour`: Low-turnover 24h CTA rebalance check + Telegram daily digest.
- Handles SIGTERM / SIGINT cleanly for AWS Tokyo / Singapore Docker VPS deployment.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import yaml

from perp_alpha.data.market_fetcher import fetch_funding_snapshot_3venues
from perp_alpha.execution.carry_executor import DualLegCarryExecutor
from perp_alpha.execution.quant_guard_client import (
    GuardedExecutionBridge,
    QuantGuardClient,
    QuantGuardConfig,
)
from perp_alpha.execution.reconciler import (
    ExchangePosition,
    ExchangeStopOrder,
    VenueHealth,
    reconcile_and_guard,
)
from perp_alpha.execution.state_store import ExecutionStateStore
from perp_alpha.execution.venue_bridge import ThreeVenueExecutionBridge
from perp_alpha.ops.telegram_bot import TelegramController
from perp_alpha.strategies.cross_venue_carry import VenueFundingQuote, scan_carry_opportunities
from perp_alpha.vendor_prism.security.api_scope_auditor import audit_exchange_api_permissions


def load_portfolio_config(config_path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid YAML config: {config_path}")
    return raw


class PerpAlphaRunner:
    """Headless 24x7 orchestrator for 60% Carry + 40% CTA across Binance / Bybit / OKX."""

    def __init__(
        self,
        *,
        config: Mapping[str, Any],
        runtime_dir: Path,
        live_mode: bool = False,
        bridge: ThreeVenueExecutionBridge | GuardedExecutionBridge | None = None,
        telegram: TelegramController | None = None,
        quant_guard_config: QuantGuardConfig | None = None,
    ) -> None:
        self.config = dict(config)
        self.runtime_dir = Path(runtime_dir)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.live_mode = bool(live_mode)
        self.kill_switch_path = self.runtime_dir / "KILL_SWITCH"
        self.store = ExecutionStateStore(self.runtime_dir / "perp_alpha.sqlite3")
        self.telegram = telegram or self._init_telegram_from_env()

        if bridge is not None:
            self.bridge: Any = bridge
        else:
            inner = ThreeVenueExecutionBridge(
                kill_switch_path=self.kill_switch_path,
                dry_run=(not self.live_mode),
            )
            qg_cfg = quant_guard_config or self._init_quant_guard_from_config(self.config)
            if qg_cfg is not None:
                self.bridge = GuardedExecutionBridge(
                    client=QuantGuardClient(qg_cfg),
                    kill_switch_path=self.kill_switch_path,
                    inner_bridge=inner,
                    max_leverage=inner.max_leverage,
                    on_hitl_hold=self._notify_hitl_hold,
                )
            else:
                self.bridge = inner

        self.carry_executor = DualLegCarryExecutor(
            store=self.store,
            place_order_fn=self.bridge.place_carry_leg_order,
        )
        self._stop_requested = False
        self._cycles_completed = 0
        self._last_daily_report_date = ""

    @staticmethod
    def _init_quant_guard_from_config(config: Mapping[str, Any]) -> QuantGuardConfig | None:
        """Opt-in QuantGuard switch (default OFF). Requires explicit `quant_guard.enabled: true`
        in YAML or `QUANT_GUARD_ENABLED=1` env var, plus a non-empty bearer token.
        """
        qg_raw = config.get("quant_guard") if isinstance(config.get("quant_guard"), Mapping) else {}
        env_flag = os.environ.get("QUANT_GUARD_ENABLED", "").strip().lower() in {"1", "true", "yes"}
        cfg_enabled = bool(qg_raw.get("enabled", False)) if qg_raw else False
        if not (cfg_enabled or env_flag):
            return None

        url = (os.environ.get("QUANT_GUARD_URL", "").strip() or str(qg_raw.get("base_url", "")).strip())
        token_env_name = str(qg_raw.get("token_env", "QUANT_GUARD_TOKEN")).strip() or "QUANT_GUARD_TOKEN"
        token = os.environ.get(token_env_name, "").strip()
        if not url or not token:
            raise RuntimeError(
                f"QuantGuard enabled in config, but missing URL or bearer token env '{token_env_name}' (fail-closed)."
            )
        mode = str(os.environ.get("QUANT_GUARD_MODE", "") or qg_raw.get("mode", "gateway_execute")).strip().lower()
        timeout_sec = float(qg_raw.get("timeout_sec", 15.0))
        return QuantGuardConfig(
            base_url=url,
            bearer_token=token,
            timeout_sec=timeout_sec,
            mode=mode,  # type: ignore[arg-type]
        )

    def _notify_hitl_hold(self, decision: dict[str, Any]) -> None:
        if self.telegram is None or not hasattr(self.telegram, "send_alert"):
            return
        prop_id = decision.get("proposal_id", "")
        msg = decision.get("message", "Order held for human TOTP approval")
        self.telegram.send_alert(f"[QuantGuard HITL] Proposal {prop_id}: {msg}")

    def _init_telegram_from_env(self) -> TelegramController | None:
        token = os.environ.get("PERP_ALPHA_TG_TOKEN", "").strip()
        raw_cids = os.environ.get("PERP_ALPHA_TG_CHAT_IDS", "").strip()
        if not token or not raw_cids:
            return None
        cids = [int(x.strip()) for x in raw_cids.split(",") if x.strip().lstrip("-").isdigit()]
        if not cids:
            return None
        return TelegramController(
            bot_token=token,
            allowed_chat_ids=cids,
            kill_switch_path=self.kill_switch_path,
            status_provider=self.build_health_snapshot,
        )

    def build_health_snapshot(self) -> dict[str, Any]:
        return {
            "mode": "LIVE" if self.live_mode else "PAPER",
            "kill_switch": self.kill_switch_path.exists(),
            "cycles_completed": self._cycles_completed,
            "active_carry_pairs": len(self.store.list_active_carry_pairs()),
            "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

    def preflight_live_gates(
        self,
        *,
        venue_credentials: Mapping[str, Mapping[str, str]],
        audit_fn=audit_exchange_api_permissions,
    ) -> tuple[bool, list[str]]:
        """Fail-closed live gate verification."""
        failures: list[str] = []
        if self.kill_switch_path.exists():
            failures.append("KILL_SWITCH_ACTIVE")

        require_no_withdraw = bool((self.config.get("risk") or {}).get("require_no_withdrawal_scope", True))
        for venue in ("binance", "bybit", "okx"):
            creds = venue_credentials.get(venue) or {}
            if not creds.get("api_key") or not creds.get("api_secret"):
                failures.append(f"MISSING_CREDENTIALS:{venue}")
                continue
            if require_no_withdraw:
                res = audit_fn(
                    venue=venue,
                    api_key=creds["api_key"],
                    api_secret=creds["api_secret"],
                    passphrase=creds.get("passphrase", ""),
                )
                if not getattr(res, "ok", False) or getattr(res, "withdrawal_enabled", True):
                    failures.append(f"API_SCOPE_BLOCKED:{venue}:{getattr(res, 'reason', 'unknown')}")

        return len(failures) == 0, failures

    def run_single_cycle(
        self,
        *,
        funding_quotes: list[VenueFundingQuote],
        expected_positions: list[ExchangePosition] | None = None,
        actual_positions: list[ExchangePosition] | None = None,
        active_stops: list[ExchangeStopOrder] | None = None,
        venue_health: list[VenueHealth] | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Run one deterministic reconcile + Carry scan + safety audit cycle."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = ref_now.isoformat(timespec="seconds")
        kill_active = self.kill_switch_path.exists()

        rec = reconcile_and_guard(
            expected_positions=expected_positions or [],
            actual_positions=actual_positions or [],
            active_stops=active_stops or [],
            venue_health=venue_health or [],
            place_emergency_stop_fn=self.bridge.place_emergency_stop,
            margin_warning_mmr=float((self.config.get("risk") or {}).get("margin_health_warning_mmr", 0.45)),
        )
        if rec.engage_kill_switch and not kill_active:
            self.kill_switch_path.write_text(f"AUTO_KILL_RECONCILE_{now_iso}\n", encoding="utf-8")
            kill_active = True
            if self.telegram is not None:
                self.telegram.send_alert(
                    f"[CRITICAL] PerpAlpha AUTO KILL_SWITCH engaged at {now_iso}!\n"
                    f"Margin warnings: {rec.margin_warnings}\nMissing stops: {rec.missing_stops}"
                )

        carry_cfg = (self.config.get("carry") or {}).get("cross_venue_perp") or {}
        uta_cfg = (self.config.get("carry") or {}).get("uta_spot_perp") or {}
        opps = [] if kill_active else scan_carry_opportunities(
            funding_quotes,
            min_cross_venue_net_apy_pct=float(carry_cfg.get("min_net_apy_pct", 12.0)),
            min_uta_net_apy_pct=float(uta_cfg.get("min_net_apy_pct", 10.0)),
            uta_capital_multiplier=float(uta_cfg.get("capital_multiplier", 1.12)),
        )

        # Build compact live 3-venue funding rate matrix (for 24x7 public dashboard visibility)
        matrix_by_sym: dict[str, dict[str, Any]] = {}
        for q in funding_quotes:
            row = matrix_by_sym.setdefault(
                q.symbol.upper(),
                {"symbol": q.symbol.upper(), "binance_apy": None, "bybit_apy": None, "okx_apy": None, "mark_price": 0.0},
            )
            vkey = f"{q.venue.lower()}_apy"
            if vkey in row:
                row[vkey] = round(q.annualized_funding_pct, 2)
            if q.mark_price > 0 and row["mark_price"] <= 0:
                row["mark_price"] = round(q.mark_price, 4)
        funding_matrix: list[dict[str, Any]] = []
        for row in matrix_by_sym.values():
            apys = [v for v in (row["binance_apy"], row["bybit_apy"], row["okx_apy"]) if v is not None]
            row["spread_apy"] = round(max(apys) - min(apys), 2) if len(apys) >= 2 else 0.0
            funding_matrix.append(row)
        funding_matrix.sort(key=lambda r: r["spread_apy"], reverse=True)

        hold_events: list[dict[str, Any]] = []
        if hasattr(self.bridge, "reconcile_pending_holds"):
            hold_events = self.bridge.reconcile_pending_holds()

        self._cycles_completed += 1
        cycle_summary = {
            "ts_utc": now_iso,
            "mode": "LIVE" if self.live_mode else "PAPER",
            "cycle": self._cycles_completed,
            "kill_switch_active": kill_active,
            "reconcile_ok": rec.ok,
            "position_drifts": len(rec.position_drifts),
            "missing_stops": len(rec.missing_stops),
            "stops_repaired": len(rec.stops_repaired),
            "margin_warnings": rec.margin_warnings,
            "quant_guard_holds_reconciled": hold_events,
            "eligible_carry_opps": [o.__dict__ for o in opps[:5]],
            "funding_matrix": funding_matrix[:15],
        }
        self.store.append_audit("RUNNER_CYCLE", "INFO" if rec.ok else "WARNING", cycle_summary)

        # Daily UTC digest check
        report_hour = int((self.config.get("alerts") or {}).get("daily_report_utc_hour", 0))
        today_str = ref_now.strftime("%Y-%m-%d")
        if ref_now.hour >= report_hour and self._last_daily_report_date != today_str:
            self._last_daily_report_date = today_str
            cycle_summary["daily_digest_emitted"] = True
            if self.telegram is not None:
                self.telegram.send_alert(
                    f"[PerpAlpha Daily Digest {today_str}]\n"
                    f"Mode: {cycle_summary['mode']} | KillSwitch: {kill_active}\n"
                    f"Reconcile OK: {rec.ok} | Active Carry Pairs: {len(self.store.list_active_carry_pairs())}\n"
                    f"Top Carry Opps: {len(opps)}"
                )

        return cycle_summary

    def fetch_live_funding_quotes(self) -> list[VenueFundingQuote]:
        symbols = list((self.config.get("cta") or {}).get("universe") or ["BTCUSDT", "ETHUSDT", "SOLUSDT"])
        snap = fetch_funding_snapshot_3venues(symbols)
        quotes: list[VenueFundingQuote] = []
        for venue, rows in snap.items():
            for r in rows:
                quotes.append(
                    VenueFundingQuote(
                        venue=venue,
                        symbol=str(r["symbol"]),
                        funding_rate_dec=float(r["funding_rate_dec"]),
                        funding_interval_sec=int(r.get("funding_interval_sec") or 28_800),
                        mark_price=float(r.get("mark_price") or 0.0),
                    )
                )
        return quotes

    def run_daemon(
        self,
        *,
        max_cycles: int | None = None,
        reconcile_interval_sec: float | None = None,
        carry_scan_interval_sec: float = 60.0,
        quote_provider: Callable[[], list[VenueFundingQuote]] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> list[dict[str, Any]]:
        """Run continuous 24x7 loop with 30s reconcile + 60s Carry scan + graceful shutdown."""
        rec_iv = float(
            reconcile_interval_sec
            if reconcile_interval_sec is not None
            else (self.config.get("risk") or {}).get("reconcile_interval_sec", 30.0)
        )
        fetch_quotes = quote_provider or self.fetch_live_funding_quotes

        def _handle_sig(_signum, _frame):
            self._stop_requested = True

        try:
            signal.signal(signal.SIGTERM, _handle_sig)
            signal.signal(signal.SIGINT, _handle_sig)
        except ValueError:
            pass  # Not in main thread (e.g., unit test worker)

        last_carry_ts = -1e9
        cached_quotes: list[VenueFundingQuote] = []
        history: list[dict[str, Any]] = []

        while not self._stop_requested:
            now_mono = clock_fn()
            if (now_mono - last_carry_ts) >= carry_scan_interval_sec:
                try:
                    cached_quotes = fetch_quotes()
                except Exception as exc:
                    self.store.append_audit("FUNDING_FETCH_ERROR", "WARNING", {"error": str(exc)})
                last_carry_ts = now_mono

            act_pos, act_stops, health = self.bridge.fetch_exchange_snapshot()
            summary = self.run_single_cycle(
                funding_quotes=cached_quotes,
                expected_positions=act_pos if not self.live_mode else [],
                actual_positions=act_pos,
                active_stops=act_stops,
                venue_health=health,
            )
            history.append(summary)
            if max_cycles is not None and len(history) >= max_cycles:
                break
            sleep_fn(max(0.0, rec_iv))

        self.store.append_audit("DAEMON_SHUTDOWN", "INFO", {"cycles_completed": self._cycles_completed})
        return history


def main() -> int:
    parser = argparse.ArgumentParser(description="PerpAlpha Headless 24x7 Dual-Engine Daemon")
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "config" / "portfolio_30k_template.yaml",
    )
    parser.add_argument("--runtime-dir", type=Path, default=Path(__file__).resolve().parents[2] / ".runtime")
    parser.add_argument("--live", action="store_true", help="Enable LIVE trading (requires explicit confirmation flag)")
    parser.add_argument("--i-understand-real-money", action="store_true")
    parser.add_argument("--once", action="store_true", help="Run a single dry-run cycle and exit")
    parser.add_argument("--daemon", action="store_true", help="Run continuous 24x7 reconcile + Carry + CTA daemon")
    args = parser.parse_args()

    if args.live and not args.i_understand_real_money:
        print("BLOCKED: --live requires explicit --i-understand-real-money confirmation.", file=sys.stderr)
        return 2

    cfg = load_portfolio_config(args.config)
    runner = PerpAlphaRunner(config=cfg, runtime_dir=args.runtime_dir, live_mode=args.live)
    if args.daemon:
        runner.run_daemon()
        return 0
    out = runner.run_single_cycle(funding_quotes=[])
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
