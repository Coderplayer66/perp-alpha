#!/usr/bin/env python3
"""Run Phase 1 REAL-DATA Backtest (1x vs 2x slippage + 80/20 OOS + Cross-Venue Carry replay).

Reads cached CSVs from `.runtime/market_cache/` (produced by `scripts/download_real_data.py`)
and outputs a strict Go / No-Go live-readiness verdict.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.backtest.dual_engine_sim import (
    combine_dual_engine_portfolio,
    run_cta_backtest_with_queue_friction,
)
from perp_alpha.execution.queue_sim import MakerFillModel
from perp_alpha.strategies.crypto_cta_v4 import CryptoCTAConfig


def load_aligned_real_panel(cache_dir: Path) -> tuple[list[str], pd.DatetimeIndex, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Load and inner-align cached 1h K-lines & 3-venue historical funding rates."""
    kline_dir = cache_dir / "klines_1h"
    fund_dir = cache_dir / "funding"
    files = sorted(kline_dir.glob("*.csv"))
    if len(files) < 3:
        raise FileNotFoundError(
            f"Need at least 3 cached kline CSVs in {kline_dir}. Run `python3 scripts/download_real_data.py` first."
        )

    close_series: dict[str, pd.Series] = {}
    vol_series: dict[str, pd.Series] = {}
    for f in files:
        sym = f.stem.upper()
        df = pd.read_csv(f)
        if df.empty or "ts_ms" not in df.columns:
            continue
        idx = pd.to_datetime(df["ts_ms"], unit="ms", utc=True)
        close_series[sym] = pd.Series(df["close"].to_numpy(dtype=np.float64), index=idx)
        vol_series[sym] = pd.Series(df["quote_volume_usd"].to_numpy(dtype=np.float64), index=idx)

    close_df = pd.DataFrame(close_series).dropna(how="any").sort_index()
    vol_df = pd.DataFrame(vol_series).reindex(close_df.index).fillna(1_000_000.0)
    symbols = list(close_df.columns)
    t_len, n_assets = close_df.shape

    # Map historical funding settlements onto hourly grid
    funding_hr = np.zeros((t_len, n_assets), dtype=np.float64)
    # Also compute realistic cross-venue + UTA carry hourly yield stream from actual funding CSVs
    carry_hourly = np.zeros(t_len, dtype=np.float64)
    carry_active_counts = np.zeros(t_len, dtype=np.float64)

    for j, sym in enumerate(symbols):
        venue_series: dict[str, pd.Series] = {}
        for v in ("binance", "bybit", "okx"):
            fp = fund_dir / f"{v}_{sym}.csv"
            if not fp.is_file():
                continue
            fdf = pd.read_csv(fp)
            if fdf.empty:
                continue
            fidx = pd.to_datetime(fdf["ts_ms"], unit="ms", utc=True).dt.round("1h")
            s = pd.Series(fdf["funding_rate"].to_numpy(dtype=np.float64), index=fidx)
            s = s.groupby(level=0).last().reindex(close_df.index).fillna(0.0)
            venue_series[v] = s

        if "binance" in venue_series:
            funding_hr[:, j] = venue_series["binance"].to_numpy()
        elif venue_series:
            funding_hr[:, j] = next(iter(venue_series.values())).to_numpy()

        # Simulate conservative 3-venue carry capture:
        # At each settlement hour, capture max(cross-venue spread, positive UTA funding) if > hurdle
        if len(venue_series) >= 1:
            mat = np.column_stack([s.to_numpy() for s in venue_series.values()])
            spread = (np.max(mat, axis=1) - np.min(mat, axis=1)) if mat.shape[1] >= 2 else np.zeros(t_len)
            pos_uta = np.maximum(0.0, np.max(mat, axis=1)) / 1.12
            best_slot = np.maximum(spread, pos_uta)
            hurdle_slot = 0.10 / (365.0 * 3.0)
            # 25% haircut on active funding for churn/basis slippage
            earned = np.where(best_slot > hurdle_slot, best_slot * 0.75, 0.0)
            carry_hourly += earned
            carry_active_counts += (earned > 0.0).astype(np.float64)

    # Idle USDT earns conservative 4.0% APY flexible earn when Carry pairs are flat
    idle_hourly = 0.04 / (365.0 * 24.0)
    carry_ret = np.where(carry_active_counts > 0.0, carry_hourly / np.maximum(1.0, carry_active_counts), idle_hourly)
    return symbols, close_df.index, close_df.to_numpy(), vol_df.to_numpy(), funding_hr, carry_ret


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 1 real-data stress backtest.")
    parser.add_argument("--cache-dir", type=Path, default=Path(__file__).resolve().parents[1] / ".runtime" / "market_cache")
    parser.add_argument("--capital", type=float, default=30_000.0)
    args = parser.parse_args()

    symbols, idx, close, vol, funding_hr, carry_ret = load_aligned_real_panel(args.cache_dir)
    cfg = CryptoCTAConfig()  # Frozen v4.1 24h low-turnover architecture

    res_1x = run_cta_backtest_with_queue_friction(
        close, vol, portfolio_capital_usd=args.capital, cta_budget_share=0.40,
        cfg=cfg, fill_model=MakerFillModel(stress_multiplier=1.0),
        funding_rate_hourly_matrix=funding_hr, n_trials=12,
    )
    res_2x = run_cta_backtest_with_queue_friction(
        close, vol, portfolio_capital_usd=args.capital, cta_budget_share=0.40,
        cfg=cfg, fill_model=MakerFillModel(stress_multiplier=2.0),
        funding_rate_hourly_matrix=funding_hr, n_trials=12,
    )
    dual_1x = combine_dual_engine_portfolio(res_1x["bar_returns"], carry_ret, carry_weight=0.60, cta_weight=0.40, interval="1h")
    dual_2x = combine_dual_engine_portfolio(res_2x["bar_returns"], carry_ret, carry_weight=0.60, cta_weight=0.40, interval="1h")

    # Compute real BTC Buy & Hold and 12-coin Equal-Weight benchmarks + Year-1 / Year-2 split
    from perp_alpha.core.stats_audit import compute_crypto_metrics
    btc_idx = symbols.index("BTCUSDT") if "BTCUSDT" in symbols else 0
    btc_rets = np.zeros(close.shape[0], dtype=np.float64)
    btc_rets[1:] = close[1:, btc_idx] / np.maximum(close[:-1, btc_idx], 1e-12) - 1.0
    ew_rets = np.zeros(close.shape[0], dtype=np.float64)
    ew_rets[1:] = np.mean(close[1:] / np.maximum(close[:-1], 1e-12) - 1.0, axis=1)

    subperiods: dict[str, Any] = {}
    if close.shape[0] >= 12_000:
        mid = close.shape[0] // 2
        comb_2x_rets = 0.60 * carry_ret + 0.40 * res_2x["bar_returns"]
        subperiods = {
            "year1_first_half": {
                "start": str(idx[0]), "end": str(idx[mid - 1]),
                "btc_bnh": compute_crypto_metrics(btc_rets[:mid], interval="1h"),
                "cta_2x": compute_crypto_metrics(res_2x["bar_returns"][:mid], interval="1h"),
                "combined_2x": compute_crypto_metrics(comb_2x_rets[:mid], interval="1h"),
            },
            "year2_second_half": {
                "start": str(idx[mid]), "end": str(idx[-1]),
                "btc_bnh": compute_crypto_metrics(btc_rets[mid:], interval="1h"),
                "cta_2x": compute_crypto_metrics(res_2x["bar_returns"][mid:], interval="1h"),
                "combined_2x": compute_crypto_metrics(comb_2x_rets[mid:], interval="1h"),
            },
        }

    go_live_gates = {
        "zero_lookahead_passed": res_1x["lookahead_audit"]["passed"],
        "cta_2x_oos_sharpe_gt_1": res_2x["oos_metrics"]["sharpe"] >= 1.0,
        "cta_2x_oos_mdd_lt_20pct": res_2x["oos_metrics"]["max_drawdown_pct"] <= 20.0,
        "combined_sharpe_gt_1_3": dual_2x["combined_metrics"]["sharpe"] >= 1.3,
        "combined_mdd_lt_15pct": dual_2x["combined_metrics"]["max_drawdown_pct"] <= 15.0,
    }
    verdict = "PASS_FOR_PHASE3_MICRO_LIVE" if all(go_live_gates.values()) else "HOLD_AND_AUDIT"

    out = {
        "window_utc": {"start": str(idx[0]), "end": str(idx[-1]), "bars": len(idx), "symbols": symbols},
        "benchmarks": {
            "BTC_buy_and_hold": compute_crypto_metrics(btc_rets, interval="1h"),
            "EW12_buy_and_hold": compute_crypto_metrics(ew_rets, interval="1h"),
        },
        "lookahead_audit": res_1x["lookahead_audit"],
        "cta_meta": res_1x["cta_meta"],
        "cta_1x_full": {**res_1x["full_metrics"], "turnover": res_1x["total_turnover"], "cost_drag_pct": res_1x["total_cost_drag_pct"]},
        "cta_2x_full": {**res_2x["full_metrics"], "turnover": res_2x["total_turnover"], "cost_drag_pct": res_2x["total_cost_drag_pct"]},
        "cta_1x_oos": res_1x["oos_metrics"],
        "cta_2x_oos": res_2x["oos_metrics"],
        "subperiods": subperiods,
        "dual_60_carry_40_cta_1x": {
            "correlation": dual_1x["return_correlation"],
            "carry": dual_1x["carry_metrics"],
            "combined": dual_1x["combined_metrics"],
        },
        "dual_60_carry_40_cta_under_2x_stress": {
            "correlation": dual_2x["return_correlation"],
            "carry": dual_2x["carry_metrics"],
            "cta_2x": dual_2x["cta_metrics"],
            "combined": dual_2x["combined_metrics"],
        },
        "go_live_gates": go_live_gates,
        "verdict": verdict,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
