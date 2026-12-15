"""Phase 1 Dual-Engine Backtest & Red-Team Stress Verifier (1x vs 2x Slippage + 80/20 OOS).

Integrates MakerFillModel directly into CTA v4 and combines it with simulated
3-venue Carry yield under a unified 60% Carry / 40% CTA capital allocation.
"""

from __future__ import annotations

from typing import Any

import numpy as np

from perp_alpha.core.stats_audit import (
    compute_crypto_metrics,
    verify_zero_lookahead_perturbation,
)
from perp_alpha.execution.queue_sim import MakerFillModel
from perp_alpha.strategies.crypto_cta_v4 import CryptoCTAConfig, compute_cta_v4_weights


def run_cta_backtest_with_queue_friction(
    close_matrix: np.ndarray,
    dollar_volume_matrix: np.ndarray,
    *,
    portfolio_capital_usd: float = 30_000.0,
    cta_budget_share: float = 0.40,
    cfg: CryptoCTAConfig | None = None,
    fill_model: MakerFillModel | None = None,
    funding_rate_hourly_matrix: np.ndarray | None = None,
    oos_fraction: float = 0.20,
    n_trials: int = 1,
) -> dict[str, Any]:
    """Run strictly causal CTA v4 backtest with bar-level MakerFillModel cost & funding."""
    c = cfg or CryptoCTAConfig()
    fm = fill_model or MakerFillModel()
    px = np.asarray(close_matrix, dtype=np.float64)
    vol = np.asarray(dollar_volume_matrix, dtype=np.float64)
    t_len, n_assets = px.shape
    is_end = max(200, int(round(t_len * (1.0 - max(0.05, min(0.50, oos_fraction))))))

    weights, cta_meta = compute_cta_v4_weights(px, cfg=c, is_end_idx=is_end)

    # Simple asset returns r[t] = px[t] / px[t-1] - 1
    asset_ret = np.zeros_like(px)
    asset_ret[1:] = (px[1:] / np.maximum(px[:-1], 1e-12)) - 1.0
    asset_ret = np.clip(np.nan_to_num(asset_ret, nan=0.0, posinf=0.0, neginf=0.0), -0.5, 1.5)

    funding = (
        np.asarray(funding_rate_hourly_matrix, dtype=np.float64)
        if funding_rate_hourly_matrix is not None
        else np.zeros_like(px)
    )

    cta_capital = max(1_000.0, float(portfolio_capital_usd) * float(cta_budget_share))
    port_rets = np.zeros(t_len, dtype=np.float64)
    gross_rets = np.zeros(t_len, dtype=np.float64)
    cost_rets = np.zeros(t_len, dtype=np.float64)
    turnover_arr = np.zeros(t_len, dtype=np.float64)

    # Strictly causal: weight decided at bar t-1 earns return on bar t
    for ti in range(1, t_len):
        w_active = weights[ti - 1]
        w_prev = weights[ti - 2] if ti >= 2 else np.zeros(n_assets, dtype=np.float64)
        dw = np.abs(w_active - w_prev)
        turnover_t = float(np.sum(dw))
        turnover_arr[ti] = turnover_t

        # Compute realistic queue/impact execution cost per traded asset
        cost_t = 0.0
        if turnover_t > 1e-9:
            for j in range(n_assets):
                if dw[j] <= 1e-9:
                    continue
                order_notional = dw[j] * cta_capital
                bps = fm.effective_one_way_cost_bps(
                    order_notional_usd=order_notional,
                    bar_dollar_volume_usd=float(vol[ti - 1, j]),
                    is_urgent_exit=False,
                )
                cost_t += dw[j] * (bps * 1e-4)

        # Long pays positive funding; Short receives positive funding
        funding_pnl = -float(np.sum(w_active * funding[ti]))
        gross_t = float(np.sum(w_active * asset_ret[ti])) + funding_pnl
        gross_rets[ti] = gross_t
        cost_rets[ti] = cost_t
        port_rets[ti] = gross_t - cost_t

    # Run behavioral zero-lookahead check on CTA signal function
    lookahead_audit = verify_zero_lookahead_perturbation(
        lambda m: compute_cta_v4_weights(m, cfg=c, is_end_idx=min(is_end, int(m.shape[0] * 0.6)))[0],
        px,
        cut_index=min(is_end - 1, int(t_len * 0.65)),
    )

    is_metrics = compute_crypto_metrics(port_rets[:is_end], interval=c.interval, n_trials=n_trials)
    oos_metrics = compute_crypto_metrics(port_rets[is_end:], interval=c.interval, n_trials=n_trials)
    full_metrics = compute_crypto_metrics(port_rets, interval=c.interval, n_trials=n_trials)

    return {
        "is_end_idx": is_end,
        "cta_meta": cta_meta,
        "fill_model": fm.to_dict(),
        "lookahead_audit": lookahead_audit,
        "total_turnover": round(float(np.sum(turnover_arr)), 2),
        "total_cost_drag_pct": round(float(np.sum(cost_rets)) * 100.0, 2),
        "is_metrics": is_metrics,
        "oos_metrics": oos_metrics,
        "full_metrics": full_metrics,
        "bar_returns": port_rets,
    }


def combine_dual_engine_portfolio(
    cta_bar_returns: np.ndarray,
    carry_bar_returns: np.ndarray,
    *,
    carry_weight: float = 0.60,
    cta_weight: float = 0.40,
    interval: str = "1h",
) -> dict[str, Any]:
    """Combine Carry + CTA bar return streams into a unified portfolio report."""
    n = min(len(cta_bar_returns), len(carry_bar_returns))
    cw = float(carry_weight)
    tw = float(cta_weight)
    tot_w = max(1e-9, cw + tw)
    cw, tw = cw / tot_w, tw / tot_w

    r_carry = np.asarray(carry_bar_returns[:n], dtype=np.float64)
    r_cta = np.asarray(cta_bar_returns[:n], dtype=np.float64)
    r_comb = cw * r_carry + tw * r_cta

    corr = 0.0
    if n >= 10 and np.std(r_carry) > 1e-12 and np.std(r_cta) > 1e-12:
        corr = float(np.corrcoef(r_carry, r_cta)[0, 1])

    return {
        "weights": {"carry": round(cw, 3), "cta": round(tw, 3)},
        "return_correlation": round(corr, 4),
        "carry_metrics": compute_crypto_metrics(r_carry, interval=interval),
        "cta_metrics": compute_crypto_metrics(r_cta, interval=interval),
        "combined_metrics": compute_crypto_metrics(r_comb, interval=interval),
    }
