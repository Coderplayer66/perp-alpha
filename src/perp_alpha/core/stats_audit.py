"""Crypto-native 365-day statistical audit, DSR, and dynamic lookahead verification.

Fixes PrismQuant's 252-day equity annualization leak into crypto daily bars and
replaces fragile static AST regex lookahead checks with behavioral future-perturbation tests.
"""

from __future__ import annotations

import math
import statistics
from typing import Any, Callable, Sequence

import numpy as np

CRYPTO_DAYS_PER_YEAR = 365.0

INTERVAL_SECONDS: dict[str, int] = {
    "1m": 60,
    "5m": 300,
    "15m": 900,
    "30m": 1800,
    "1h": 3600,
    "2h": 7200,
    "4h": 14400,
    "12h": 43200,
    "1d": 86400,
}


def crypto_bars_per_year(interval: str) -> float:
    """Strict 365-day/year bar count for 7x24 crypto markets across ALL intervals."""
    sec = INTERVAL_SECONDS.get(str(interval or "1h").strip().lower(), 3600)
    return (CRYPTO_DAYS_PER_YEAR * 86400.0) / float(sec)


def compute_crypto_metrics(
    bar_returns: Sequence[float] | np.ndarray,
    *,
    interval: str = "1h",
    n_trials: int = 1,
    trials_sharpe_std: float = 0.45,
) -> dict[str, Any]:
    """Compute crypto 365-day CAGR, Sharpe, Sortino, MDD, Calmar, and DSR."""
    r = np.asarray(bar_returns, dtype=np.float64)
    r = np.nan_to_num(r, nan=0.0, posinf=0.0, neginf=0.0)
    n = int(r.size)
    if n < 2:
        return {
            "bars": n,
            "days": 0.0,
            "total_return_pct": 0.0,
            "cagr_pct": 0.0,
            "ann_vol_pct": 0.0,
            "sharpe": 0.0,
            "sortino": 0.0,
            "max_drawdown_pct": 0.0,
            "calmar": 0.0,
            "dsr_prob": 0.0,
        }

    bpy = crypto_bars_per_year(interval)
    days = float(n) * (CRYPTO_DAYS_PER_YEAR / bpy)
    years = max(1e-6, days / CRYPTO_DAYS_PER_YEAR)

    eq = np.cumprod(1.0 + np.clip(r, -0.95, 5.0))
    total_ret = float(eq[-1] - 1.0)
    cagr = float((max(1e-9, eq[-1]) ** (1.0 / years)) - 1.0) if eq[-1] > 0 else -1.0

    # Aggregate to daily returns for autocorrelation-robust Sharpe & DSR
    bars_per_day = max(1, int(round(bpy / CRYPTO_DAYS_PER_YEAR)))
    n_full_days = n // bars_per_day
    if n_full_days >= 5:
        reshaped = r[: n_full_days * bars_per_day].reshape(n_full_days, bars_per_day)
        daily_r = np.prod(1.0 + np.clip(reshaped, -0.95, 5.0), axis=1) - 1.0
        mean_d = float(np.mean(daily_r))
        std_d = float(np.std(daily_r, ddof=1))
        down_d = daily_r[daily_r < 0.0]
        down_std_d = float(np.std(down_d, ddof=1)) if down_d.size > 1 else std_d
        sharpe = (mean_d / std_d) * math.sqrt(CRYPTO_DAYS_PER_YEAR) if std_d > 1e-12 else 0.0
        sortino = (mean_d / down_std_d) * math.sqrt(CRYPTO_DAYS_PER_YEAR) if down_std_d > 1e-12 else 0.0
        ann_vol = std_d * math.sqrt(CRYPTO_DAYS_PER_YEAR)
        skew = _sample_skew(daily_r)
        kurt = _sample_kurtosis(daily_r)
        n_obs_dsr = n_full_days
    else:
        std_b = float(np.std(r, ddof=1))
        sharpe = (float(np.mean(r)) / std_b) * math.sqrt(bpy) if std_b > 1e-12 else 0.0
        sortino = sharpe
        ann_vol = std_b * math.sqrt(bpy)
        skew = 0.0
        kurt = 3.0
        n_obs_dsr = max(2, int(round(days)))

    peak = np.maximum.accumulate(np.concatenate([[1.0], eq]))[1:]
    dd = (eq / np.maximum(peak, 1e-12)) - 1.0
    mdd = float(abs(np.min(dd)))
    calmar = (cagr / mdd) if mdd > 1e-9 else 0.0

    dsr = compute_crypto_dsr(
        observed_sharpe=sharpe,
        n_daily_obs=n_obs_dsr,
        n_trials=n_trials,
        trials_sharpe_std=trials_sharpe_std,
        skewness=skew,
        kurtosis=kurt,
    )

    return {
        "bars": n,
        "days": round(days, 2),
        "total_return_pct": round(total_ret * 100.0, 2),
        "cagr_pct": round(cagr * 100.0, 2),
        "ann_vol_pct": round(ann_vol * 100.0, 2),
        "sharpe": round(sharpe, 3),
        "sortino": round(sortino, 3),
        "max_drawdown_pct": round(mdd * 100.0, 2),
        "calmar": round(calmar, 3),
        "dsr_prob": dsr["dsr_prob"],
        "dsr_verdict": dsr["verdict"],
    }


def _sample_skew(x: np.ndarray) -> float:
    if x.size < 4:
        return 0.0
    m = float(np.mean(x))
    s = float(np.std(x))
    if s <= 1e-12:
        return 0.0
    return float(np.mean(((x - m) / s) ** 3))


def _sample_kurtosis(x: np.ndarray) -> float:
    if x.size < 4:
        return 3.0
    m = float(np.mean(x))
    s = float(np.std(x))
    if s <= 1e-12:
        return 3.0
    return max(1.0, float(np.mean(((x - m) / s) ** 4)))


def compute_crypto_dsr(
    observed_sharpe: float,
    *,
    n_daily_obs: int,
    n_trials: int = 1,
    trials_sharpe_std: float = 0.45,
    skewness: float = 0.0,
    kurtosis: float = 3.0,
) -> dict[str, Any]:
    """Bailey & López de Prado (2014) Deflated Sharpe Ratio calibrated to 365-day crypto."""
    sr_ann = float(observed_sharpe)
    t_len = max(5, int(n_daily_obs))
    n_tr = max(1, int(n_trials))
    sr_std_ann = max(0.05, float(trials_sharpe_std))

    sr_d = sr_ann / math.sqrt(CRYPTO_DAYS_PER_YEAR)
    sigma_sr_d = sr_std_ann / math.sqrt(CRYPTO_DAYS_PER_YEAR)

    std_norm = statistics.NormalDist(0.0, 1.0)
    euler_gamma = 0.5772156649015329
    if n_tr >= 2:
        p1 = min(1.0 - 1e-12, max(1e-12, 1.0 - 1.0 / n_tr))
        p2 = min(1.0 - 1e-12, max(1e-12, 1.0 - 1.0 / (n_tr * math.e)))
        sr0_d = sigma_sr_d * (
            (1.0 - euler_gamma) * std_norm.inv_cdf(p1)
            + euler_gamma * std_norm.inv_cdf(p2)
        )
    else:
        sr0_d = 0.0

    sk = float(skewness) if math.isfinite(float(skewness)) else 0.0
    ku = float(kurtosis) if (math.isfinite(float(kurtosis)) and float(kurtosis) >= 1.0) else 3.0
    var_adj = max(1e-8, 1.0 - sk * sr_d + ((ku - 1.0) / 4.0) * (sr_d ** 2))
    z_score = ((sr_d - sr0_d) * math.sqrt(max(1, t_len - 1))) / math.sqrt(var_adj)
    dsr_prob = float(std_norm.cdf(z_score))

    if dsr_prob >= 0.95:
        verdict = "SIGNIFICANT_95"
    elif dsr_prob >= 0.80:
        verdict = "MODERATE_80"
    elif dsr_prob >= 0.60:
        verdict = "MARGINAL_60"
    else:
        verdict = "UNRELIABLE_OVERFIT"

    return {
        "dsr_prob": round(dsr_prob, 4),
        "z_score": round(z_score, 3),
        "expected_max_null_sharpe": round(sr0_d * math.sqrt(CRYPTO_DAYS_PER_YEAR), 3),
        "verdict": verdict,
    }


def verify_zero_lookahead_perturbation(
    signal_fn: Callable[[np.ndarray], np.ndarray],
    close_matrix: np.ndarray,
    *,
    cut_index: int | None = None,
    atol: float = 1e-12,
) -> dict[str, Any]:
    """Behavioral proof of causality: perturb all prices strictly after `cut_index`
    and verify that all signals on [0, cut_index] are numerically identical.
    """
    base = np.asarray(close_matrix, dtype=np.float64)
    t_len = base.shape[0]
    cut = int(cut_index) if cut_index is not None else max(10, int(t_len * 0.7))
    if cut >= t_len - 2:
        raise ValueError("cut_index must leave future bars to perturb")

    sig_orig = np.asarray(signal_fn(base), dtype=np.float64)

    perturbed = base.copy()
    rng = np.random.default_rng(42)
    shock = rng.uniform(0.35, 2.8, size=perturbed[cut + 1 :].shape)
    perturbed[cut + 1 :] = np.maximum(1e-6, perturbed[cut + 1 :] * shock)

    sig_pert = np.asarray(signal_fn(perturbed), dtype=np.float64)
    diff = np.abs(sig_orig[: cut + 1] - sig_pert[: cut + 1])
    max_diff = float(np.max(diff)) if diff.size else 0.0
    passed = bool(max_diff <= atol)
    return {
        "passed": passed,
        "cut_index": cut,
        "max_abs_diff": max_diff,
        "atol": atol,
    }
