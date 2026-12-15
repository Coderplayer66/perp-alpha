"""Gârleanu & Pedersen (2013) dynamic rebalancing & Man AHL (2015) bell response.

Clean, standalone kernel decoupled from PrismQuant's research_os monolith.
"""

from __future__ import annotations

import math
import numpy as np


def man_ahl_bell_response(z: np.ndarray, *, scale: float = 0.89) -> np.ndarray:
    """Man AHL (Baz et al., 2015) non-monotonic bell response u(z) = z * exp(-z^2 / 4) / scale.

    Peaks at |z| = sqrt(2) ~= 1.414 and automatically reduces exposure when a trend
    becomes overextended (|z| > 2.5), mitigating crypto blow-off reversal crashes.
    """
    z_arr = np.asarray(z, dtype=np.float64)
    z_clip = np.clip(np.nan_to_num(z_arr, nan=0.0, posinf=6.0, neginf=-6.0), -6.0, 6.0)
    return (z_clip * np.exp(-0.25 * (z_clip ** 2))) / max(1e-6, float(scale))


def estimate_is_ar1_decay(
    factor_matrix: np.ndarray,
    is_end_idx: int,
    *,
    step: int = 1,
    min_obs: int = 12,
) -> dict[str, float]:
    """Strictly causal in-sample [0, is_end_idx) AR(1) decay rate phi = 1 - rho_1."""
    arr = np.asarray(factor_matrix, dtype=np.float64)
    if arr.ndim == 1:
        arr = arr[:, None]
    is_cut = max(0, min(arr.shape[0], int(is_end_idx)))
    st = max(1, int(step))
    is_slice = arr[:is_cut:st]
    if is_slice.shape[0] < 4 or arr.shape[1] == 0:
        return {"rho_1": 0.5, "phi": 0.5, "half_life_steps": 1.0}

    rhos: list[float] = []
    for j in range(is_slice.shape[1]):
        col = is_slice[:, j]
        x0, x1 = col[:-1], col[1:]
        mask = np.isfinite(x0) & np.isfinite(x1)
        if int(np.sum(mask)) < max(4, min(min_obs, is_slice.shape[0] // 2)):
            continue
        a, b = x0[mask], x1[mask]
        sa, sb = float(np.std(a)), float(np.std(b))
        if sa <= 1e-12 or sb <= 1e-12:
            continue
        corr = float(np.mean((a - np.mean(a)) * (b - np.mean(b))) / (sa * sb))
        if math.isfinite(corr):
            rhos.append(max(-0.95, min(0.99, corr)))

    rho_med = float(np.median(rhos)) if rhos else 0.5
    phi = float(min(0.99, max(0.01, 1.0 - max(0.0, rho_med))))
    half_life = float(math.log(2.0) / max(1e-6, -math.log(max(1e-6, 1.0 - phi))))
    return {"rho_1": round(rho_med, 4), "phi": round(phi, 4), "half_life_steps": round(half_life, 2)}


def compute_gp_params(
    fee_bps_one_way: float,
    phi: float,
    *,
    base_kappa: float = 0.35,
    fee_sensitivity: float = 0.45,
) -> tuple[float, float]:
    """Return Gârleanu-Pedersen (alpha, aim_discount) closed-form rebalancing weights."""
    kappa = max(0.0, base_kappa + fee_sensitivity * max(0.0, float(fee_bps_one_way)))
    if kappa <= 1e-9:
        return 1.0, 1.0
    a_coeff = 0.5 * (-1.0 + math.sqrt(1.0 + 4.0 * kappa))
    alpha = max(0.05, min(1.0, a_coeff / kappa))
    aim_discount = max(0.25, min(1.0, 1.0 / (1.0 + max(0.0, float(phi)) / max(1e-9, a_coeff))))
    return float(alpha), float(aim_discount)


def step_gp_weights(
    prev_w: np.ndarray,
    target_w: np.ndarray,
    *,
    alpha: float,
    aim_discount: float = 1.0,
    no_trade_band: float = 0.0,
    max_gross: float = 1.8,
    max_single_weight: float = 0.20,
) -> np.ndarray:
    """Single-step GP-2013 smooth rebalance with no-trade band & exposure caps."""
    pw = np.asarray(prev_w, dtype=np.float64)
    tw = np.asarray(target_w, dtype=np.float64)
    if tw.size == 0:
        return np.zeros(0, dtype=np.float64)
    if pw.size != tw.size:
        pw = np.zeros_like(tw)

    aim = tw * max(0.0, min(1.0, float(aim_discount)))
    proposed = (1.0 - alpha) * pw + alpha * aim

    # Apply per-asset no-trade band to suppress churn in choppy regimes
    if no_trade_band > 0.0:
        delta = np.abs(proposed - pw)
        proposed = np.where((delta < no_trade_band) & (np.sign(proposed) == np.sign(pw)), pw, proposed)

    if max_single_weight > 0.0:
        proposed = np.clip(proposed, -max_single_weight, max_single_weight)
    gross = float(np.sum(np.abs(proposed)))
    if max_gross > 0.0 and gross > max_gross:
        proposed = proposed * (max_gross / gross)
    return proposed
