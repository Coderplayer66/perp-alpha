"""Genuine Ledoit-Wolf (2004) analytical optimal covariance shrinkage (pure NumPy).

Fixes PrismQuant's `_estimate_lw_cov` which hardcoded a constant `shrinkage = 0.35`.
Here we compute the analytical asymptotically optimal shrinkage intensity delta*
from sample fourth moments toward the diagonal variance target:
    Sigma_hat = (1 - delta*) * S + delta* * F,   F = diag(S)
Reference:
    Ledoit, O., & Wolf, M. (2004). Honey, I Shrunk the Sample Covariance Matrix.
    Journal of Portfolio Management, 30(4), 110-119.
"""

from __future__ import annotations

import numpy as np


def ledoit_wolf_diag_shrinkage(
    returns: np.ndarray,
    *,
    min_var: float = 1e-10,
) -> tuple[np.ndarray, float]:
    """Compute analytical Ledoit-Wolf shrinkage toward the diagonal variance matrix.

    Parameters
    ----------
    returns : np.ndarray
        Matrix of shape (T, N) with T observations and N assets.
    min_var : float
        Floor on diagonal variances to guarantee strict positive definiteness.

    Returns
    -------
    cov_shrunk : np.ndarray
        Shrunk covariance matrix of shape (N, N).
    delta : float
        Optimal shrinkage intensity in [0.0, 1.0].
    """
    x = np.asarray(returns, dtype=np.float64)
    if x.ndim == 1:
        x = x[:, None]
    x = np.nan_to_num(x, nan=0.0, posinf=0.0, neginf=0.0)
    t_obs, n_assets = x.shape

    if n_assets == 0:
        return np.zeros((0, 0), dtype=np.float64), 1.0
    if t_obs < 4:
        return np.eye(n_assets, dtype=np.float64) * 1e-4, 1.0

    # Center observations
    xc = x - np.mean(x, axis=0, keepdims=True)
    # MLE sample covariance S = (1/T) X^T X (Ledoit-Wolf 2004 convention)
    sample_cov = (xc.T @ xc) / float(t_obs)
    target = np.diag(np.maximum(np.diag(sample_cov), min_var))

    if n_assets == 1:
        return target.copy(), 0.0

    # Off-diagonal estimation error:
    # pi_hat = sum_{i != j} Var_hat(sqrt(T) * s_ij)
    #        = (1/T) * sum_t sum_{i != j} (x_ti * x_tj - s_ij)^2
    # Vectorized without allocating (T, N, N):
    # sum_{i,j} (1/T) sum_t (x_ti x_tj - s_ij)^2
    # = (1/T) sum_t (sum_i x_ti^2)^2 - sum_{i,j} s_ij^2
    # Subtract diagonal terms i == j:
    # diag_pi = (1/T) sum_t sum_i (x_ti^2 - s_ii)^2
    sq = xc * xc
    row_sq_sum = np.sum(sq, axis=1)
    total_pi = float(np.mean(row_sq_sum * row_sq_sum)) - float(np.sum(sample_cov * sample_cov))
    diag_s = np.diag(sample_cov)
    diag_pi = float(np.sum(np.mean((sq - diag_s[None, :]) ** 2, axis=0)))
    pi_off = max(0.0, total_pi - diag_pi)

    # Squared Frobenius distance gamma = ||S - F||_F^2 = sum_{i != j} s_ij^2
    diff = sample_cov - target
    gamma = float(np.sum(diff * diff))

    if gamma <= 1e-18:
        delta = 1.0
    else:
        # For diagonal target F = diag(S), rho_off = 0 because f_ij = 0 for i != j
        kappa = pi_off / gamma
        delta = float(max(0.0, min(1.0, kappa / float(t_obs))))

    shrunk = (1.0 - delta) * sample_cov + delta * target
    # Enforce numerical symmetry and positive variance floor
    shrunk = 0.5 * (shrunk + shrunk.T)
    idx = np.arange(n_assets)
    shrunk[idx, idx] = np.maximum(shrunk[idx, idx], min_var)
    return shrunk, round(delta, 6)
