"""Decoupled queue-aware Maker fill simulator & tiered MMR liquidation engine.

Zero third-party dependencies — completely decoupled from TradFi/sklearn.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

# Standard Binance/Bybit-like USD-M Perp tiered MMR schedule: (cap_usd, mmr, maint_amount_usd)
_MMR_TIERS: tuple[tuple[float, float, float], ...] = (
    (50_000.0, 0.004, 0.0),
    (250_000.0, 0.005, 50.0),
    (1_000_000.0, 0.010, 1_300.0),
    (5_000_000.0, 0.025, 16_300.0),
    (20_000_000.0, 0.050, 141_300.0),
    (float("inf"), 0.100, 1_141_300.0),
)


def get_tiered_mmr(notional_usd: float) -> tuple[float, float]:
    n = float(notional_usd)
    if n <= 0.0:
        raise ValueError("notional_usd must be > 0")
    for cap_usd, mmr, maint in _MMR_TIERS:
        if n <= cap_usd:
            return mmr, maint
    _, mmr, maint = _MMR_TIERS[-1]
    return mmr, maint


def compute_tiered_isolated_liq_price(
    entry_price: float,
    side: str,
    notional_usd: float,
    leverage: float,
) -> float:
    """Compute tiered-MMR isolated liquidation price."""
    entry = float(entry_price)
    notional = float(notional_usd)
    lev = float(leverage)
    if entry <= 0.0 or notional <= 0.0 or lev < 1.0:
        raise ValueError("invalid entry_price / notional_usd / leverage")
    mmr, maint = get_tiered_mmr(notional)
    imr = 1.0 / lev
    maint_ratio = maint / notional
    if imr <= mmr - maint_ratio:
        return entry
    norm_side = side.strip().upper()
    if norm_side in {"LONG", "BUY"}:
        return max(0.0, entry * (1.0 - imr - maint_ratio) / max(1e-9, 1.0 - mmr))
    return max(entry, entry * (1.0 + imr + maint_ratio) / (1.0 + mmr))


@dataclass
class MakerFillModel:
    """Queue-aware bar-level execution friction model for realistic CTA & Carry backtests.

    Models realistic partial Maker fill probability + fallback Taker slippage +
    adverse selection cost when a Maker quote gets run over by aggressive flow.
    """

    maker_fee_bps: float = 2.0
    taker_fee_bps: float = 5.0
    base_slippage_bps: float = 1.5
    adverse_selection_bps: float = 1.5
    maker_fill_rate: float = 0.75          # Fraction filled via Post-Only Maker chase
    stress_multiplier: float = 1.0         # Set to 2.0 for Phase 1 red-team stress test

    def effective_one_way_cost_bps(
        self,
        *,
        order_notional_usd: float,
        bar_dollar_volume_usd: float,
        is_urgent_exit: bool = False,
    ) -> float:
        """Estimate realistic one-way execution cost in bps including size impact."""
        vol = max(1_000.0, float(bar_dollar_volume_usd))
        participation = min(0.25, max(0.0, float(order_notional_usd) / vol))
        # Square-root market impact approximation (realistic for 10k-100k USD clips)
        impact_bps = 25.0 * (participation ** 0.5)

        if is_urgent_exit:
            raw = self.taker_fee_bps + self.base_slippage_bps + impact_bps
        else:
            p_maker = max(0.0, min(1.0, self.maker_fill_rate - participation * 2.0))
            maker_cost = self.maker_fee_bps + self.adverse_selection_bps
            taker_cost = self.taker_fee_bps + self.base_slippage_bps + impact_bps
            raw = p_maker * maker_cost + (1.0 - p_maker) * taker_cost
        return round(raw * max(1.0, float(self.stress_multiplier)), 4)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
