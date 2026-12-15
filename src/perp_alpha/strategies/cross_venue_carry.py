"""Cross-Venue Perp Funding Arb + UTA Spot-Perp Carry selector for Binance / Bybit / OKX.

Key edge at 10k-100k USD across 3 venues:
1. Cross-Venue Perp-Perp (Long low/neg-funding venue + Short high-funding venue):
   - Works in BOTH bull and bear regimes.
   - Roundtrip friction ~6-10 bps (Maker+IOC) vs 24 bps for classic Spot+Perp.
2. UTA Spot-Perp Carry (Bybit UTA / OKX Multi-Currency):
   - Uses ~1.12x capital multiplier instead of 1.5x classic isolated Spot+Perp.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence


@dataclass(frozen=True)
class VenueFundingQuote:
    venue: str                  # "binance" | "bybit" | "okx"
    symbol: str
    funding_rate_dec: float     # Per-settlement decimal rate (e.g. 0.0001 = 0.01%)
    funding_interval_sec: int   # 3600 / 7200 / 14400 / 28800
    mark_price: float
    spot_price: float | None = None
    maker_fee_bps: float = 2.0
    taker_fee_bps: float = 5.0

    @property
    def annualized_funding_pct(self) -> float:
        iv = self.funding_interval_sec if self.funding_interval_sec in {3600, 7200, 14400, 28800} else 28_800
        slots_per_day = 86_400.0 / float(iv)
        return float(self.funding_rate_dec) * slots_per_day * 365.0 * 100.0


@dataclass(frozen=True)
class CarryOpportunity:
    symbol: str
    mode: str                   # "CROSS_VENUE_PERP" | "UTA_SPOT_PERP"
    long_venue: str
    short_venue: str
    gross_apy_pct: float
    amortized_cost_apy_pct: float
    net_apy_on_capital_pct: float
    basis_spread_bps: float
    score: float


def scan_carry_opportunities(
    quotes: Sequence[VenueFundingQuote],
    *,
    holding_days_assumption: float = 10.0,
    min_cross_venue_net_apy_pct: float = 12.0,
    min_uta_net_apy_pct: float = 10.0,
    uta_venues: frozenset[str] = frozenset({"bybit", "okx"}),
    uta_capital_multiplier: float = 1.12,
    perp_perp_capital_multiplier: float = 1.0,  # 2x leverage on each leg => 0.5 + 0.5 = 1.0x capital
    uta_roundtrip_cost_bps: float = 14.0,
    perp_perp_roundtrip_cost_bps: float = 9.0,  # Leg A Maker (2) + Leg B IOC (5) + 2bps spread
    max_basis_entry_penalty_bps: float = 25.0,
) -> list[CarryOpportunity]:
    """Rank cross-venue perp-perp and UTA spot-perp carry opportunities net of friction."""
    by_sym: dict[str, list[VenueFundingQuote]] = {}
    for q in quotes:
        by_sym.setdefault(q.symbol.strip().upper(), []).append(q)

    opps: list[CarryOpportunity] = []
    days = max(1.0, float(holding_days_assumption))

    for sym, vlist in by_sym.items():
        # 1) Cross-venue Perp-Perp spread (all ordered pairs long_v != short_v)
        if len(vlist) >= 2:
            vlist_sorted = sorted(vlist, key=lambda x: x.annualized_funding_pct)
            low_q = vlist_sorted[0]      # Best venue to LONG (lowest or most negative funding)
            high_q = vlist_sorted[-1]    # Best venue to SHORT (highest positive funding)
            if low_q.venue != high_q.venue and low_q.mark_price > 0 and high_q.mark_price > 0:
                gross_apy = high_q.annualized_funding_pct - low_q.annualized_funding_pct
                # Basis spread: positive means short venue trades at premium (favorable entry!)
                basis_bps = ((high_q.mark_price - low_q.mark_price) / low_q.mark_price) * 10_000.0
                adverse_basis = max(0.0, -basis_bps)
                if adverse_basis <= max_basis_entry_penalty_bps:
                    eff_cost_bps = perp_perp_roundtrip_cost_bps + adverse_basis
                    amort_cost_apy = (eff_cost_bps / 100.0) * (365.0 / days)
                    net_apy = (gross_apy - amort_cost_apy) / max(0.5, perp_perp_capital_multiplier)
                    if net_apy >= min_cross_venue_net_apy_pct:
                        opps.append(
                            CarryOpportunity(
                                symbol=sym,
                                mode="CROSS_VENUE_PERP",
                                long_venue=low_q.venue,
                                short_venue=high_q.venue,
                                gross_apy_pct=round(gross_apy, 2),
                                amortized_cost_apy_pct=round(amort_cost_apy, 2),
                                net_apy_on_capital_pct=round(net_apy, 2),
                                basis_spread_bps=round(basis_bps, 2),
                                score=round(net_apy + 0.1 * max(0.0, basis_bps), 2),
                            )
                        )

        # 2) Intra-venue UTA Spot-Perp carry on Bybit / OKX
        for q in vlist:
            if q.venue.lower() not in uta_venues:
                continue
            if q.mark_price <= 0:
                continue
            gross_apy = q.annualized_funding_pct
            if gross_apy <= 0.0:
                continue
            spot_px = q.spot_price if (q.spot_price and q.spot_price > 0) else q.mark_price
            basis_bps = ((q.mark_price - spot_px) / spot_px) * 10_000.0
            adverse_basis = max(0.0, -basis_bps)
            if adverse_basis > max_basis_entry_penalty_bps:
                continue
            amort_cost_apy = ((uta_roundtrip_cost_bps + adverse_basis) / 100.0) * (365.0 / days)
            net_apy = (gross_apy - amort_cost_apy) / max(1.0, uta_capital_multiplier)
            if net_apy >= min_uta_net_apy_pct:
                opps.append(
                    CarryOpportunity(
                        symbol=sym,
                        mode="UTA_SPOT_PERP",
                        long_venue=f"{q.venue}:spot",
                        short_venue=f"{q.venue}:perp",
                        gross_apy_pct=round(gross_apy, 2),
                        amortized_cost_apy_pct=round(amort_cost_apy, 2),
                        net_apy_on_capital_pct=round(net_apy, 2),
                        basis_spread_bps=round(basis_bps, 2),
                        score=round(net_apy, 2),
                    )
                )

    opps.sort(key=lambda o: o.score, reverse=True)
    return opps
