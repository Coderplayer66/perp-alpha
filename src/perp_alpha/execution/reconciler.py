"""Exchange-as-Source-of-Truth Reconciler + Stop-Order Watchdog + Margin Health Guard.

Runs every 30s across Binance / Bybit / OKX:
1. Compares local expected positions vs exchange real positions -> detects drift.
2. Stop-Order Watchdog: for every open directional CTA position, verifies an active
   reduceOnly STOP_MARKET order covers >= 95% of position qty; if missing, auto-places
   an emergency protective stop!
3. Margin Health Guard: checks venue MMR ratio; if >= `margin_warning_mmr` (default 45%),
   flags immediate Carry deleverage + Telegram critical alert.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence


@dataclass(frozen=True)
class ExchangePosition:
    venue: str
    symbol: str
    side: str              # LONG | SHORT
    quantity: float
    entry_price: float
    mark_price: float
    strategy_tag: str = "cta"  # "cta" | "carry"


@dataclass(frozen=True)
class ExchangeStopOrder:
    venue: str
    symbol: str
    side: str              # SELL (for LONG) | BUY (for SHORT)
    quantity: float
    stop_price: float
    reduce_only: bool = True


@dataclass(frozen=True)
class VenueHealth:
    venue: str
    equity_usd: float
    maint_margin_ratio: float  # 0.0 .. 1.0 (e.g. 0.45 = 45% toward liquidation)


@dataclass
class ReconcileReport:
    ok: bool
    position_drifts: list[dict[str, Any]] = field(default_factory=list)
    missing_stops: list[dict[str, Any]] = field(default_factory=list)
    stops_repaired: list[dict[str, Any]] = field(default_factory=list)
    margin_warnings: list[dict[str, Any]] = field(default_factory=list)
    engage_kill_switch: bool = False


PlaceEmergencyStopFn = Callable[[str, str, str, float, float], bool]


def reconcile_and_guard(
    *,
    expected_positions: Sequence[ExchangePosition],
    actual_positions: Sequence[ExchangePosition],
    active_stops: Sequence[ExchangeStopOrder],
    venue_health: Sequence[VenueHealth],
    place_emergency_stop_fn: PlaceEmergencyStopFn | None = None,
    emergency_stop_dist_pct: float = 4.0,
    drift_tolerance_ratio: float = 0.05,
    margin_warning_mmr: float = 0.45,
    critical_margin_mmr: float = 0.70,
) -> ReconcileReport:
    """Audit positions, repair naked directional stops, and guard venue margin health."""
    report = ReconcileReport(ok=True)

    exp_map = {(p.venue.lower(), p.symbol.upper()): p for p in expected_positions if p.quantity > 1e-9}
    act_map = {(p.venue.lower(), p.symbol.upper()): p for p in actual_positions if p.quantity > 1e-9}

    # 1) Position drift detection
    for key in sorted(set(exp_map) | set(act_map)):
        ep = exp_map.get(key)
        ap = act_map.get(key)
        if ep is None and ap is not None:
            report.position_drifts.append({
                "venue": key[0], "symbol": key[1], "kind": "UNEXPECTED_EXCHANGE_POSITION",
                "actual_side": ap.side, "actual_qty": ap.quantity,
            })
            report.ok = False
        elif ep is not None and ap is None:
            report.position_drifts.append({
                "venue": key[0], "symbol": key[1], "kind": "MISSING_EXCHANGE_POSITION",
                "expected_side": ep.side, "expected_qty": ep.quantity,
            })
            report.ok = False
        elif ep is not None and ap is not None:
            qty_diff = abs(ep.quantity - ap.quantity) / max(1e-9, ep.quantity)
            if ep.side.upper() != ap.side.upper() or qty_diff > drift_tolerance_ratio:
                report.position_drifts.append({
                    "venue": key[0], "symbol": key[1], "kind": "SIDE_OR_QTY_DRIFT",
                    "expected": {"side": ep.side, "qty": ep.quantity},
                    "actual": {"side": ap.side, "qty": ap.quantity},
                })
                report.ok = False

    # 2) Stop-Order Watchdog for directional CTA positions
    stops_by_key: dict[tuple[str, str], list[ExchangeStopOrder]] = {}
    for st in active_stops:
        if st.reduce_only and st.quantity > 1e-9:
            stops_by_key.setdefault((st.venue.lower(), st.symbol.upper()), []).append(st)

    for key, pos in act_map.items():
        if pos.strategy_tag.lower() == "carry":
            continue  # Delta-neutral carry relies on pair margin monitor rather than single-leg stop
        req_stop_side = "SELL" if pos.side.upper() == "LONG" else "BUY"
        covered_qty = sum(
            s.quantity for s in stops_by_key.get(key, []) if s.side.upper() == req_stop_side
        )
        if covered_qty < pos.quantity * 0.95:
            uncovered = round(max(0.0, pos.quantity - covered_qty), 8)
            ref_px = pos.mark_price if pos.mark_price > 0 else pos.entry_price
            stop_px = (
                round(ref_px * (1.0 - emergency_stop_dist_pct / 100.0), 6)
                if req_stop_side == "SELL"
                else round(ref_px * (1.0 + emergency_stop_dist_pct / 100.0), 6)
            )
            missing_item = {
                "venue": key[0], "symbol": key[1], "position_side": pos.side,
                "position_qty": pos.quantity, "covered_stop_qty": covered_qty,
                "uncovered_qty": uncovered, "emergency_stop_px": stop_px,
            }
            report.missing_stops.append(missing_item)
            report.ok = False
            if place_emergency_stop_fn is not None and uncovered > 1e-9 and stop_px > 0:
                repaired = bool(place_emergency_stop_fn(key[0], key[1], req_stop_side, uncovered, stop_px))
                report.stops_repaired.append({**missing_item, "repaired": repaired})
                if not repaired:
                    report.engage_kill_switch = True

    # 3) Venue Margin Health Guard
    for vh in venue_health:
        if vh.maint_margin_ratio >= margin_warning_mmr:
            severe = vh.maint_margin_ratio >= critical_margin_mmr
            report.margin_warnings.append({
                "venue": vh.venue.lower(),
                "equity_usd": vh.equity_usd,
                "maint_margin_ratio": round(vh.maint_margin_ratio, 4),
                "severity": "CRITICAL" if severe else "WARNING",
                "action": "ENGAGE_KILL_AND_DELEVERAGE" if severe else "REDUCE_CARRY_EXPOSURE",
            })
            report.ok = False
            if severe:
                report.engage_kill_switch = True

    return report
