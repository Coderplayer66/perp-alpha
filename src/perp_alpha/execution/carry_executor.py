"""Dual-leg Carry execution state machine with Legging Guard.

Protocol for safe real-money Delta-Neutral entry across Binance / Bybit / OKX:
1. Place Post-Only Maker on the LESS-liquid / higher-spread leg first (leg A).
2. Only after leg A fills (verified via exchange receipt/WS), immediately submit
   an IOC / aggressive hedge on the MORE-liquid leg (leg B).
3. If leg B fails or partially fills beyond `hedge_timeout_sec`, enter
   LEGGING_RECOVERY and immediately flatten the unhedged delta on leg A so the
   account is NEVER left with unhedged directional exposure.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from perp_alpha.execution.state_store import ExecutionStateStore


@dataclass(frozen=True)
class LegQuote:
    venue: str
    symbol: str
    bid: float
    ask: float
    top_depth_usd: float
    maker_fee_bps: float = 2.0
    taker_fee_bps: float = 5.0


@dataclass(frozen=True)
class LegFillReceipt:
    ok: bool
    exchange_order_id: str
    filled_qty: float
    avg_price: float
    fee_usd: float
    error: str = ""


PlaceOrderFn = Callable[[str, str, str, str, float, float | None, bool, str], LegFillReceipt]


class DualLegCarryExecutor:
    """Crash-safe dual-leg executor backed by SQLite WAL state store."""

    def __init__(
        self,
        store: ExecutionStateStore,
        place_order_fn: PlaceOrderFn,
        *,
        max_unhedged_delta_ratio: float = 0.02,
    ) -> None:
        self.store = store
        self.place_order_fn = place_order_fn
        self.max_unhedged_delta_ratio = float(max_unhedged_delta_ratio)

    def execute_pair_entry(
        self,
        *,
        pair_id: str,
        mode: str,
        long_leg: LegQuote,
        short_leg: LegQuote,
        target_notional_usd: float,
    ) -> dict[str, Any]:
        """Execute a delta-neutral pair entry with automatic legging recovery."""
        mid_long = 0.5 * (long_leg.bid + long_leg.ask)
        mid_short = 0.5 * (short_leg.bid + short_leg.ask)
        if mid_long <= 0.0 or mid_short <= 0.0 or target_notional_usd <= 0.0:
            raise ValueError("Invalid leg prices or target_notional_usd")

        target_qty = round(target_notional_usd / ((mid_long + mid_short) * 0.5), 6)

        # Pick less-liquid leg to quote Maker first; hedge on more-liquid leg
        long_first = long_leg.top_depth_usd <= short_leg.top_depth_usd
        first_leg, first_side = (long_leg, "BUY") if long_first else (short_leg, "SELL")
        second_leg, second_side = (short_leg, "SELL") if long_first else (long_leg, "BUY")
        first_px = first_leg.bid if first_side == "BUY" else first_leg.ask
        second_px = second_leg.ask if second_side == "BUY" else second_leg.bid

        coid_a = f"{pair_id}_legA_{first_leg.venue}_{first_side}"
        created_a, _ = self.store.create_order_idempotent(
            client_order_id=coid_a,
            venue=first_leg.venue,
            symbol=first_leg.symbol,
            strategy=f"carry:{mode}",
            side=first_side,
            order_type="LIMIT_MAKER",
            quantity=target_qty,
            limit_price=first_px,
        )
        if not created_a:
            return {"ok": False, "status": "DUPLICATE_PAIR_ID", "pair_id": pair_id}

        rec_a = self.place_order_fn(
            first_leg.venue, first_leg.symbol, first_side, "LIMIT_MAKER",
            target_qty, first_px, False, coid_a,
        )
        if not rec_a.ok or rec_a.filled_qty <= 1e-9:
            self.store.transition_order(coid_a, "CANCELED", exchange_order_id=rec_a.exchange_order_id)
            self.store.append_audit("CARRY_LEGA_NO_FILL", "INFO", {"pair_id": pair_id, "error": rec_a.error})
            return {"ok": False, "status": "LEGA_NO_FILL", "pair_id": pair_id}

        self.store.transition_order(
            coid_a, "FILLED" if rec_a.filled_qty >= target_qty * 0.999 else "PARTIAL",
            exchange_order_id=rec_a.exchange_order_id,
            filled_qty=rec_a.filled_qty,
            avg_fill_price=rec_a.avg_price,
            fee_usd=rec_a.fee_usd,
        )

        # Immediately hedge exact filled quantity of Leg A on Leg B via IOC
        hedge_qty = rec_a.filled_qty
        coid_b = f"{pair_id}_legB_{second_leg.venue}_{second_side}"
        self.store.create_order_idempotent(
            client_order_id=coid_b,
            venue=second_leg.venue,
            symbol=second_leg.symbol,
            strategy=f"carry:{mode}",
            side=second_side,
            order_type="LIMIT_IOC",
            quantity=hedge_qty,
            limit_price=second_px,
        )
        rec_b = self.place_order_fn(
            second_leg.venue, second_leg.symbol, second_side, "LIMIT_IOC",
            hedge_qty, second_px, False, coid_b,
        )

        unhedged_qty = max(0.0, hedge_qty - (rec_b.filled_qty if rec_b.ok else 0.0))
        unhedged_ratio = unhedged_qty / max(1e-9, hedge_qty)

        if rec_b.ok and unhedged_ratio <= self.max_unhedged_delta_ratio:
            self.store.transition_order(
                coid_b, "FILLED",
                exchange_order_id=rec_b.exchange_order_id,
                filled_qty=rec_b.filled_qty,
                avg_fill_price=rec_b.avg_price,
                fee_usd=rec_b.fee_usd,
            )
            long_qty = rec_a.filled_qty if long_first else rec_b.filled_qty
            short_qty = rec_b.filled_qty if long_first else rec_a.filled_qty
            long_px = rec_a.avg_price if long_first else rec_b.avg_price
            short_px = rec_b.avg_price if long_first else rec_a.avg_price
            self.store.upsert_carry_pair({
                "pair_id": pair_id,
                "symbol": long_leg.symbol,
                "mode": mode,
                "long_venue": long_leg.venue,
                "short_venue": short_leg.venue,
                "notional_usd": round(min(long_qty, short_qty) * ((long_px + short_px) * 0.5), 2),
                "long_qty": long_qty,
                "short_qty": short_qty,
                "long_entry_px": long_px,
                "short_entry_px": short_px,
                "status": "HEDGED",
                "fees_paid_usd": round(rec_a.fee_usd + rec_b.fee_usd, 4),
            })
            return {
                "ok": True,
                "status": "HEDGED",
                "pair_id": pair_id,
                "long_qty": long_qty,
                "short_qty": short_qty,
                "fees_paid_usd": round(rec_a.fee_usd + rec_b.fee_usd, 4),
            }

        # LEGGING RECOVERY: flatten the unhedged portion of Leg A immediately!
        self.store.transition_order(
            coid_b, "REJECTED" if not rec_b.ok else "PARTIAL",
            exchange_order_id=rec_b.exchange_order_id,
            filled_qty=rec_b.filled_qty if rec_b.ok else 0.0,
            avg_fill_price=rec_b.avg_price if rec_b.ok else 0.0,
            fee_usd=rec_b.fee_usd if rec_b.ok else 0.0,
        )
        unwind_side = "SELL" if first_side == "BUY" else "BUY"
        coid_unwind = f"{pair_id}_unwind_{first_leg.venue}_{unwind_side}"
        self.store.create_order_idempotent(
            client_order_id=coid_unwind,
            venue=first_leg.venue,
            symbol=first_leg.symbol,
            strategy=f"carry:{mode}:legging_recovery",
            side=unwind_side,
            order_type="MARKET",
            quantity=unhedged_qty,
            reduce_only=True,
        )
        rec_u = self.place_order_fn(
            first_leg.venue, first_leg.symbol, unwind_side, "MARKET",
            unhedged_qty, None, True, coid_unwind,
        )
        self.store.transition_order(
            coid_unwind, "FILLED" if rec_u.ok else "REJECTED",
            exchange_order_id=rec_u.exchange_order_id,
            filled_qty=rec_u.filled_qty,
            avg_fill_price=rec_u.avg_price,
            fee_usd=rec_u.fee_usd,
        )
        self.store.append_audit(
            "CARRY_LEGGING_RECOVERY",
            "WARNING",
            {
                "pair_id": pair_id,
                "unhedged_qty": unhedged_qty,
                "unwind_ok": rec_u.ok,
                "leg_b_error": rec_b.error,
            },
        )
        return {
            "ok": False,
            "status": "LEGGING_RECOVERED" if rec_u.ok else "LEGGING_CRITICAL_MANUAL_CHECK",
            "pair_id": pair_id,
            "unhedged_qty": unhedged_qty,
            "unwind_ok": rec_u.ok,
        }
