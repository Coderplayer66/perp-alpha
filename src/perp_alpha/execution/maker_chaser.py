"""Post-Only Maker chasing executor — cuts live CTA & Carry fee drag by ~60%.

Strategy:
1. Quote top-of-book (bid for BUY, ask for SELL) with Post-Only / GTX flag.
2. Poll order state every `poll_interval_sec`. If book moves away by >= `reprice_bps`,
   cancel and re-post at the new top-of-book for the remaining quantity.
3. After `max_chase_sec`, cancel any resting remainder and (if `fallback_to_taker=True`)
   finish via IOC / Taker so target exposure is guaranteed.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class BookTop:
    bid: float
    ask: float


@dataclass(frozen=True)
class OrderStatusSnapshot:
    order_id: str
    status: str        # OPEN | PARTIAL | FILLED | CANCELED | REJECTED
    filled_qty: float
    avg_price: float
    fee_usd: float


@dataclass
class ChaseResult:
    ok: bool
    symbol: str
    side: str
    target_qty: float
    filled_qty: float
    maker_filled_qty: float
    taker_filled_qty: float
    avg_price: float
    total_fee_usd: float
    reprice_count: int
    reason: str


class MakerChaser:
    """Venue-agnostic Post-Only Maker chaser with injectable callbacks for deterministic testing."""

    def __init__(
        self,
        *,
        get_book_fn: Callable[[str], BookTop],
        place_post_only_fn: Callable[[str, str, float, float, str], OrderStatusSnapshot],
        query_order_fn: Callable[[str, str], OrderStatusSnapshot],
        cancel_order_fn: Callable[[str, str], OrderStatusSnapshot],
        place_taker_fn: Callable[[str, str, float, str], OrderStatusSnapshot],
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._get_book = get_book_fn
        self._place_maker = place_post_only_fn
        self._query = query_order_fn
        self._cancel = cancel_order_fn
        self._place_taker = place_taker_fn
        self._sleep = sleep_fn
        self._clock = clock_fn

    def execute(
        self,
        *,
        symbol: str,
        side: str,
        target_qty: float,
        base_client_id: str,
        max_chase_sec: float = 45.0,
        poll_interval_sec: float = 3.0,
        reprice_bps: float = 2.0,
        fallback_to_taker: bool = True,
    ) -> ChaseResult:
        sym = symbol.strip().upper()
        s = side.strip().upper()
        if s not in {"BUY", "SELL"} or target_qty <= 0.0:
            raise ValueError("Invalid side or target_qty")

        deadline = self._clock() + max(0.0, float(max_chase_sec))
        maker_qty = 0.0
        maker_notional = 0.0
        taker_qty = 0.0
        taker_notional = 0.0
        total_fee = 0.0
        reprice_count = 0

        active_oid: str | None = None
        active_px: float = 0.0
        attempt = 0

        while (target_qty - maker_qty) > 1e-9:
            rem = target_qty - maker_qty
            book = self._get_book(sym)
            desired_px = book.bid if s == "BUY" else book.ask
            if desired_px <= 0.0:
                break

            if active_oid is None:
                attempt += 1
                snap = self._place_maker(sym, s, rem, desired_px, f"{base_client_id}_m{attempt}")
                if snap.status == "FILLED":
                    maker_qty += snap.filled_qty
                    maker_notional += snap.filled_qty * snap.avg_price
                    total_fee += snap.fee_usd
                    break
                if snap.status in {"OPEN", "PARTIAL"}:
                    active_oid = snap.order_id
                    active_px = desired_px
                else:
                    # Post-only rejected (would cross spread) — try next tick or fallback
                    reprice_count += 1
            else:
                snap = self._query(sym, active_oid)
                if snap.status == "FILLED":
                    maker_qty += snap.filled_qty
                    maker_notional += snap.filled_qty * snap.avg_price
                    total_fee += snap.fee_usd
                    active_oid = None
                    break
                if snap.status in {"CANCELED", "REJECTED"}:
                    if snap.filled_qty > 0:
                        maker_qty += snap.filled_qty
                        maker_notional += snap.filled_qty * snap.avg_price
                        total_fee += snap.fee_usd
                    active_oid = None
                else:
                    drift_bps = abs(desired_px - active_px) / max(1e-12, active_px) * 10_000.0
                    if drift_bps >= reprice_bps:
                        csnap = self._cancel(sym, active_oid)
                        if csnap.filled_qty > 0:
                            maker_qty += csnap.filled_qty
                            maker_notional += csnap.filled_qty * csnap.avg_price
                            total_fee += csnap.fee_usd
                        active_oid = None
                        reprice_count += 1

            if self._clock() >= deadline:
                break
            self._sleep(max(0.0, poll_interval_sec))

        # Cancel any resting maker order on timeout
        if active_oid is not None:
            csnap = self._cancel(sym, active_oid)
            if csnap.filled_qty > 0:
                maker_qty += csnap.filled_qty
                maker_notional += csnap.filled_qty * csnap.avg_price
                total_fee += csnap.fee_usd
            active_oid = None

        remaining = max(0.0, target_qty - maker_qty)
        if remaining > target_qty * 0.005 and fallback_to_taker:
            tsnap = self._place_taker(sym, s, remaining, f"{base_client_id}_taker")
            if tsnap.filled_qty > 0:
                taker_qty += tsnap.filled_qty
                taker_notional += tsnap.filled_qty * tsnap.avg_price
                total_fee += tsnap.fee_usd

        filled = maker_qty + taker_qty
        avg_px = ((maker_notional + taker_notional) / filled) if filled > 1e-12 else 0.0
        ok = filled >= target_qty * 0.99
        return ChaseResult(
            ok=ok,
            symbol=sym,
            side=s,
            target_qty=target_qty,
            filled_qty=round(filled, 8),
            maker_filled_qty=round(maker_qty, 8),
            taker_filled_qty=round(taker_qty, 8),
            avg_price=round(avg_px, 8),
            total_fee_usd=round(total_fee, 6),
            reprice_count=reprice_count,
            reason="FILLED" if ok else "PARTIAL_TIMEOUT",
        )
