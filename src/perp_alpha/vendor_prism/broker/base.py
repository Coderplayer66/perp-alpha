"""券商统一协议与标准化行情/持仓/订单数据结构。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from perp_alpha.vendor_prism.calendar import ET


class BrokerError(RuntimeError):
    """券商调用或账本校验异常。"""

    def __init__(self, category: str, message: str):
        self.category = category
        super().__init__(message)


@dataclass(frozen=True)
class Quote:
    """实时盘口报价。"""

    symbol: str
    bid: float
    ask: float
    last: float
    timestamp: datetime
    prev_close: float = 0.0
    change_pct: float = 0.0
    net_change: float = 0.0

    @property
    def mid(self) -> float:
        if self.bid > 0 and self.ask > 0:
            return (self.bid + self.ask) / 2.0
        if self.last > 0:
            return self.last
        return max(self.bid, self.ask, 0.0)

    @property
    def spread_bps(self) -> float:
        if self.bid <= 0 or self.ask <= 0 or self.ask < self.bid:
            return float("inf")
        mid = (self.bid + self.ask) / 2.0
        if mid <= 0:
            return float("inf")
        return (self.ask - self.bid) / mid * 10_000.0

    def age_seconds(self, now: datetime) -> float:
        ts = self.timestamp if self.timestamp.tzinfo else self.timestamp.replace(tzinfo=timezone.utc)
        ref = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
        return (ref - ts).total_seconds()


@dataclass(frozen=True)
class Position:
    """账户当前持仓。"""

    symbol: str
    quantity: float
    avg_price: float
    market_value: float = 0.0


@dataclass(frozen=True)
class OpenOrder:
    """未完结委托单。"""

    order_id: str
    symbol: str
    side: str
    quantity: float
    filled_quantity: float
    limit_price: float
    status: str
    created_at: datetime


class Broker(Protocol):
    """模拟盘与实盘共同遵守的最小交易接口。"""

    def cash(self) -> float: ...

    def positions(self) -> dict[str, Position]: ...

    def open_orders(self) -> list[OpenOrder]: ...

    def submit_limit(self, symbol: str, side: str, qty: float, limit_price: float) -> str: ...

    def cancel(self, order_id: str) -> None: ...

    def sync(self, quotes: dict[str, Quote] | None = None) -> None: ...

    def orders_today(self, day_str: str | None = None) -> int: ...

    def daily_pnl(self, day_str: str | None = None) -> float: ...

    def mark_stopped_out(self, symbol: str, day_str: str | None = None) -> None: ...

    def stopped_out_symbols(self, day_str: str | None = None) -> set[str]: ...


class LedgerBookkeepingMixin:
    """PaperBroker 与 LiveBroker 共享的日度下单计数、当日盈亏与止损冷却簿记。"""

    _ledger: dict

    def _day_key(self, day_str: str | None = None) -> str:
        return day_str or self._clock().astimezone(ET).date().isoformat()  # type: ignore[attr-defined]

    def orders_today(self, day_str: str | None = None) -> int:
        key = self._day_key(day_str)
        return int((self._ledger.get("orders_by_day") or {}).get(key, 0))

    def daily_pnl(self, day_str: str | None = None) -> float:
        key = self._day_key(day_str)
        day_rec = (self._ledger.get("daily_equity") or {}).get(key)
        if not isinstance(day_rec, dict):
            return 0.0
        default_start = float(getattr(self, "_initial_capital", 0.0))
        start_eq = float(day_rec.get("start_equity", default_start))
        last_eq = float(day_rec.get("last_equity", start_eq))
        return round(last_eq - start_eq, 4)

    def mark_stopped_out(self, symbol: str, day_str: str | None = None) -> None:
        key = self._day_key(day_str)
        bucket = self._ledger.setdefault("stopped_out_by_day", {}).setdefault(key, [])
        norm = symbol.strip().upper()
        if norm not in bucket:
            bucket.append(norm)
            self._save()  # type: ignore[attr-defined]

    def stopped_out_symbols(self, day_str: str | None = None) -> set[str]:
        key = self._day_key(day_str)
        return set((self._ledger.get("stopped_out_by_day") or {}).get(key, []))

    def _record_daily_equity(self, equity: float, day_key: str) -> None:
        daily = self._ledger.setdefault("daily_equity", {})
        if day_key not in daily:
            prev_eq = equity
            if daily:
                last_day = sorted(daily.keys())[-1]
                prev_eq = float(daily[last_day].get("last_equity", equity))
            daily[day_key] = {"start_equity": prev_eq, "last_equity": equity}
        else:
            daily[day_key]["last_equity"] = equity
