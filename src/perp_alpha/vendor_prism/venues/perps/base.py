"""多交易所统一衍生品适配器抽象协议、公共基类与共享微结构统计辅助工具。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal, ROUND_DOWN, ROUND_HALF_UP, ROUND_UP
import math
from typing import Any, Callable, Protocol, Sequence

from perp_alpha.vendor_prism.data.bars import Bar
from perp_alpha.vendor_prism.security.host_sentinel import HostSecuritySentinel
from perp_alpha.vendor_prism.venues.base import TransportFn, make_json_transport, to_float


def quantize_step(value: float, step: float, *, rounding: str = "down") -> float:
    """按交易所 stepSize / tickSize 精确规整数值，杜绝浮点尾数导致 -1111 精度拒单。"""
    val = float(value)
    st = float(step)
    if not math.isfinite(val) or val <= 0.0:
        return 0.0
    if not math.isfinite(st) or st <= 0.0:
        return val
    d_val = Decimal(str(val))
    d_step = Decimal(str(st)).normalize()
    rmode = {
        "down": ROUND_DOWN,
        "up": ROUND_UP,
        "nearest": ROUND_HALF_UP,
    }.get(str(rounding).lower(), ROUND_DOWN)
    units = (d_val / d_step).to_integral_value(rounding=rmode)
    return float((units * d_step).normalize())


def format_step_value(value: float, step: float, *, rounding: str = "down") -> str:
    """按 stepSize / tickSize 规整并格式化为无科学计数法的十进制字符串。"""
    val = float(value)
    st = float(step)
    if not math.isfinite(val) or val <= 0.0:
        return "0"
    if not math.isfinite(st) or st <= 0.0:
        return f"{val:.8f}".rstrip("0").rstrip(".") or "0"
    d_val = Decimal(str(val))
    d_step = Decimal(str(st)).normalize()
    rmode = {
        "down": ROUND_DOWN,
        "up": ROUND_UP,
        "nearest": ROUND_HALF_UP,
    }.get(str(rounding).lower(), ROUND_DOWN)
    q = (d_val / d_step).to_integral_value(rounding=rmode) * d_step
    txt = format(q.normalize(), "f")
    if "." in txt:
        txt = txt.rstrip("0").rstrip(".")
    return txt or "0"


@dataclass(frozen=True)
class ExchangeProfile:
    """交易所真实能力画像：驱动前端顶栏子分区、资产池与执行费率模型。"""

    venue_id: str
    display_name: str
    display_name_zh: str
    domain: str  # "tradfi" | "crypto"
    perp_api_label: str
    supports_perpetuals: bool
    supports_tradfi_perps: bool
    supports_options: bool
    supports_alpha_pool: bool
    supports_funding_arb: bool
    maker_fee_bps: float
    taker_fee_bps: float
    default_min_notional_usd: float = 5.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class OrderBookImbalance:
    """L2 盘口深度失衡快照（用于微结构流动性承接与方向过滤）。"""

    symbol: str
    best_bid: float
    best_ask: float
    spread_bps: float
    bid_notional_top10: float
    ask_notional_top10: float
    imbalance_ratio: float  # [-1.0, +1.0], >0 买盘占优, <0 卖盘占优

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class OmniExchangeAdapter(Protocol):
    """Binance / Bybit / OKX / Bitget / Gate.io / KuCoin / Hyperliquid 统一衍生品协议。"""

    profile: ExchangeProfile

    def has_credentials(self) -> bool: ...

    def exchange_info(self) -> dict[str, Any]: ...

    def premium_index(self, symbol: str | None = None) -> dict[str, dict[str, Any]]: ...

    def ticker_24hr(self, symbol: str | None = None) -> dict[str, dict[str, Any]]: ...

    def open_interest_change(self, symbol: str, *, period: str = "15m", limit: int = 8) -> dict[str, Any]: ...

    def taker_long_short_ratio(self, symbol: str, *, period: str = "15m", limit: int = 4) -> dict[str, Any]: ...

    def orderbook_imbalance(self, symbol: str, *, depth: int = 20) -> OrderBookImbalance: ...

    def klines(
        self,
        symbol: str,
        *,
        interval: str = "1h",
        limit: int = 120,
        closed_only: bool = True,
    ) -> list[Bar]: ...

    def options_iv_summary(self, underlying: str = "BTCUSDT") -> dict[str, Any] | None: ...

    def alpha_hot_tokens(self, limit: int = 15) -> list[dict[str, Any]]: ...

    def account_summary(self) -> dict[str, Any]: ...

    def place_maker_protected_entry(
        self,
        *,
        symbol: str,
        side: str,
        quantity: float,
        leverage: int,
        limit_price: float,
        stop_price: float,
        take_profit_price: float | None = None,
    ) -> dict[str, Any]: ...

    def flatten_position(self, symbol: str) -> dict[str, Any]: ...


def build_hardened_transport(venue_label: str, transport: TransportFn | None = None) -> tuple[Any, TransportFn]:
    """统一构造经 HostSecuritySentinel 加固的 TLS 上下文与 JSON 传输器。"""
    ssl_ctx = HostSecuritySentinel.create_hardened_ssl_context(verify_cert=True)
    tx = transport or make_json_transport(
        venue_label=venue_label,
        ssl_context=ssl_ctx,
        max_bytes=16 * 1024 * 1024,
    )
    return ssl_ctx, tx


def compute_orderbook_imbalance(
    symbol: str,
    bids: Sequence[Any],
    asks: Sequence[Any],
    *,
    dict_price_key: str | None = None,
    dict_size_key: str | None = None,
) -> OrderBookImbalance:
    """统一计算前 10 档 L2 盘口价差与买卖失衡比。"""

    def _pair(entry: Any) -> tuple[float, float]:
        if dict_price_key and dict_size_key and isinstance(entry, dict):
            return to_float(entry.get(dict_price_key), 0.0), abs(to_float(entry.get(dict_size_key), 0.0))
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            return to_float(entry[0], 0.0), abs(to_float(entry[1], 0.0))
        return 0.0, 0.0

    best_bid = _pair(bids[0])[0] if bids else 0.0
    best_ask = _pair(asks[0])[0] if asks else 0.0
    mid = (best_bid + best_ask) / 2.0 if (best_bid > 0 and best_ask > 0) else 0.0
    spread_bps = ((best_ask - best_bid) / mid * 10000.0) if mid > 1e-12 else 0.0
    bid_val = sum(p * q for p, q in (_pair(x) for x in bids[:10]))
    ask_val = sum(p * q for p, q in (_pair(x) for x in asks[:10]))
    tot = bid_val + ask_val
    imb = ((bid_val - ask_val) / tot) if tot > 1e-12 else 0.0
    return OrderBookImbalance(
        symbol=symbol,
        best_bid=best_bid,
        best_ask=best_ask,
        spread_bps=round(spread_bps, 2),
        bid_notional_top10=round(bid_val, 2),
        ask_notional_top10=round(ask_val, 2),
        imbalance_ratio=round(imb, 4),
    )


def unconfigured_account_summary(message: str) -> dict[str, Any]:
    return {
        "status": "unconfigured",
        "configured": False,
        "wallet_balance_usd": 0.0,
        "unrealized_pnl_usd": 0.0,
        "margin_balance_usd": 0.0,
        "available_balance_usd": 0.0,
        "maint_margin_usd": 0.0,
        "margin_ratio_pct": 0.0,
        "open_orders_count": 0,
        "positions": [],
        "message": message,
    }


class BaseOmniPerpAdapter:
    """共享基础设施：默认选项空能力、标准化未平仓/主动买盘兜底返回。"""

    def _init_common(
        self,
        *,
        base_url: str,
        default_url: str,
        venue_label: str,
        timeout: float,
        transport: TransportFn | None,
        clock: Callable[[], datetime] | None,
    ) -> None:
        self.base_url = str(base_url or default_url).strip().rstrip("/")
        self.timeout = max(1.0, float(timeout))
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._meta_cache: dict[str, dict[str, Any]] = {}
        self._has_custom_transport = transport is not None
        self._ssl_context, self._transport = build_hardened_transport(venue_label, transport)

    def options_iv_summary(self, underlying: str = "BTCUSDT") -> dict[str, Any] | None:
        del underlying
        return None

    def alpha_hot_tokens(self, limit: int = 15) -> list[dict[str, Any]]:
        del limit
        return []

    @staticmethod
    def _empty_oi(symbol: str, period: str) -> dict[str, Any]:
        return {"symbol": symbol, "open_interest": 0.0, "open_interest_usd": 0.0, "oi_change_pct": 0.0, "period": period}

    @staticmethod
    def _empty_taker(symbol: str, period: str) -> dict[str, Any]:
        return {"symbol": symbol, "latest_ratio": 1.0, "window_ratio": 1.0, "buy_vol": 0.0, "sell_vol": 0.0, "period": period}
