"""OKX V5 SWAP 永续合约统一适配器。"""

from __future__ import annotations

import math
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from perp_alpha.vendor_prism.broker.base import BrokerError
from perp_alpha.vendor_prism.data.bars import Bar
from perp_alpha.vendor_prism.io_utils import ensure_utc, generate_client_order_id
from perp_alpha.vendor_prism.venues.base import (
    TransportFn,
    build_failover_bases,
    get_cached_time_offset_ms,
    ms_to_utc,
    to_float,
)
from perp_alpha.vendor_prism.venues.crypto_protocol import (
    DEFAULT_OKX_BASE_URL,
    OKX_FALLBACK_BASES,
    execute_okx_v5_signed_request,
    execute_public_request,
    format_okx_iso_timestamp as format_okx_timestamp,  # noqa: F401
    sign_okx_v5_base64 as okx_sign_base64,  # noqa: F401
    sync_okx_server_time,
    unwrap_okx_v5_payload,
)
from perp_alpha.vendor_prism.venues.perps.base import (
    BaseOmniPerpAdapter,
    ExchangeProfile,
    OrderBookImbalance,
    compute_orderbook_imbalance,
    format_step_value,
    unconfigured_account_summary,
)

OKX_PROFILE = ExchangeProfile(
    venue_id="okx",
    display_name="OKX",
    display_name_zh="OKX 欧易",
    domain="crypto",
    perp_api_label="V5 USDT-SWAP Perpetual",
    supports_perpetuals=True,
    supports_tradfi_perps=False,
    supports_options=False,
    supports_alpha_pool=False,
    supports_funding_arb=True,
    maker_fee_bps=2.0,
    taker_fee_bps=5.0,
    default_min_notional_usd=5.0,
)

_OKX_BAR_MAP = {"1m": "1m", "5m": "5m", "15m": "15m", "30m": "30m", "1h": "1H", "4h": "4H", "1d": "1Dutc"}


def to_okx_swap_id(symbol: str) -> str:
    clean = str(symbol or "").strip().upper().replace("/", "-")
    if clean.endswith("-SWAP"):
        return clean
    clean = clean.replace("-", "")
    if clean.endswith("USDT") and len(clean) > 4:
        return f"{clean[:-4]}-USDT-SWAP"
    return f"{clean}-USDT-SWAP"


def from_okx_swap_id(inst_id: str) -> str:
    parts = str(inst_id or "").strip().upper().split("-")
    if len(parts) >= 2:
        return f"{parts[0]}{parts[1]}"
    return str(inst_id or "").strip().upper()


class OKXOmniAdapter(BaseOmniPerpAdapter):
    """实现 OmniExchangeAdapter 协议的 OKX V5 SWAP 衍生品适配器。"""

    profile = OKX_PROFILE

    def __init__(
        self,
        *,
        api_key: str = "",
        api_secret: str = "",
        passphrase: str = "",
        base_url: str = DEFAULT_OKX_BASE_URL,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._init_common(
            base_url=base_url,
            default_url=DEFAULT_OKX_BASE_URL,
            venue_label="OKX V5 SWAP",
            timeout=timeout,
            transport=transport,
            clock=clock,
        )
        self._api_key = str(api_key or "").strip()
        self._api_secret = str(api_secret or "").strip()
        self._passphrase = str(passphrase or "").strip()
        self._auto_sync_time = clock is None and transport is None
        cached_off = get_cached_time_offset_ms("okx") if self._auto_sync_time else None
        self._time_offset_ms = cached_off if cached_off is not None else 0
        self._time_synced = cached_off is not None

    def _set_base_url(self, base: str) -> None:
        self.base_url = base

    def sync_server_time(self) -> int:
        self._time_offset_ms = sync_okx_server_time(
            self._transport,
            self.base_url,
            timeout=self.timeout,
            cache_key="okx",
            clock=self._clock,
            persist_cache=self._auto_sync_time,
            fallback_bases=OKX_FALLBACK_BASES,
            on_base_switch=self._set_base_url,
            default_offset_ms=self._time_offset_ms,
        )
        self._time_synced = True
        return self._time_offset_ms

    @classmethod
    def from_runtime(
        cls,
        *,
        secrets_path: Path | None = None,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
    ) -> OKXOmniAdapter:
        from perp_alpha.vendor_prism.secrets_store import get_secret

        return cls(
            api_key=get_secret("okx_api_key", env_var="OKX_API_KEY", path=secrets_path),
            api_secret=get_secret("okx_api_secret", env_var="OKX_API_SECRET", path=secrets_path),
            passphrase=get_secret("okx_api_passphrase", env_var="OKX_API_PASSPHRASE", path=secrets_path),
            timeout=timeout,
            transport=transport,
        )

    def has_credentials(self) -> bool:
        return bool(self._api_key and self._api_secret and self._passphrase)

    def _candidate_bases(self) -> list[str]:
        return build_failover_bases(self.base_url, OKX_FALLBACK_BASES)

    def _signed_timestamp_dt(self) -> datetime:
        return ensure_utc(self._clock()) + timedelta(milliseconds=self._time_offset_ms)

    def _public_get(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        return execute_public_request(
            self._transport,
            self.base_url,
            path,
            params,
            timeout=self.timeout,
            venue_label="OKX V5 SWAP",
            unwrap_fn=lambda p: unwrap_okx_v5_payload(p, venue_label="OKX V5"),
            fallback_bases=OKX_FALLBACK_BASES,
            on_base_switch=self._set_base_url,
        )

    def _signed_request(self, method: str, path: str, *, params: dict[str, Any] | None = None, payload: dict[str, Any] | None = None, check_sub_order: bool = False) -> list[Any]:
        if not self.has_credentials():
            raise BrokerError("auth", "未配置 OKX API Key / Secret / Passphrase")
        return execute_okx_v5_signed_request(
            self._transport,
            method,
            self.base_url,
            path,
            api_key=self._api_key,
            api_secret=self._api_secret,
            passphrase=self._passphrase,
            timestamp_ms_fn=self._signed_timestamp_dt,
            params=params,
            json_body=payload,
            timeout=self.timeout,
            venue_label="OKX V5",
            fallback_bases=OKX_FALLBACK_BASES,
            resync_fn=self.sync_server_time,
            pre_sync_fn=self.sync_server_time if (self._auto_sync_time and not self._time_synced) else None,
            cache_key="okx",
            clear_cache_on_drift=self._auto_sync_time,
            on_base_switch=None if check_sub_order else self._set_base_url,
            check_sub_order=check_sub_order,
        )

    def _signed_get(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        return self._signed_request("GET", path, params=params)

    def _signed_post(self, path: str, payload: dict[str, Any]) -> list[Any]:
        return self._signed_request("POST", path, payload=payload or {}, check_sub_order=True)

    def exchange_info(self) -> dict[str, Any]:
        rows = self._public_get("/api/v5/public/instruments", {"instType": "SWAP"})
        symbols_meta: dict[str, dict[str, Any]] = {}
        by_type: dict[str, list[str]] = {"COIN": []}
        for r in rows:
            if not isinstance(r, dict) or r.get("state") != "live":
                continue
            inst_id = str(r.get("instId") or "")
            if not inst_id.endswith("-USDT-SWAP"):
                continue
            sym = from_okx_swap_id(inst_id)
            symbols_meta[sym] = {
                "symbol": sym,
                "inst_id": inst_id,
                "underlying_type": "COIN",
                "contract_type": "SWAP",
                "base_asset": sym[:-4],
                "quote_asset": "USDT",
                "tick_size": max(1e-9, to_float(r.get("tickSz"), 0.01)),
                "step_size": max(1e-9, to_float(r.get("lotSz"), 1.0)),
                "ct_val": max(1e-9, to_float(r.get("ctVal"), 1.0)),
                "min_sz": max(1e-9, to_float(r.get("minSz"), 1.0)),
                "min_notional": 5.0,
                "maint_margin_pct": 0.5,
            }
            by_type["COIN"].append(sym)
        self._meta_cache = dict(symbols_meta)
        return {"total_active": len(symbols_meta), "counts_by_type": {"COIN": len(by_type["COIN"])}, "by_type": by_type, "symbols": symbols_meta}

    def premium_index(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        tickers = self.ticker_24hr(symbol)
        targets = [symbol] if symbol else list(tickers.keys())[:20]
        for sym in targets:
            if not sym:
                continue
            inst_id = to_okx_swap_id(sym)
            mark = float((tickers.get(from_okx_swap_id(inst_id)) or {}).get("last_price") or 0.0)
            fr, next_ms = 0.0, 0
            try:
                frows = self._public_get("/api/v5/public/funding-rate", {"instId": inst_id})
                if frows and isinstance(frows[0], dict):
                    fr = to_float(frows[0].get("fundingRate"), 0.0)
                    next_ms = int(to_float(frows[0].get("fundingTime"), 0.0))
            except Exception:  # noqa: BLE001
                pass
            norm_sym = from_okx_swap_id(inst_id)
            out[norm_sym] = {
                "symbol": norm_sym,
                "mark_price": mark,
                "index_price": mark,
                "basis_bps": 0.0,
                "last_funding_rate": fr,
                "last_funding_pct": round(fr * 100.0, 4),
                "annualized_funding_pct": round(fr * 3.0 * 365.0 * 100.0, 2),
                "next_funding_ms": next_ms,
            }
        return out

    def ticker_24hr(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        rows = self._public_get("/api/v5/market/ticker", {"instId": to_okx_swap_id(symbol)}) if symbol else self._public_get("/api/v5/market/tickers", {"instType": "SWAP"})
        out: dict[str, dict[str, Any]] = {}
        for r in rows:
            if not isinstance(r, dict):
                continue
            inst_id = str(r.get("instId") or "")
            if not inst_id.endswith("-USDT-SWAP"):
                continue
            sym = from_okx_swap_id(inst_id)
            last = to_float(r.get("last"), 0.0)
            op24 = to_float(r.get("open24h"), last)
            chg = ((last - op24) / op24 * 100.0) if op24 > 1e-12 else 0.0
            out[sym] = {
                "symbol": sym,
                "last_price": last,
                "price_change_pct": round(chg, 2),
                "quote_volume_usd": to_float(r.get("volCcy24h"), 0.0) * last,
                "high_price": to_float(r.get("high24h"), last),
                "low_price": to_float(r.get("low24h"), last),
            }
        return out

    def open_interest_change(self, symbol: str, *, period: str = "15m", limit: int = 8) -> dict[str, Any]:
        del limit
        inst_id = to_okx_swap_id(symbol)
        sym = from_okx_swap_id(inst_id)
        try:
            rows = self._public_get("/api/v5/public/open-interest", {"instType": "SWAP", "instId": inst_id})
            if rows and isinstance(rows[0], dict):
                return {"symbol": sym, "open_interest": round(to_float(rows[0].get("oiCcy"), 0.0), 4), "open_interest_usd": round(to_float(rows[0].get("oiUsd"), 0.0), 2), "oi_change_pct": 0.0, "period": period}
        except Exception:  # noqa: BLE001
            pass
        return self._empty_oi(sym, period)

    def taker_long_short_ratio(self, symbol: str, *, period: str = "15m", limit: int = 4) -> dict[str, Any]:
        del limit
        inst_id = to_okx_swap_id(symbol)
        sym = from_okx_swap_id(inst_id)
        try:
            rows = self._public_get("/api/v5/market/trades", {"instId": inst_id, "limit": 60})
            buy_v = sum(to_float(r.get("sz"), 0.0) * to_float(r.get("px"), 1.0) for r in rows if isinstance(r, dict) and r.get("side") == "buy")
            sell_v = sum(to_float(r.get("sz"), 0.0) * to_float(r.get("px"), 1.0) for r in rows if isinstance(r, dict) and r.get("side") == "sell")
            ratio = (buy_v / sell_v) if sell_v > 1e-9 else (1.2 if buy_v > 0 else 1.0)
            return {"symbol": sym, "latest_ratio": round(ratio, 4), "window_ratio": round(ratio, 4), "buy_vol": round(buy_v, 2), "sell_vol": round(sell_v, 2), "period": period}
        except Exception:  # noqa: BLE001
            return self._empty_taker(sym, period)

    def orderbook_imbalance(self, symbol: str, *, depth: int = 20) -> OrderBookImbalance:
        inst_id = to_okx_swap_id(symbol)
        sym = from_okx_swap_id(inst_id)
        try:
            rows = self._public_get("/api/v5/market/books", {"instId": inst_id, "sz": max(5, min(20, int(depth)))})
            book = rows[0] if rows and isinstance(rows[0], dict) else {}
            return compute_orderbook_imbalance(sym, book.get("bids") or [], book.get("asks") or [])
        except Exception:  # noqa: BLE001
            return OrderBookImbalance(sym, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    def klines(self, symbol: str, *, interval: str = "1h", limit: int = 120, closed_only: bool = True) -> list[Bar]:
        inst_id = to_okx_swap_id(symbol)
        sym = from_okx_swap_id(inst_id)
        bar_str = _OKX_BAR_MAP.get(str(interval).lower(), "1H")
        rows = self._public_get("/api/v5/market/candles", {"instId": inst_id, "bar": bar_str, "limit": max(5, min(200, int(limit)))})
        bars: list[Bar] = []
        for row in reversed(rows):
            if not isinstance(row, (list, tuple)) or len(row) < 9:
                continue
            if closed_only and str(row[8]) != "1":
                continue
            o = to_float(row[1], 0.0)
            c = to_float(row[4], o)
            if o <= 0.0 or c <= 0.0:
                continue
            bars.append(Bar(symbol=sym, timestamp=ms_to_utc(row[0], ensure_utc(self._clock())), open=o, high=to_float(row[2], o), low=to_float(row[3], o), close=c, volume=to_float(row[5], 0.0)))
        return bars

    def account_summary(self) -> dict[str, Any]:
        if not self.has_credentials():
            return unconfigured_account_summary("未配置 OKX API 凭据")
        try:
            bal_rows = self._signed_get("/api/v5/account/balance", {"ccy": "USDT"})
            pos_rows = self._signed_get("/api/v5/account/positions", {"instType": "SWAP"})
            first_bal = bal_rows[0] if (bal_rows and isinstance(bal_rows[0], dict)) else {}
            tot_eq = to_float(first_bal.get("totalEq"), 0.0)
            avail_eq = tot_eq
            details = first_bal.get("details")
            if isinstance(details, list) and details:
                acc_avail = sum(to_float(d.get("availEq", d.get("availBal")), 0.0) for d in details if isinstance(d, dict))
                if acc_avail > 0.0 or tot_eq == 0.0:
                    avail_eq = acc_avail
            active_pos: list[dict[str, Any]] = []
            for p in (pos_rows if isinstance(pos_rows, list) else []):
                if not isinstance(p, dict):
                    continue
                pos_sz = to_float(p.get("pos"), 0.0)
                if abs(pos_sz) <= 1e-9:
                    continue
                mark = to_float(p.get("markPx"), to_float(p.get("avgPx"), 0.0))
                liq = to_float(p.get("liqPx"), 0.0)
                buf = (abs(mark - liq) / mark * 100.0) if (mark > 0 and liq > 0) else 100.0
                active_pos.append({
                    "symbol": from_okx_swap_id(str(p.get("instId") or "")),
                    "side": "LONG" if pos_sz > 0 else "SHORT",
                    "quantity": abs(pos_sz),
                    "entry_price": round(to_float(p.get("avgPx"), 0.0), 6),
                    "mark_price": round(mark, 6),
                    "liquidation_price": round(liq, 6),
                    "liq_buffer_pct": round(buf, 2),
                    "unrealized_pnl_usd": round(to_float(p.get("upl"), 0.0), 4),
                    "notional_usd": round(to_float(p.get("notionalUsd"), 0.0), 2),
                    "leverage": int(to_float(p.get("lever"), 1.0)),
                    "margin_mode": "ISOLATED" if str(p.get("mgnMode") or "").lower() == "isolated" else "CROSS",
                })
            return {
                "status": "ready",
                "configured": True,
                "wallet_balance_usd": round(tot_eq, 2),
                "unrealized_pnl_usd": round(sum(p["unrealized_pnl_usd"] for p in active_pos), 2),
                "margin_balance_usd": round(tot_eq, 2),
                "available_balance_usd": round(avail_eq, 2),
                "maint_margin_usd": 0.0,
                "margin_ratio_pct": 0.0,
                "open_orders_count": 0,
                "positions": active_pos,
                "message": "OKX V5 SWAP 账户只读同步正常",
            }
        except BrokerError as err:
            out = unconfigured_account_summary(str(err))
            out["status"] = "permission_denied" if getattr(err, "category", "") == "auth" else "network_error"
            out["configured"] = True
            return out

    def ensure_isolated_and_leverage(self, symbol: str, leverage: int) -> dict[str, Any]:
        inst_id = to_okx_swap_id(symbol)
        lev = int(leverage)
        if lev < 1 or lev > 125:
            raise BrokerError("rejected", f"无效杠杆倍数 {lev}x，需在交易所支持范围 [1x, 125x] 内。")
        ack = self._signed_post("/api/v5/account/set-leverage", {"instId": inst_id, "lever": str(lev), "mgnMode": "isolated"})
        return {"symbol": from_okx_swap_id(inst_id), "inst_id": inst_id, "marginType": "ISOLATED", "leverage": lev, "exchange_ack": ack}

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
        client_order_id: str | None = None,
    ) -> dict[str, Any]:
        inst_id = to_okx_swap_id(symbol)
        sym = from_okx_swap_id(inst_id)
        okx_side = {"LONG": "buy", "BUY": "buy", "SHORT": "sell", "SELL": "sell"}.get(str(side or "").strip().upper(), "")
        if not okx_side:
            raise BrokerError("rejected", f"非法 OKX SWAP 方向: {side}")
        if not (math.isfinite(float(quantity)) and math.isfinite(float(limit_price)) and math.isfinite(float(stop_price))):
            raise BrokerError("rejected", "开仓数量、限价与止损价必须为有限实数")
        if float(quantity) <= 0.0 or float(limit_price) <= 0.0 or float(stop_price) <= 0.0:
            raise BrokerError("rejected", "开仓数量、限价与服务端止损价必须严格 > 0")

        self.ensure_isolated_and_leverage(sym, leverage)
        if sym not in self._meta_cache and not self._has_custom_transport:
            try:
                self.exchange_info()
            except Exception:  # noqa: BLE001
                pass
        meta = self._meta_cache.get(sym) or {}
        ct_val = max(1e-9, float(meta.get("ct_val") or 1.0))
        lot_sz = max(1e-9, float(meta.get("step_size") or 1.0))
        min_sz = max(0.0, float(meta.get("min_sz") or lot_sz))
        tick_sz = max(1e-9, float(meta.get("tick_size") or 0.0001))

        sz_str = format_step_value(float(quantity) / ct_val, lot_sz, rounding="down")
        if to_float(sz_str, 0.0) < max(1e-9, min_sz):
            raise BrokerError("rejected", f"{inst_id} 换算张数 ({sz_str}) 低于最小开仓张数 minSz={min_sz}")
        px_str = format_step_value(limit_price, tick_sz, rounding="down" if okx_side == "buy" else "up")
        stop_str = format_step_value(stop_price, tick_sz, rounding="nearest")
        algo_ord: dict[str, Any] = {"slTriggerPx": stop_str, "slOrdPx": "-1", "slTriggerPxType": "mark"}
        if take_profit_price is not None and float(take_profit_price) > 0.0:
            algo_ord["tpTriggerPx"] = format_step_value(take_profit_price, tick_sz, rounding="nearest")
            algo_ord["tpOrdPx"] = "-1"
            algo_ord["tpTriggerPxType"] = "mark"
        cl_ord_id = str(client_order_id or generate_client_order_id("PQOKF"))
        res = self._signed_post(
            "/api/v5/trade/order",
            {
                "instId": inst_id, "tdMode": "isolated", "side": okx_side, "ordType": "post_only",
                "sz": sz_str, "px": px_str, "clOrdId": cl_ord_id, "attachAlgoOrds": [algo_ord],
            },
        )
        return {
            "symbol": sym, "inst_id": inst_id, "side": okx_side.upper(), "margin_mode": "ISOLATED",
            "leverage": int(leverage), "contracts": sz_str, "client_order_id": cl_ord_id, "entry_order": res, "stop_order": algo_ord,
        }

    def reduce_position(self, symbol: str, side: str, quantity: float, *, client_order_id: str | None = None) -> dict[str, Any]:
        inst_id = to_okx_swap_id(symbol)
        sym = from_okx_swap_id(inst_id)
        close_side = {"LONG": "sell", "SELL": "sell", "SHORT": "buy", "BUY": "buy"}.get(str(side or "").strip().upper(), "")
        if not close_side:
            raise BrokerError("rejected", f"非法 OKX SWAP 减仓方向: {side}")
        if not math.isfinite(float(quantity)) or float(quantity) <= 0.0:
            raise BrokerError("rejected", "OKX 减仓数量必须为有限正数 (> 0)")
        meta = self._meta_cache.get(sym) or {}
        ct_val = max(1e-9, float(meta.get("ct_val") or 1.0))
        lot_sz = max(1e-9, float(meta.get("step_size") or 1.0))
        sz_str = format_step_value(float(quantity) / ct_val, lot_sz, rounding="down")
        if to_float(sz_str, 0.0) <= 0.0:
            raise BrokerError("rejected", f"{inst_id} 换算减仓张数为 0")
        cl_ord_id = str(client_order_id or generate_client_order_id("PQR"))
        res = self._signed_post(
            "/api/v5/trade/order",
            {"instId": inst_id, "tdMode": "isolated", "side": close_side, "ordType": "market", "sz": sz_str, "reduceOnly": True, "clOrdId": cl_ord_id},
        )
        return {"symbol": sym, "inst_id": inst_id, "side": close_side.upper(), "contracts": sz_str, "client_order_id": cl_ord_id, "order": res}

    def flatten_position(self, symbol: str) -> dict[str, Any]:
        inst_id = to_okx_swap_id(symbol)
        ack = self._signed_post("/api/v5/trade/close-position", {"instId": inst_id, "mgnMode": "isolated", "autoCxl": True})
        return {"symbol": from_okx_swap_id(inst_id), "inst_id": inst_id, "closed_orders": ack}
