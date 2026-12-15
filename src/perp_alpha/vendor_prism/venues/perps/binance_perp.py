"""Binance USDⓈ-M 永续合约、欧式期权 (eapi) 与 Alpha 池统一协议与适配器。"""

from __future__ import annotations

import math
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from perp_alpha.vendor_prism.broker.base import BrokerError
from perp_alpha.vendor_prism.data.bars import Bar
from perp_alpha.vendor_prism.io_utils import ensure_utc, generate_client_order_id
from perp_alpha.vendor_prism.venues.base import (
    TransportFn,
    decode_transport_result,
    get_cached_time_offset_ms,
    ms_to_utc,
    to_float,
)
from perp_alpha.vendor_prism.venues.crypto_protocol import (
    DEFAULT_BINANCE_FAPI_URL,
    datetime_to_epoch_ms,
    execute_binance_signed_request,
    execute_public_request,
    format_decimal as _fmt_decimal,
    sign_binance_hmac_sha256 as binance_hmac_sha256,  # noqa: F401
    sync_binance_server_time,
    unwrap_binance_payload,
)
from perp_alpha.vendor_prism.venues.perps.base import (
    BaseOmniPerpAdapter,
    ExchangeProfile,
    OrderBookImbalance,
    compute_orderbook_imbalance,
    format_step_value,
    unconfigured_account_summary,
)

DEFAULT_BINANCE_EAPI_URL = "https://eapi.binance.com"
DEFAULT_BINANCE_ALPHA_URL = (
    "https://www.binance.com/bapi/defi/v1/public/wallet-direct/buw/wallet/cex/alpha/all/token/list"
)
MAX_HARD_LEVERAGE = 125
_ANNUALIZED_FUNDING_MULT = 3.0 * 365.0 * 100.0

BINANCE_PROFILE = ExchangeProfile(
    venue_id="binance",
    display_name="Binance",
    display_name_zh="币安",
    domain="crypto",
    perp_api_label="USD-M Perpetual (fapi)",
    supports_perpetuals=True,
    supports_tradfi_perps=True,
    supports_options=True,
    supports_alpha_pool=True,
    supports_funding_arb=True,
    maker_fee_bps=2.0,
    taker_fee_bps=5.0,
    default_min_notional_usd=5.0,
)


def _safe_float(v: Any, default: float = 0.0) -> float:
    return to_float(v, default)


def _norm_fapi_symbol(symbol: str) -> str:
    clean = str(symbol or "").strip().upper().replace("/", "").replace("-", "")
    if clean and not clean.endswith(("USDT", "USDC", "BUSD")):
        clean = f"{clean}USDT"
    return clean


class BinanceFuturesClient(BaseOmniPerpAdapter):
    """币安 USDⓈ-M 永续合约客户端（仅限逐仓 ISOLATED + 原子绑定服务端 STOP_MARKET）。"""

    def __init__(
        self,
        *,
        api_key: str = "",
        api_secret: str = "",
        base_url: str = DEFAULT_BINANCE_FAPI_URL,
        recv_window: int = 5000,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._init_common(
            base_url=base_url,
            default_url=DEFAULT_BINANCE_FAPI_URL,
            venue_label="Binance USD-M Futures",
            timeout=timeout,
            transport=transport,
            clock=clock,
        )
        self._api_key = str(api_key or "").strip()
        self._api_secret = str(api_secret or "").strip()
        self.recv_window = max(1000, int(recv_window))
        self._auto_sync_time = clock is None and transport is None
        cached_off = get_cached_time_offset_ms("binance_futures") if self._auto_sync_time else None
        self._time_offset_ms = cached_off if cached_off is not None else 0
        self._time_synced = cached_off is not None

    def sync_server_time(self) -> int:
        self._time_offset_ms = sync_binance_server_time(
            self._transport,
            self.base_url,
            "/fapi/v1/time",
            timeout=self.timeout,
            cache_key="binance_futures",
            clock=self._clock,
            persist_cache=self._auto_sync_time,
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
    ) -> BinanceFuturesClient:
        from perp_alpha.vendor_prism.secrets_store import get_secret

        return cls(
            api_key=get_secret("binance_api_key", env_var="BINANCE_API_KEY", path=secrets_path),
            api_secret=get_secret("binance_api_secret", env_var="BINANCE_API_SECRET", path=secrets_path),
            timeout=timeout,
            transport=transport,
        )

    def has_credentials(self) -> bool:
        return bool(self._api_key and self._api_secret)

    def _public_request(self, path: str, params: list[tuple[str, Any]] | dict[str, Any] | None = None) -> Any:
        return execute_public_request(
            self._transport,
            self.base_url,
            path,
            params,
            timeout=self.timeout,
            venue_label="Binance USD-M Futures",
            unwrap_fn=lambda p: unwrap_binance_payload(p, venue_label="Binance Futures"),
        )

    def _signed_request(self, method: str, path: str, params: list[tuple[str, Any]] | dict[str, Any] | None = None) -> Any:
        if not self.has_credentials():
            raise BrokerError("auth", "未配置 Binance API Key / Secret（无法访问合约账户接口）")
        return execute_binance_signed_request(
            self._transport,
            method,
            self.base_url,
            path,
            api_key=self._api_key,
            api_secret=self._api_secret,
            timestamp_ms_fn=lambda: datetime_to_epoch_ms(self._clock()) + self._time_offset_ms,
            recv_window=self.recv_window,
            params=params,
            timeout=self.timeout,
            venue_label="Binance USD-M Futures",
            resync_fn=self.sync_server_time,
            pre_sync_fn=self.sync_server_time if (self._auto_sync_time and not self._time_synced) else None,
            cache_key="binance_futures",
            clear_cache_on_drift=self._auto_sync_time,
            unwrap_fn=lambda p: unwrap_binance_payload(p, venue_label="Binance Futures"),
        )

    def exchange_info(self) -> dict[str, Any]:
        payload = self._public_request("/fapi/v1/exchangeInfo")
        symbols_meta: dict[str, dict[str, Any]] = {}
        by_type: dict[str, list[str]] = {}
        for row in payload.get("symbols") or []:
            if not isinstance(row, dict) or row.get("status") != "TRADING":
                continue
            sym = str(row.get("symbol") or "").upper()
            if not sym:
                continue
            utype = str(row.get("underlyingType") or "COIN").upper()
            tick_size, step_size, min_notional = 0.01, 0.001, 5.0
            for f in row.get("filters") or []:
                ftype = str(f.get("filterType") or "")
                if ftype == "PRICE_FILTER":
                    tick_size = max(1e-9, _safe_float(f.get("tickSize"), 0.01))
                elif ftype == "LOT_SIZE":
                    step_size = max(1e-9, _safe_float(f.get("stepSize"), 0.001))
                elif ftype == "MIN_NOTIONAL":
                    min_notional = max(1.0, _safe_float(f.get("notional"), 5.0))
            symbols_meta[sym] = {
                "symbol": sym,
                "underlying_type": utype,
                "contract_type": str(row.get("contractType") or "PERPETUAL").upper(),
                "base_asset": str(row.get("baseAsset") or ""),
                "quote_asset": str(row.get("quoteAsset") or "USDT"),
                "price_precision": int(row.get("pricePrecision") or 2),
                "quantity_precision": int(row.get("quantityPrecision") or 3),
                "tick_size": tick_size,
                "step_size": step_size,
                "min_notional": min_notional,
                "maint_margin_pct": _safe_float(row.get("maintMarginPercent"), 2.5),
            }
            by_type.setdefault(utype, []).append(sym)
        self._meta_cache = dict(symbols_meta)
        return {
            "total_active": len(symbols_meta),
            "counts_by_type": {k: len(v) for k, v in sorted(by_type.items())},
            "by_type": by_type,
            "symbols": symbols_meta,
        }

    def premium_index(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        params = {"symbol": _norm_fapi_symbol(symbol)} if symbol else None
        payload = self._public_request("/fapi/v1/premiumIndex", params)
        rows = [payload] if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            sym = str(row.get("symbol") or "").upper()
            if not sym:
                continue
            mark = _safe_float(row.get("markPrice"), 0.0)
            index = _safe_float(row.get("indexPrice"), mark)
            fr = _safe_float(row.get("lastFundingRate"), 0.0)
            basis_bps = ((mark - index) / index * 10000.0) if index > 1e-12 else 0.0
            out[sym] = {
                "symbol": sym,
                "mark_price": mark,
                "index_price": index,
                "basis_bps": round(basis_bps, 2),
                "last_funding_rate": fr,
                "last_funding_pct": round(fr * 100.0, 4),
                "annualized_funding_pct": round(fr * _ANNUALIZED_FUNDING_MULT, 2),
                "next_funding_ms": int(_safe_float(row.get("nextFundingTime"), 0.0)),
            }
        return out

    def ticker_24hr(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        params = {"symbol": _norm_fapi_symbol(symbol)} if symbol else None
        payload = self._public_request("/fapi/v1/ticker/24hr", params)
        rows = [payload] if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            sym = str(row.get("symbol") or "").upper()
            if sym:
                out[sym] = {
                    "symbol": sym,
                    "last_price": _safe_float(row.get("lastPrice"), 0.0),
                    "price_change_pct": _safe_float(row.get("priceChangePercent"), 0.0),
                    "quote_volume_usd": _safe_float(row.get("quoteVolume"), 0.0),
                    "high_price": _safe_float(row.get("highPrice"), 0.0),
                    "low_price": _safe_float(row.get("lowPrice"), 0.0),
                }
        return out

    def open_interest_change(self, symbol: str, *, period: str = "15m", limit: int = 8) -> dict[str, Any]:
        sym = _norm_fapi_symbol(symbol)
        oi_now, oi_change_pct, oi_usd = 0.0, 0.0, 0.0
        try:
            hist = self._public_request(
                "/futures/data/openInterestHist",
                {"symbol": sym, "period": period, "limit": max(2, min(30, int(limit)))},
            )
            if isinstance(hist, list) and len(hist) >= 2:
                first = _safe_float(hist[0].get("sumOpenInterest"), 0.0)
                last = _safe_float(hist[-1].get("sumOpenInterest"), 0.0)
                oi_now = last
                oi_usd = _safe_float(hist[-1].get("sumOpenInterestValue"), 0.0)
                if first > 1e-12:
                    oi_change_pct = (last - first) / first * 100.0
        except Exception:  # noqa: BLE001
            pass
        if oi_now <= 0.0:
            try:
                cur = self._public_request("/fapi/v1/openInterest", {"symbol": sym})
                if isinstance(cur, dict):
                    oi_now = _safe_float(cur.get("openInterest"), 0.0)
            except Exception:  # noqa: BLE001
                pass
        return {
            "symbol": sym,
            "open_interest": round(oi_now, 4),
            "open_interest_usd": round(oi_usd, 2),
            "oi_change_pct": round(oi_change_pct, 3),
            "period": period,
        }

    def taker_long_short_ratio(self, symbol: str, *, period: str = "15m", limit: int = 4) -> dict[str, Any]:
        sym = _norm_fapi_symbol(symbol)
        try:
            rows = self._public_request(
                "/futures/data/takerlongshortRatio",
                {"symbol": sym, "period": period, "limit": max(1, min(12, int(limit)))},
            )
            if isinstance(rows, list) and rows:
                ratios = [_safe_float(r.get("buySellRatio"), 1.0) for r in rows if isinstance(r, dict)]
                latest = rows[-1] if isinstance(rows[-1], dict) else {}
                buy_vol = sum(_safe_float(r.get("buyVol"), 0.0) for r in rows if isinstance(r, dict))
                sell_vol = sum(_safe_float(r.get("sellVol"), 0.0) for r in rows if isinstance(r, dict))
                agg_ratio = (buy_vol / sell_vol) if sell_vol > 1e-12 else (ratios[-1] if ratios else 1.0)
                return {
                    "symbol": sym,
                    "latest_ratio": round(_safe_float(latest.get("buySellRatio"), 1.0), 4),
                    "window_ratio": round(agg_ratio, 4),
                    "buy_vol": round(buy_vol, 4),
                    "sell_vol": round(sell_vol, 4),
                    "period": period,
                }
        except Exception:  # noqa: BLE001
            pass
        return self._empty_taker(sym, period)

    def klines(
        self,
        symbol: str,
        *,
        interval: str = "1h",
        limit: int = 120,
        closed_only: bool = True,
    ) -> list[Bar]:
        sym = _norm_fapi_symbol(symbol)
        rows = self._public_request(
            "/fapi/v1/klines",
            {"symbol": sym, "interval": interval, "limit": max(5, min(500, int(limit)))},
        )
        now_ms = int(ensure_utc(self._clock()).timestamp() * 1000)
        bars: list[Bar] = []
        for row in rows or []:
            if not isinstance(row, (list, tuple)) or len(row) < 7:
                continue
            close_ms = int(_safe_float(row[6], 0.0))
            if closed_only and close_ms > now_ms:
                continue
            o = _safe_float(row[1], 0.0)
            c = _safe_float(row[4], o)
            if o <= 0.0 or c <= 0.0:
                continue
            bars.append(Bar(
                symbol=sym,
                timestamp=ms_to_utc(row[0], ensure_utc(self._clock())),
                open=o,
                high=_safe_float(row[2], o),
                low=_safe_float(row[3], o),
                close=c,
                volume=_safe_float(row[5], 0.0),
            ))
        return bars

    def account_summary(self) -> dict[str, Any]:
        if not self.has_credentials():
            return unconfigured_account_summary("未配置 Binance API Key / Secret")
        try:
            acct = self._signed_request("GET", "/fapi/v2/account")
        except BrokerError as err:
            msg = str(err)
            is_perm = err.category == "auth" or "-2015" in msg
            out = unconfigured_account_summary(
                "API Key 尚未勾选「允许合约交易/读取」权限或尚未开通币安合约账户（当前为安全隔离状态）。" if is_perm else msg
            )
            out["status"] = "permission_denied" if is_perm else "error"
            out["configured"] = True
            return out
        except Exception as err:  # noqa: BLE001
            out = unconfigured_account_summary(str(err))
            out["status"] = "error"
            out["configured"] = True
            return out

        wallet = _safe_float(acct.get("totalWalletBalance"), 0.0)
        unr = _safe_float(acct.get("totalUnrealizedProfit"), 0.0)
        margin_bal = _safe_float(acct.get("totalMarginBalance"), wallet + unr)
        avail = _safe_float(acct.get("availableBalance"), 0.0)
        maint = _safe_float(acct.get("totalMaintMargin"), 0.0)
        margin_ratio = (maint / margin_bal * 100.0) if margin_bal > 1e-9 else 0.0

        active_pos: list[dict[str, Any]] = []
        for p in acct.get("positions") or []:
            if not isinstance(p, dict):
                continue
            amt = _safe_float(p.get("positionAmt"), 0.0)
            if abs(amt) <= 1e-9:
                continue
            entry = _safe_float(p.get("entryPrice"), 0.0)
            active_pos.append({
                "symbol": str(p.get("symbol") or "").upper(),
                "side": "LONG" if amt > 0 else "SHORT",
                "quantity": abs(amt),
                "signed_qty": amt,
                "entry_price": entry,
                "unrealized_pnl_usd": round(_safe_float(p.get("unRealizedProfit"), 0.0), 4),
                "notional_usd": round(abs(_safe_float(p.get("notional"), amt * entry)), 2),
                "initial_margin_usd": round(_safe_float(p.get("initialMargin"), 0.0), 2),
                "leverage": int(_safe_float(p.get("leverage"), 1.0)),
                "margin_mode": "ISOLATED" if bool(p.get("isolated", False)) else "CROSS",
                "position_side": str(p.get("positionSide") or "BOTH"),
            })

        if active_pos:
            try:
                risks = self._signed_request("GET", "/fapi/v2/positionRisk")
                by_sym = {
                    str(r.get("symbol") or "").upper(): r
                    for r in (risks or [])
                    if isinstance(r, dict) and abs(_safe_float(r.get("positionAmt"), 0.0)) > 1e-9
                }
                for p in active_pos:
                    r = by_sym.get(p["symbol"])
                    if r:
                        mark = _safe_float(r.get("markPrice"), p["entry_price"])
                        liq = _safe_float(r.get("liquidationPrice"), 0.0)
                        buf_pct = (abs(mark - liq) / mark * 100.0) if (mark > 0 and liq > 0) else 100.0
                        p["mark_price"] = round(mark, 6)
                        p["liquidation_price"] = round(liq, 6)
                        p["liq_buffer_pct"] = round(buf_pct, 2)
            except Exception:  # noqa: BLE001
                pass

        open_orders_cnt = 0
        try:
            oo = self._signed_request("GET", "/fapi/v1/openOrders")
            if isinstance(oo, list):
                open_orders_cnt = len(oo)
        except Exception:  # noqa: BLE001
            open_orders_cnt = 0

        return {
            "status": "ready",
            "configured": True,
            "wallet_balance_usd": round(wallet, 2),
            "unrealized_pnl_usd": round(unr, 2),
            "margin_balance_usd": round(margin_bal, 2),
            "available_balance_usd": round(avail, 2),
            "maint_margin_usd": round(maint, 2),
            "margin_ratio_pct": round(margin_ratio, 2),
            "open_orders_count": open_orders_cnt,
            "positions": active_pos,
            "message": "USDⓈ-M 合约账户只读同步正常",
        }

    def ensure_isolated_and_leverage(self, symbol: str, leverage: int) -> dict[str, Any]:
        sym = _norm_fapi_symbol(symbol)
        lev = int(leverage)
        if lev < 1 or lev > MAX_HARD_LEVERAGE:
            raise BrokerError(
                "rejected",
                f"风控硬锁拦截：请求杠杆 {lev}x 超出系统安全红线 [1x, {MAX_HARD_LEVERAGE}x]（严禁 50x/100x）。",
            )
        try:
            self._signed_request("POST", "/fapi/v1/marginType", {"symbol": sym, "marginType": "ISOLATED"})
        except BrokerError as err:
            if "-4046" not in str(err) and "no need to change" not in str(err).lower():
                raise
        lev_res = self._signed_request("POST", "/fapi/v1/leverage", {"symbol": sym, "leverage": lev})
        return {"symbol": sym, "marginType": "ISOLATED", "leverage": lev, "exchange_ack": lev_res}

    def place_protected_entry(
        self,
        *,
        symbol: str,
        side: str,
        quantity: float,
        leverage: int,
        stop_price: float,
        limit_price: float | None = None,
        order_type: str = "MARKET",
        take_profit_price: float | None = None,
        post_only: bool = False,
        client_order_id: str | None = None,
    ) -> dict[str, Any]:
        """先锁逐仓与杠杆 -> 下主开仓单 -> 强制挂载服务端 STOP_MARKET 硬止损（失败则立即回滚）。"""
        sym = _norm_fapi_symbol(symbol)
        raw_side = str(side or "").strip().upper()
        s_upper = {"LONG": "BUY", "BUY": "BUY", "SHORT": "SELL", "SELL": "SELL"}.get(raw_side, raw_side)
        if s_upper not in {"BUY", "SELL"}:
            raise BrokerError("rejected", f"非法合约方向: {side}")
        qty_f = _safe_float(quantity, -1.0)
        stop_f = _safe_float(stop_price, -1.0)
        if qty_f <= 0.0 or stop_f <= 0.0:
            raise BrokerError("rejected", "开仓数量与服务端硬止损价必须为有限正数 (> 0)")

        self.ensure_isolated_and_leverage(sym, leverage)
        if sym not in self._meta_cache and not self._has_custom_transport:
            try:
                self.exchange_info()
            except Exception:  # noqa: BLE001
                pass
        meta = self._meta_cache.get(sym)
        if meta:
            step_sz = float(meta.get("step_size") or 0.001)
            tick_sz = float(meta.get("tick_size") or 0.0001)
            qty_str = format_step_value(qty_f, step_sz, rounding="down")
            stop_str = format_step_value(stop_f, tick_sz, rounding="nearest")
        else:
            step_sz = 0.0
            tick_sz = 0.0
            qty_str = _fmt_decimal(qty_f, 6)
            stop_str = _fmt_decimal(stop_f, 6)
        if to_float(qty_str, 0.0) <= 0.0:
            raise BrokerError("rejected", f"{sym} 规整后下单数量为 0（低于最小合约步进 stepSize）")

        entry_cid = str(client_order_id or generate_client_order_id("PQBF"))
        entry_params: dict[str, Any] = {
            "symbol": sym,
            "side": s_upper,
            "quantity": qty_str,
            "newClientOrderId": entry_cid,
        }
        otype = str(order_type or "MARKET").upper()
        px_round = "down" if s_upper == "BUY" else "up"
        if otype == "LIMIT":
            lim_f = _safe_float(limit_price, -1.0)
            if lim_f <= 0.0:
                raise BrokerError("rejected", "LIMIT 挂单必须提供有效的有限正数 limit_price")
            entry_params["type"] = "LIMIT"
            entry_params["timeInForce"] = "GTX" if post_only else "GTC"
            entry_params["price"] = format_step_value(lim_f, tick_sz, rounding=px_round) if tick_sz > 0 else _fmt_decimal(lim_f, 6)
        else:
            entry_params["type"] = "MARKET"

        try:
            entry_res = self._signed_request("POST", "/fapi/v1/order", entry_params)
        except BrokerError as err:
            if post_only and otype == "LIMIT" and ("-5022" in str(err) or "post only" in str(err).lower()):
                nudge_tick = tick_sz if tick_sz > 0 else max(1e-6, float(limit_price) * 0.0002)
                adj_px = float(limit_price) - 2.0 * nudge_tick if s_upper == "BUY" else float(limit_price) + 2.0 * nudge_tick
                entry_params["price"] = format_step_value(adj_px, tick_sz, rounding=px_round) if tick_sz > 0 else _fmt_decimal(adj_px, 6)
                entry_params["newClientOrderId"] = generate_client_order_id("PQBF")
                entry_res = self._signed_request("POST", "/fapi/v1/order", entry_params)
            else:
                raise
        close_side = "SELL" if s_upper == "BUY" else "BUY"

        try:
            stop_res = self._signed_request(
                "POST",
                "/fapi/v1/order",
                {
                    "symbol": sym,
                    "side": close_side,
                    "type": "STOP_MARKET",
                    "stopPrice": stop_str,
                    "quantity": qty_str,
                    "workingType": "MARK_PRICE",
                    "reduceOnly": "true",
                    "newClientOrderId": generate_client_order_id("PQSL"),
                },
            )
        except Exception as stop_err:  # noqa: BLE001
            rollback_res: Any = None
            try:
                if otype == "LIMIT":
                    oid = (entry_res or {}).get("orderId") if isinstance(entry_res, dict) else None
                    try:
                        if oid is not None:
                            self._signed_request("DELETE", "/fapi/v1/order", {"symbol": sym, "orderId": oid})
                        else:
                            self._signed_request("DELETE", "/fapi/v1/allOpenOrders", {"symbol": sym})
                    except Exception:  # noqa: BLE001
                        self._signed_request("DELETE", "/fapi/v1/allOpenOrders", {"symbol": sym})
                    filled_qty = _safe_float((entry_res or {}).get("executedQty") if isinstance(entry_res, dict) else 0.0, 0.0)
                    try:
                        risks = self._signed_request("GET", "/fapi/v2/positionRisk", {"symbol": sym})
                        if isinstance(risks, list):
                            for r in risks:
                                if isinstance(r, dict):
                                    amt = abs(_safe_float(r.get("positionAmt"), 0.0))
                                    if amt > 1e-9:
                                        filled_qty = amt
                                        break
                    except Exception:  # noqa: BLE001
                        pass
                    if filled_qty > 1e-9:
                        rb_qty = format_step_value(filled_qty, step_sz, rounding="down") if step_sz > 0 else _fmt_decimal(filled_qty, 6)
                        rollback_res = self._signed_request(
                            "POST",
                            "/fapi/v1/order",
                            {
                                "symbol": sym, "side": close_side, "type": "MARKET",
                                "quantity": rb_qty, "reduceOnly": "true",
                                "newClientOrderId": generate_client_order_id("PQRB"),
                            },
                        )
                    else:
                        rollback_res = {"status": "CANCELED_UNFILLED_ENTRY"}
                else:
                    rollback_res = self._signed_request(
                        "POST",
                        "/fapi/v1/order",
                        {
                            "symbol": sym, "side": close_side, "type": "MARKET",
                            "quantity": qty_str, "reduceOnly": "true",
                            "newClientOrderId": generate_client_order_id("PQRB"),
                        },
                    )
            except Exception as rb_err:  # noqa: BLE001
                raise BrokerError(
                    "fatal",
                    f"服务端止损挂单失败且紧急回滚失败！请立即人工接管 {sym}: stop={stop_err}; rollback={rb_err}",
                ) from rb_err
            raise BrokerError(
                "rejected",
                f"服务端 STOP_MARKET 止损单挂载失败（已自动撤单/市价回滚平仓保护本金）: {stop_err} | rollback={rollback_res}",
            ) from stop_err

        tp_res = None
        tp_f = _safe_float(take_profit_price, 0.0)
        if tp_f > 0.0:
            tp_str = format_step_value(tp_f, tick_sz, rounding="nearest") if tick_sz > 0 else _fmt_decimal(tp_f, 6)
            try:
                tp_res = self._signed_request(
                    "POST",
                    "/fapi/v1/order",
                    {
                        "symbol": sym, "side": close_side, "type": "TAKE_PROFIT_MARKET",
                        "stopPrice": tp_str, "quantity": qty_str, "workingType": "MARK_PRICE",
                        "reduceOnly": "true", "newClientOrderId": generate_client_order_id("PQTP"),
                    },
                )
            except Exception:  # noqa: BLE001
                tp_res = None

        return {
            "symbol": sym,
            "side": s_upper,
            "margin_mode": "ISOLATED",
            "leverage": int(leverage),
            "client_order_id": entry_params["newClientOrderId"],
            "entry_order": entry_res,
            "stop_order": stop_res,
            "take_profit_order": tp_res,
        }

    def reduce_position(
        self,
        symbol: str,
        side: str,
        quantity: float,
        *,
        client_order_id: str | None = None,
    ) -> dict[str, Any]:
        sym = _norm_fapi_symbol(symbol)
        close_side = {"LONG": "SELL", "SELL": "SELL", "SHORT": "BUY", "BUY": "BUY"}.get(str(side or "").strip().upper(), "")
        if not close_side:
            raise BrokerError("rejected", f"非法减仓方向: {side}")
        qty_f = _safe_float(quantity, -1.0)
        if qty_f <= 0.0:
            raise BrokerError("rejected", "减仓数量必须大于 0")
        step_sz = float((self._meta_cache.get(sym) or {}).get("step_size") or 0.0)
        qty_str = format_step_value(qty_f, step_sz, rounding="down") if step_sz > 0 else _fmt_decimal(qty_f, 6)
        if to_float(qty_str, 0.0) <= 0.0:
            raise BrokerError("rejected", f"{sym} 规整后减仓数量为 0")
        cid = str(client_order_id or generate_client_order_id("PQR"))
        res = self._signed_request(
            "POST",
            "/fapi/v1/order",
            {"symbol": sym, "side": close_side, "type": "MARKET", "quantity": qty_str, "reduceOnly": "true", "newClientOrderId": cid},
        )
        return {"symbol": sym, "side": close_side, "quantity": qty_str, "client_order_id": cid, "order": res}

    def flatten_position(self, symbol: str) -> dict[str, Any]:
        sym = _norm_fapi_symbol(symbol)
        self._signed_request("DELETE", "/fapi/v1/allOpenOrders", {"symbol": sym})
        risks = self._signed_request("GET", "/fapi/v2/positionRisk", {"symbol": sym})
        step_sz = float((self._meta_cache.get(sym) or {}).get("step_size") or 0.0)
        closed = []
        for r in (risks if isinstance(risks, list) else []):
            if not isinstance(r, dict):
                continue
            amt = _safe_float(r.get("positionAmt"), 0.0)
            if abs(amt) <= 1e-9:
                continue
            close_side = "SELL" if amt > 0 else "BUY"
            qty_str = format_step_value(abs(amt), step_sz, rounding="down") if step_sz > 0 else _fmt_decimal(abs(amt), 8)
            if to_float(qty_str, 0.0) <= 0.0:
                continue
            res = self._signed_request(
                "POST",
                "/fapi/v1/order",
                {"symbol": sym, "side": close_side, "type": "MARKET", "quantity": qty_str, "reduceOnly": "true", "newClientOrderId": generate_client_order_id("PQFL")},
            )
            closed.append(res)
        return {"symbol": sym, "closed_orders": closed}


class BinanceOptionsAndAlphaClient(BaseOmniPerpAdapter):
    """币安欧式期权 (eapi) 与 Alpha 链上观察池只读客户端。"""

    def __init__(
        self,
        *,
        eapi_base_url: str = DEFAULT_BINANCE_EAPI_URL,
        alpha_url: str = DEFAULT_BINANCE_ALPHA_URL,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
    ) -> None:
        self._init_common(
            base_url=eapi_base_url,
            default_url=DEFAULT_BINANCE_EAPI_URL,
            venue_label="Binance Options & Alpha",
            timeout=timeout,
            transport=transport,
            clock=None,
        )
        self.eapi_base_url = self.base_url
        self.alpha_url = str(alpha_url or DEFAULT_BINANCE_ALPHA_URL).strip()

    def options_iv_summary(self, underlying: str = "BTCUSDT") -> dict[str, Any]:
        u_clean = _norm_fapi_symbol(underlying)
        idx_data = execute_public_request(self._transport, self.eapi_base_url, "/eapi/v1/index", {"underlying": u_clean}, timeout=self.timeout, venue_label="Binance eapi")
        spot_idx = _safe_float(idx_data.get("indexPrice") if isinstance(idx_data, dict) else 0.0, 0.0)
        marks = execute_public_request(self._transport, self.eapi_base_url, "/eapi/v1/mark", timeout=self.timeout, venue_label="Binance eapi")
        prefix = u_clean.replace("USDT", "") + "-"
        calls: list[dict[str, float]] = []
        puts: list[dict[str, float]] = []
        all_ivs: list[float] = []
        for r in marks if isinstance(marks, list) else []:
            if not isinstance(r, dict):
                continue
            sym = str(r.get("symbol") or "").upper()
            if not sym.startswith(prefix):
                continue
            iv = _safe_float(r.get("markIV"), 0.0)
            if iv <= 0.0 or not math.isfinite(iv):
                continue
            parts = sym.split("-")
            rec = {"iv": iv, "delta": _safe_float(r.get("delta"), 0.0), "gamma": _safe_float(r.get("gamma"), 0.0), "strike": _safe_float(parts[2], 0.0) if len(parts) >= 4 else 0.0}
            all_ivs.append(iv)
            if parts[-1] == "C":
                calls.append(rec)
            elif parts[-1] == "P":
                puts.append(rec)
        if not all_ivs:
            return {"underlying": u_clean, "spot_index": spot_idx, "n_contracts": 0, "atm_iv_pct": None, "skew_25d_pct": None, "regime": "NO_OPTIONS"}
        atm_candidates = sorted(calls + puts, key=lambda x: abs(abs(x["delta"]) - 0.50))[:4]
        atm_iv = sum(x["iv"] for x in atm_candidates) / max(1, len(atm_candidates))
        call_25 = sorted(calls, key=lambda x: abs(x["delta"] - 0.25))[:2]
        put_25 = sorted(puts, key=lambda x: abs(abs(x["delta"]) - 0.25))[:2]
        skew_25d = None
        if call_25 and put_25:
            skew_25d = ((sum(x["iv"] for x in put_25) / len(put_25)) - (sum(x["iv"] for x in call_25) / len(call_25))) * 100.0
        regime = "NEUTRAL"
        if skew_25d is not None and skew_25d >= 6.0:
            regime = "FEAR_PUT_SKEW"
        elif skew_25d is not None and skew_25d <= -4.0:
            regime = "GREED_CALL_SKEW"
        elif atm_iv * 100.0 >= 75.0:
            regime = "HIGH_VOL"
        return {
            "underlying": u_clean,
            "spot_index": round(spot_idx, 4),
            "n_contracts": len(all_ivs),
            "atm_iv_pct": round(atm_iv * 100.0, 2),
            "skew_25d_pct": round(skew_25d, 2) if skew_25d is not None else None,
            "regime": regime,
        }

    def alpha_hot_tokens(self, limit: int = 15) -> list[dict[str, Any]]:
        raw = self._transport("GET", self.alpha_url, {}, None, self.timeout)
        payload = decode_transport_result(raw, "Binance Alpha")
        items = payload.get("data") if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
        parsed: list[dict[str, Any]] = []
        for row in items or []:
            if not isinstance(row, dict):
                continue
            sym = str(row.get("symbol") or "").strip().upper()
            if not sym:
                continue
            vol24 = _safe_float(row.get("volume24h"), 0.0)
            liq = _safe_float(row.get("liquidity"), 0.0)
            if vol24 < 50_000.0 and liq < 50_000.0:
                continue
            turnover = (vol24 / max(1.0, liq)) if liq > 0 else 0.0
            parsed.append({
                "symbol": sym,
                "name": str(row.get("name") or sym),
                "chain_name": str(row.get("chainName") or row.get("chainId") or "ONCHAIN"),
                "price_usd": _safe_float(row.get("price"), 0.0),
                "change_24h_pct": round(_safe_float(row.get("percentChange24h"), 0.0), 2),
                "volume_24h_usd": round(vol24, 2),
                "liquidity_usd": round(liq, 2),
                "market_cap_usd": round(_safe_float(row.get("marketCap"), 0.0), 2),
                "turnover_to_liq": round(turnover, 2),
                "holders": int(_safe_float(row.get("holders"), 0.0)),
                "asset_class": "ALPHA_ONCHAIN",
                "signal": "SPOT_WATCH_ONLY" if turnover < 2.0 else "ALPHA_HOT_FLOW",
                "max_leverage": 1,
                "leverage_allowed": False,
            })
        parsed.sort(key=lambda x: (-x["volume_24h_usd"], -x["turnover_to_liq"]))
        return parsed[: max(1, int(limit))]


class BinanceOmniAdapter:
    """实现 OmniExchangeAdapter 协议的币安综合市场适配器。"""

    profile = BINANCE_PROFILE

    def __init__(
        self,
        *,
        api_key: str = "",
        api_secret: str = "",
        fapi_url: str = DEFAULT_BINANCE_FAPI_URL,
        eapi_url: str = DEFAULT_BINANCE_EAPI_URL,
        alpha_url: str = DEFAULT_BINANCE_ALPHA_URL,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
        options_transport: TransportFn | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.futures = BinanceFuturesClient(
            api_key=api_key,
            api_secret=api_secret,
            base_url=fapi_url,
            timeout=timeout,
            transport=transport,
            clock=clock,
        )
        self.opt_alpha = BinanceOptionsAndAlphaClient(
            eapi_base_url=eapi_url,
            alpha_url=alpha_url,
            timeout=timeout,
            transport=options_transport or transport,
        )

    @classmethod
    def from_runtime(
        cls,
        *,
        secrets_path: Path | None = None,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
    ) -> BinanceOmniAdapter:
        from perp_alpha.vendor_prism.secrets_store import get_secret

        return cls(
            api_key=get_secret("binance_api_key", env_var="BINANCE_API_KEY", path=secrets_path),
            api_secret=get_secret("binance_api_secret", env_var="BINANCE_API_SECRET", path=secrets_path),
            timeout=timeout,
            transport=transport,
        )

    def has_credentials(self) -> bool:
        return self.futures.has_credentials()

    def exchange_info(self) -> dict[str, Any]:
        return self.futures.exchange_info()

    def premium_index(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        return self.futures.premium_index(symbol)

    def ticker_24hr(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        return self.futures.ticker_24hr(symbol)

    def open_interest_change(self, symbol: str, *, period: str = "15m", limit: int = 8) -> dict[str, Any]:
        return self.futures.open_interest_change(symbol, period=period, limit=limit)

    def taker_long_short_ratio(self, symbol: str, *, period: str = "15m", limit: int = 4) -> dict[str, Any]:
        return self.futures.taker_long_short_ratio(symbol, period=period, limit=limit)

    def orderbook_imbalance(self, symbol: str, *, depth: int = 20) -> OrderBookImbalance:
        sym = _norm_fapi_symbol(symbol)
        try:
            book = self.futures._public_request("/fapi/v1/depth", {"symbol": sym, "limit": max(5, min(50, int(depth)))})
            return compute_orderbook_imbalance(sym, book.get("bids") or [], book.get("asks") or [])
        except Exception:  # noqa: BLE001
            return OrderBookImbalance(sym, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    def klines(self, symbol: str, *, interval: str = "1h", limit: int = 120, closed_only: bool = True) -> list[Bar]:
        return self.futures.klines(symbol, interval=interval, limit=limit, closed_only=closed_only)

    def options_iv_summary(self, underlying: str = "BTCUSDT") -> dict[str, Any] | None:
        return self.opt_alpha.options_iv_summary(underlying)

    def alpha_hot_tokens(self, limit: int = 15) -> list[dict[str, Any]]:
        return self.opt_alpha.alpha_hot_tokens(limit=limit)

    def account_summary(self) -> dict[str, Any]:
        return self.futures.account_summary()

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
        new_cid = str(client_order_id or generate_client_order_id("PQBF"))
        return self.futures.place_protected_entry(
            symbol=symbol,
            side=side,
            quantity=quantity,
            leverage=leverage,
            stop_price=stop_price,
            limit_price=limit_price,
            order_type="LIMIT",
            take_profit_price=take_profit_price,
            post_only=True,
            client_order_id=new_cid,
        )

    def reduce_position(
        self,
        symbol: str,
        side: str,
        quantity: float,
        *,
        client_order_id: str | None = None,
    ) -> dict[str, Any]:
        return self.futures.reduce_position(
            symbol, side, quantity, client_order_id=client_order_id or generate_client_order_id("PQR")
        )

    def flatten_position(self, symbol: str) -> dict[str, Any]:
        return self.futures.flatten_position(symbol)
