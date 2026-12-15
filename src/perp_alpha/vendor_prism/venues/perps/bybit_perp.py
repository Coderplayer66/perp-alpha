"""Bybit V5 Linear 永续合约与统一账户适配器。"""

from __future__ import annotations

import logging
import math
from datetime import datetime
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
from perp_alpha.vendor_prism.venues.bybit_client import load_bybit_oauth_credentials
from perp_alpha.vendor_prism.venues.crypto_protocol import (
    BYBIT_FALLBACK_BASES,
    DEFAULT_BYBIT_BASE_URL,
    IDEMPOTENT_HTTP_METHODS,
    datetime_to_epoch_ms,
    execute_bybit_v5_signed_request,
    execute_public_request,
    sign_bybit_v5_hmac_sha256 as bybit_v5_hmac_sha256,  # noqa: F401
    sync_bybit_server_time,
    unwrap_bybit_v5_payload,
)
from perp_alpha.vendor_prism.venues.perps.base import (
    BaseOmniPerpAdapter,
    ExchangeProfile,
    OrderBookImbalance,
    compute_orderbook_imbalance,
    format_step_value,
    unconfigured_account_summary,
)

BYBIT_PROFILE = ExchangeProfile(
    venue_id="bybit",
    display_name="Bybit",
    display_name_zh="Bybit",
    domain="crypto",
    perp_api_label="V5 Linear Perpetual",
    supports_perpetuals=True,
    supports_tradfi_perps=False,
    supports_options=True,
    supports_alpha_pool=False,
    supports_funding_arb=True,
    maker_fee_bps=2.0,
    taker_fee_bps=5.5,
    default_min_notional_usd=5.0,
)

_BYBIT_INTERVAL_MAP = {"1m": "1", "5m": "5", "15m": "15", "30m": "30", "1h": "60", "4h": "240", "1d": "D"}
_BYBIT_INTERVAL_MS = {"1": 60_000, "5": 300_000, "15": 900_000, "30": 1_800_000, "60": 3_600_000, "240": 14_400_000, "D": 86_400_000}


def _norm_bybit_symbol(symbol: str) -> str:
    clean = str(symbol or "").strip().upper().replace("/", "").replace("-", "")
    if clean and not clean.endswith(("USDT", "USDC")):
        clean = f"{clean}USDT"
    return clean


class BybitOmniAdapter(BaseOmniPerpAdapter):
    """实现 OmniExchangeAdapter 协议的 Bybit V5 Linear 永续衍生品适配器。"""

    profile = BYBIT_PROFILE

    def __init__(
        self,
        *,
        api_key: str = "",
        api_secret: str = "",
        base_url: str = DEFAULT_BYBIT_BASE_URL,
        recv_window: int = 5000,
        timeout: float = 10.0,
        transport: TransportFn | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._init_common(
            base_url=base_url,
            default_url=DEFAULT_BYBIT_BASE_URL,
            venue_label="Bybit V5 Linear",
            timeout=timeout,
            transport=transport,
            clock=clock,
        )
        self._api_key = str(api_key or "").strip()
        self._api_secret = str(api_secret or "").strip()
        self.recv_window = max(2000, int(recv_window))
        self._auto_sync_time = clock is None and transport is None
        cached_off = get_cached_time_offset_ms("bybit") if self._auto_sync_time else None
        self._time_offset_ms = cached_off if cached_off is not None else 0
        self._time_synced = cached_off is not None

    def _set_base_url(self, base: str) -> None:
        self.base_url = base

    def sync_server_time(self) -> int:
        self._time_offset_ms = sync_bybit_server_time(
            self._transport,
            self.base_url,
            timeout=self.timeout,
            cache_key="bybit",
            clock=self._clock,
            persist_cache=self._auto_sync_time,
            fallback_bases=BYBIT_FALLBACK_BASES,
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
    ) -> BybitOmniAdapter:
        from perp_alpha.vendor_prism.secrets_store import get_secret

        key = get_secret("bybit_api_key", env_var="BYBIT_API_KEY", path=secrets_path)
        sec = get_secret("bybit_api_secret", env_var="BYBIT_API_SECRET", path=secrets_path)
        if not (key and sec):
            oauth = load_bybit_oauth_credentials()
            key = key or str(oauth.get("api_key") or "")
            sec = sec or str(oauth.get("api_secret") or "")
        return cls(api_key=key, api_secret=sec, timeout=timeout, transport=transport)

    def has_credentials(self) -> bool:
        return bool(self._api_key and self._api_secret)

    def _candidate_bases(self) -> list[str]:
        return build_failover_bases(self.base_url, BYBIT_FALLBACK_BASES)

    def _public_get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return execute_public_request(
            self._transport,
            self.base_url,
            path,
            params,
            timeout=self.timeout,
            venue_label="Bybit V5 Linear",
            unwrap_fn=lambda p: unwrap_bybit_v5_payload(p, venue_label="Bybit V5"),
            fallback_bases=BYBIT_FALLBACK_BASES,
            on_base_switch=self._set_base_url,
        )

    def _signed_request(self, method: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.has_credentials():
            raise BrokerError("auth", "未配置 Bybit API Key / Secret")
        is_get = method.upper() in IDEMPOTENT_HTTP_METHODS
        return execute_bybit_v5_signed_request(
            self._transport,
            method,
            self.base_url,
            path,
            api_key=self._api_key,
            api_secret=self._api_secret,
            timestamp_ms_fn=lambda: datetime_to_epoch_ms(self._clock()) + self._time_offset_ms,
            recv_window=self.recv_window,
            params=params if is_get else None,
            json_body=None if is_get else (params or {}),
            timeout=self.timeout,
            venue_label="Bybit V5",
            fallback_bases=BYBIT_FALLBACK_BASES,
            resync_fn=self.sync_server_time,
            pre_sync_fn=self.sync_server_time if (self._auto_sync_time and not self._time_synced) else None,
            cache_key="bybit",
            clear_cache_on_drift=self._auto_sync_time,
            on_base_switch=self._set_base_url,
        )

    def exchange_info(self) -> dict[str, Any]:
        res = self._public_get("/v5/market/instruments-info", {"category": "linear", "limit": 1000})
        symbols_meta: dict[str, dict[str, Any]] = {}
        by_type: dict[str, list[str]] = {"COIN": []}
        for row in res.get("list") or []:
            if not isinstance(row, dict) or row.get("status") != "Trading":
                continue
            sym = str(row.get("symbol") or "").upper()
            if not sym.endswith("USDT"):
                continue
            lot = row.get("lotSizeFilter") or {}
            pf = row.get("priceFilter") or {}
            symbols_meta[sym] = {
                "symbol": sym,
                "underlying_type": "COIN",
                "contract_type": str(row.get("contractType") or "LinearPerpetual"),
                "base_asset": str(row.get("baseCoin") or ""),
                "quote_asset": str(row.get("quoteCoin") or "USDT"),
                "tick_size": max(1e-9, to_float(pf.get("tickSize"), 0.01)),
                "step_size": max(1e-9, to_float(lot.get("qtyStep"), 0.001)),
                "min_notional": max(5.0, to_float(lot.get("minNotionalValue"), 5.0)),
                "maint_margin_pct": 0.5,
            }
            by_type["COIN"].append(sym)
        self._meta_cache = dict(symbols_meta)
        return {
            "total_active": len(symbols_meta),
            "counts_by_type": {"COIN": len(by_type["COIN"])},
            "by_type": by_type,
            "symbols": symbols_meta,
        }

    def _fetch_tickers(self, symbol: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"category": "linear"}
        if symbol:
            params["symbol"] = _norm_bybit_symbol(symbol)
        res = self._public_get("/v5/market/tickers", params)
        return [r for r in (res.get("list") or []) if isinstance(r, dict)]

    def premium_index(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for r in self._fetch_tickers(symbol):
            sym = str(r.get("symbol") or "").upper()
            if not sym:
                continue
            mark = to_float(r.get("markPrice"), to_float(r.get("lastPrice"), 0.0))
            index = to_float(r.get("indexPrice"), mark)
            fr = to_float(r.get("fundingRate"), 0.0)
            basis_bps = ((mark - index) / index * 10000.0) if index > 1e-12 else 0.0
            out[sym] = {
                "symbol": sym,
                "mark_price": mark,
                "index_price": index,
                "basis_bps": round(basis_bps, 2),
                "last_funding_rate": fr,
                "last_funding_pct": round(fr * 100.0, 4),
                "annualized_funding_pct": round(fr * 3.0 * 365.0 * 100.0, 2),
                "next_funding_ms": int(to_float(r.get("nextFundingTime"), 0.0)),
            }
        return out

    def ticker_24hr(self, symbol: str | None = None) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for r in self._fetch_tickers(symbol):
            sym = str(r.get("symbol") or "").upper()
            if sym:
                out[sym] = {
                    "symbol": sym,
                    "last_price": to_float(r.get("lastPrice"), 0.0),
                    "price_change_pct": round(to_float(r.get("price24hPcnt"), 0.0) * 100.0, 2),
                    "quote_volume_usd": to_float(r.get("turnover24h"), 0.0),
                    "high_price": to_float(r.get("highPrice24h"), 0.0),
                    "low_price": to_float(r.get("lowPrice24h"), 0.0),
                }
        return out

    def open_interest_change(self, symbol: str, *, period: str = "15m", limit: int = 8) -> dict[str, Any]:
        sym = _norm_bybit_symbol(symbol)
        iv = "15min" if period in {"15m", "15min"} else "1h"
        try:
            res = self._public_get(
                "/v5/market/open-interest",
                {"category": "linear", "symbol": sym, "intervalTime": iv, "limit": max(2, min(20, int(limit)))},
            )
            lst = [r for r in (res.get("list") or []) if isinstance(r, dict)]
            if len(lst) >= 2:
                latest = to_float(lst[0].get("openInterest"), 0.0)
                oldest = to_float(lst[-1].get("openInterest"), 0.0)
                chg = ((latest - oldest) / oldest * 100.0) if oldest > 1e-12 else 0.0
                return {"symbol": sym, "open_interest": round(latest, 4), "open_interest_usd": 0.0, "oi_change_pct": round(chg, 3), "period": period}
        except Exception:  # noqa: BLE001
            pass
        return self._empty_oi(sym, period)

    def taker_long_short_ratio(self, symbol: str, *, period: str = "15m", limit: int = 4) -> dict[str, Any]:
        del limit
        sym = _norm_bybit_symbol(symbol)
        try:
            res = self._public_get("/v5/market/recent-trade", {"category": "linear", "symbol": sym, "limit": 60})
            buy_v, sell_v = 0.0, 0.0
            for tr in res.get("list") or []:
                if not isinstance(tr, dict):
                    continue
                qty = to_float(tr.get("size"), 0.0) * to_float(tr.get("price"), 1.0)
                if str(tr.get("side") or "").lower() == "buy":
                    buy_v += qty
                else:
                    sell_v += qty
            ratio = (buy_v / sell_v) if sell_v > 1e-9 else (1.2 if buy_v > 0 else 1.0)
            return {"symbol": sym, "latest_ratio": round(ratio, 4), "window_ratio": round(ratio, 4), "buy_vol": round(buy_v, 2), "sell_vol": round(sell_v, 2), "period": period}
        except Exception:  # noqa: BLE001
            return self._empty_taker(sym, period)

    def orderbook_imbalance(self, symbol: str, *, depth: int = 20) -> OrderBookImbalance:
        sym = _norm_bybit_symbol(symbol)
        try:
            res = self._public_get("/v5/market/orderbook", {"category": "linear", "symbol": sym, "limit": max(5, min(50, int(depth)))})
            return compute_orderbook_imbalance(sym, res.get("b") or [], res.get("a") or [])
        except Exception:  # noqa: BLE001
            return OrderBookImbalance(sym, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    def klines(self, symbol: str, *, interval: str = "1h", limit: int = 120, closed_only: bool = True) -> list[Bar]:
        sym = _norm_bybit_symbol(symbol)
        iv = _BYBIT_INTERVAL_MAP.get(str(interval).lower(), "60")
        iv_ms = _BYBIT_INTERVAL_MS.get(iv, 3_600_000)
        res = self._public_get("/v5/market/kline", {"category": "linear", "symbol": sym, "interval": iv, "limit": max(5, min(200, int(limit)))})
        now_ms = int(ensure_utc(self._clock()).timestamp() * 1000)
        bars: list[Bar] = []
        for row in reversed(res.get("list") or []):
            if not isinstance(row, (list, tuple)) or len(row) < 6:
                continue
            start_ms = int(to_float(row[0], 0.0))
            if closed_only and (start_ms + iv_ms) > now_ms:
                continue
            o = to_float(row[1], 0.0)
            c = to_float(row[4], o)
            if o <= 0.0 or c <= 0.0:
                continue
            bars.append(Bar(symbol=sym, timestamp=ms_to_utc(start_ms, ensure_utc(self._clock())), open=o, high=to_float(row[2], o), low=to_float(row[3], o), close=c, volume=to_float(row[5], 0.0)))
        return bars

    def options_iv_summary(self, underlying: str = "BTCUSDT") -> dict[str, Any] | None:
        base = _norm_bybit_symbol(underlying).replace("USDT", "")
        if base not in {"BTC", "ETH", "SOL"}:
            return None
        try:
            res = self._public_get("/v5/market/tickers", {"category": "option", "baseCoin": base})
            lst = [r for r in (res.get("list") or []) if isinstance(r, dict)]
            ivs = [to_float(r.get("markIv"), 0.0) for r in lst if to_float(r.get("markIv"), 0.0) > 0]
            if not ivs:
                return None
            atm_iv = sum(ivs[:12]) / min(12, len(ivs))
            return {
                "underlying": f"{base}USDT",
                "spot_index": round(to_float(lst[0].get("underlyingPrice"), 0.0), 4),
                "n_contracts": len(ivs),
                "atm_iv_pct": round(atm_iv * 100.0, 2),
                "skew_25d_pct": None,
                "regime": "HIGH_VOL" if atm_iv * 100.0 >= 75.0 else "NEUTRAL",
            }
        except Exception:  # noqa: BLE001
            return None

    def account_summary(self) -> dict[str, Any]:
        if not self.has_credentials():
            return unconfigured_account_summary("未配置 Bybit API 凭据")
        try:
            wb = self._signed_request("GET", "/v5/account/wallet-balance", {"accountType": "UNIFIED"})
            acct = (wb.get("list") or [{}])[0]
            wallet = to_float(acct.get("totalWalletBalance"), 0.0)
            unr = to_float(acct.get("totalPerpUPL"), 0.0)
            margin_bal = to_float(acct.get("totalMarginBalance"), wallet + unr)
            avail = to_float(acct.get("totalAvailableBalance"), 0.0)
            maint = to_float(acct.get("totalMaintenanceMargin"), 0.0)
            mm_rate = to_float(acct.get("accountMMRate"), 0.0) * 100.0
            pos_res = self._signed_request("GET", "/v5/position/list", {"category": "linear", "settleCoin": "USDT"})
            active_pos: list[dict[str, Any]] = []
            for p in pos_res.get("list") or []:
                if not isinstance(p, dict):
                    continue
                size = to_float(p.get("size"), 0.0)
                if size <= 1e-9:
                    continue
                side = "LONG" if str(p.get("side") or "").lower() == "buy" else "SHORT"
                entry = to_float(p.get("avgPrice"), 0.0)
                mark = to_float(p.get("markPrice"), entry)
                liq = to_float(p.get("liqPrice"), 0.0)
                buf = (abs(mark - liq) / mark * 100.0) if (mark > 0 and liq > 0) else 100.0
                active_pos.append({
                    "symbol": str(p.get("symbol") or "").upper(),
                    "side": side,
                    "quantity": size,
                    "entry_price": round(entry, 6),
                    "mark_price": round(mark, 6),
                    "liquidation_price": round(liq, 6),
                    "liq_buffer_pct": round(buf, 2),
                    "unrealized_pnl_usd": round(to_float(p.get("unrealisedPnl"), 0.0), 4),
                    "notional_usd": round(to_float(p.get("positionValue"), size * mark), 2),
                    "leverage": int(to_float(p.get("leverage"), 1.0)),
                    "margin_mode": "ISOLATED" if int(to_float(p.get("tradeMode"), 0)) == 1 else "CROSS",
                })
            return {
                "status": "ready",
                "configured": True,
                "wallet_balance_usd": round(wallet, 2),
                "unrealized_pnl_usd": round(unr, 2),
                "margin_balance_usd": round(margin_bal, 2),
                "available_balance_usd": round(avail, 2),
                "maint_margin_usd": round(maint, 2),
                "margin_ratio_pct": round(mm_rate, 2),
                "open_orders_count": 0,
                "positions": active_pos,
                "message": "Bybit V5 Linear 统一交易账户只读同步正常",
            }
        except BrokerError as err:
            out = unconfigured_account_summary(str(err))
            out["status"] = "permission_denied" if err.category == "auth" else "error"
            out["configured"] = True
            return out

    def ensure_isolated_and_leverage(self, symbol: str, leverage: int) -> dict[str, Any]:
        sym = _norm_bybit_symbol(symbol)
        lev = int(leverage)
        if lev < 1 or lev > 125:
            raise BrokerError("rejected", f"无效杠杆倍数 {lev}x，需在交易所支持范围 [1x, 125x] 内。")
        uta_fallback: str | None = None
        try:
            self._signed_request(
                "POST",
                "/v5/position/switch-isolated",
                {"category": "linear", "symbol": sym, "tradeMode": 1, "buyLeverage": str(lev), "sellLeverage": str(lev)},
            )
        except BrokerError as err:
            msg_l = str(err).lower()
            if "100028" in msg_l or "unified" in msg_l:
                has_other_positions = False
                try:
                    pos_res = self._signed_request("GET", "/v5/position/list", {"category": "linear", "settleCoin": "USDT"})
                    for row in (pos_res.get("list") or []) if isinstance(pos_res, dict) else []:
                        if isinstance(row, dict) and to_float(row.get("size"), 0.0) > 1e-9 and str(row.get("symbol") or "").upper() != sym:
                            has_other_positions = True
                            break
                except Exception:  # noqa: BLE001
                    has_other_positions = False
                if has_other_positions:
                    uta_fallback = "existing_positions_preserved"
                    logging.getLogger(__name__).warning(
                        "Bybit UTA 检测到账户存在其他活跃合约持仓，已跳过全局 set-margin-mode (%s)", sym
                    )
                else:
                    try:
                        self._signed_request("POST", "/v5/account/set-margin-mode", {"setMarginMode": "ISOLATED_MARGIN"})
                    except BrokerError as uta_err:
                        uta_msg = str(uta_err).lower()
                        if "not modified" not in uta_msg and "same" not in uta_msg and "already" not in uta_msg:
                            uta_fallback = f"account_mode_switch_rejected: {uta_err}"
            elif not any(code in msg_l for code in ("110026", "110043", "not modified")):
                raise
        try:
            lev_res = self._signed_request(
                "POST",
                "/v5/position/set-leverage",
                {"category": "linear", "symbol": sym, "buyLeverage": str(lev), "sellLeverage": str(lev)},
            )
        except BrokerError as err:
            if "110043" in str(err) or "not modified" in str(err).lower():
                lev_res = {"note": "leverage_unchanged"}
            else:
                raise
        out: dict[str, Any] = {
            "symbol": sym,
            "marginType": "UTA_ACCOUNT_MARGIN" if uta_fallback else "ISOLATED",
            "leverage": lev,
            "exchange_ack": lev_res,
        }
        if uta_fallback:
            out["uta_fallback"] = uta_fallback
        return out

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
        sym = _norm_bybit_symbol(symbol)
        bybit_side = {"LONG": "Buy", "BUY": "Buy", "SHORT": "Sell", "SELL": "Sell"}.get(str(side or "").strip().upper(), "")
        if not bybit_side:
            raise BrokerError("rejected", f"非法 Bybit 合约方向: {side}")
        if not (math.isfinite(float(quantity)) and math.isfinite(float(limit_price)) and math.isfinite(float(stop_price))):
            raise BrokerError("rejected", "开仓数量、限价与止损价必须为有限实数")
        if float(quantity) <= 0.0 or float(limit_price) <= 0.0 or float(stop_price) <= 0.0:
            raise BrokerError("rejected", "开仓数量、限价与服务端止损价必须严格 > 0")

        margin_ack = self.ensure_isolated_and_leverage(sym, leverage)
        if sym not in self._meta_cache and not self._has_custom_transport:
            try:
                self.exchange_info()
            except Exception:  # noqa: BLE001
                pass
        meta = self._meta_cache.get(sym) or {}
        step_sz = float(meta.get("step_size") or 0.001)
        tick_sz = float(meta.get("tick_size") or 0.0001)
        qty_str = format_step_value(quantity, step_sz, rounding="down")
        px_str = format_step_value(limit_price, tick_sz, rounding="down" if bybit_side == "Buy" else "up")
        stop_str = format_step_value(stop_price, tick_sz, rounding="nearest")
        if to_float(qty_str, 0.0) <= 0.0:
            raise BrokerError("rejected", f"{sym} 规整后下单数量为 0（低于 Bybit qtyStep）")

        order_link_id = str(client_order_id or generate_client_order_id("PQBYF"))
        order_body: dict[str, Any] = {
            "category": "linear",
            "symbol": sym,
            "side": bybit_side,
            "orderType": "Limit",
            "qty": qty_str,
            "price": px_str,
            "timeInForce": "PostOnly",
            "positionIdx": 0,
            "orderLinkId": order_link_id,
            "stopLoss": stop_str,
            "slTriggerBy": "MarkPrice",
        }
        if take_profit_price is not None and float(take_profit_price) > 0.0:
            order_body["takeProfit"] = format_step_value(take_profit_price, tick_sz, rounding="nearest")
            order_body["tpTriggerBy"] = "MarkPrice"
        res = self._signed_request("POST", "/v5/order/create", order_body)
        out: dict[str, Any] = {
            "symbol": sym,
            "side": bybit_side.upper(),
            "margin_mode": str(margin_ack.get("marginType") or "ISOLATED"),
            "leverage": int(leverage),
            "client_order_id": order_link_id,
            "entry_order": res,
            "stop_order": {"attached_stopLoss": stop_str, "triggerBy": "MarkPrice"},
        }
        if margin_ack.get("uta_fallback"):
            out["uta_fallback"] = margin_ack["uta_fallback"]
        return out

    def reduce_position(self, symbol: str, side: str, quantity: float, *, client_order_id: str | None = None) -> dict[str, Any]:
        sym = _norm_bybit_symbol(symbol)
        close_side = {"LONG": "Sell", "SELL": "Sell", "SHORT": "Buy", "BUY": "Buy"}.get(str(side or "").strip().upper(), "")
        if not close_side:
            raise BrokerError("rejected", f"非法 Bybit 减仓方向: {side}")
        if not math.isfinite(float(quantity)) or float(quantity) <= 0.0:
            raise BrokerError("rejected", "Bybit 减仓数量必须为有限正数 (> 0)")
        step_sz = float((self._meta_cache.get(sym) or {}).get("step_size") or 0.001)
        qty_str = format_step_value(quantity, step_sz, rounding="down")
        if to_float(qty_str, 0.0) <= 0.0:
            raise BrokerError("rejected", f"{sym} 规整后减仓数量为 0")
        order_link_id = str(client_order_id or generate_client_order_id("PQR"))
        res = self._signed_request(
            "POST",
            "/v5/order/create",
            {"category": "linear", "symbol": sym, "side": close_side, "orderType": "Market", "qty": qty_str, "reduceOnly": True, "positionIdx": 0, "orderLinkId": order_link_id},
        )
        return {"symbol": sym, "side": close_side.upper(), "quantity": qty_str, "client_order_id": order_link_id, "order": res}

    def flatten_position(self, symbol: str) -> dict[str, Any]:
        sym = _norm_bybit_symbol(symbol)
        self._signed_request("POST", "/v5/order/cancel-all", {"category": "linear", "symbol": sym})
        pos_res = self._signed_request("GET", "/v5/position/list", {"category": "linear", "symbol": sym})
        step_sz = float((self._meta_cache.get(sym) or {}).get("step_size") or 0.0)
        closed = []
        rows = pos_res.get("list") if isinstance(pos_res, dict) and isinstance(pos_res.get("list"), list) else []
        for p in rows:
            if not isinstance(p, dict):
                continue
            sz = to_float(p.get("size"), 0.0)
            if sz <= 1e-9:
                continue
            raw_size_str = str(p.get("size") or "").strip()
            if not raw_size_str or "e" in raw_size_str.lower():
                raw_size_str = format_step_value(sz, step_sz, rounding="down")
            close_side = "Sell" if str(p.get("side") or "").lower() == "buy" else "Buy"
            r = self._signed_request(
                "POST",
                "/v5/order/create",
                {
                    "category": "linear", "symbol": sym, "side": close_side, "orderType": "Market",
                    "qty": raw_size_str, "reduceOnly": True, "positionIdx": int(to_float(p.get("positionIdx"), 0)),
                    "orderLinkId": generate_client_order_id("PQFL"),
                },
            )
            closed.append(r)
        return {"symbol": sym, "closed_orders": closed}
