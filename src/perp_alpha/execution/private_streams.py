"""Unified Private User-Data WebSocket Auth & Event Normalizers (Binance / Bybit V5 / OKX V5).

Extends PrismQuant (which only had Binance private WS) with Bybit V5 & OKX V5
private WebSocket authentication payload builders and normalized position/order
event parsers, using zero external WS libraries (compatible with vendor_prism ws_stream).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class NormalizedOrderEvent:
    venue: str
    symbol: str
    client_order_id: str
    exchange_order_id: str
    side: str
    status: str         # OPEN | PARTIAL | FILLED | CANCELED | REJECTED
    filled_qty: float
    avg_price: float
    fee_usd: float


@dataclass(frozen=True)
class NormalizedPositionEvent:
    venue: str
    symbol: str
    side: str           # LONG | SHORT | FLAT
    quantity: float
    entry_price: float
    unrealized_pnl: float


# ---------------------------------------------------------------------------
# 1. Bybit V5 Private WS (wss://stream.bybit.com/v5/private)
# ---------------------------------------------------------------------------

BYBIT_PRIVATE_WS_URL = "wss://stream.bybit.com/v5/private"


def build_bybit_v5_ws_auth_payload(
    api_key: str,
    api_secret: str,
    *,
    expires_ms: int | None = None,
) -> dict[str, Any]:
    """Generate Bybit V5 private WS auth frame: HMAC_SHA256('GET/realtime' + expires)."""
    exp = int(expires_ms) if expires_ms is not None else int((time.time() + 10.0) * 1000)
    sig = hmac.new(
        api_secret.encode("utf-8"),
        f"GET/realtime{exp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"op": "auth", "args": [api_key, exp, sig]}


def build_bybit_v5_ws_subscribe_payload() -> dict[str, Any]:
    return {"op": "subscribe", "args": ["position", "order", "execution"]}


def parse_bybit_v5_private_event(frame: Mapping[str, Any]) -> list[NormalizedOrderEvent | NormalizedPositionEvent]:
    """Parse Bybit V5 `order` and `position` push frames into normalized events."""
    topic = str(frame.get("topic") or "").lower()
    data = frame.get("data") or []
    if not isinstance(data, list):
        return []
    events: list[NormalizedOrderEvent | NormalizedPositionEvent] = []

    if topic == "order":
        status_map = {
            "New": "OPEN",
            "PartiallyFilled": "PARTIAL",
            "Filled": "FILLED",
            "Cancelled": "CANCELED",
            "PartiallyFilledCanceled": "CANCELED",
            "Rejected": "REJECTED",
        }
        for row in data:
            events.append(
                NormalizedOrderEvent(
                    venue="bybit",
                    symbol=str(row.get("symbol") or "").upper(),
                    client_order_id=str(row.get("orderLinkId") or ""),
                    exchange_order_id=str(row.get("orderId") or ""),
                    side=str(row.get("side") or "").upper(),
                    status=status_map.get(str(row.get("orderStatus") or ""), "OPEN"),
                    filled_qty=float(row.get("cumExecQty") or 0.0),
                    avg_price=float(row.get("avgPrice") or 0.0),
                    fee_usd=abs(float(row.get("cumExecFee") or 0.0)),
                )
            )
    elif topic == "position":
        for row in data:
            size = float(row.get("size") or 0.0)
            raw_side = str(row.get("side") or "").upper()
            side = "LONG" if (size > 0 and raw_side == "BUY") else ("SHORT" if (size > 0 and raw_side == "SELL") else "FLAT")
            events.append(
                NormalizedPositionEvent(
                    venue="bybit",
                    symbol=str(row.get("symbol") or "").upper(),
                    side=side,
                    quantity=abs(size),
                    entry_price=float(row.get("entryPrice") or 0.0),
                    unrealized_pnl=float(row.get("unrealisedPnl") or 0.0),
                )
            )
    return events


# ---------------------------------------------------------------------------
# 2. OKX V5 Private WS (wss://ws.okx.com:8443/ws/v5/private)
# ---------------------------------------------------------------------------

OKX_PRIVATE_WS_URL = "wss://ws.okx.com:8443/ws/v5/private"


def build_okx_v5_ws_login_payload(
    api_key: str,
    api_secret: str,
    passphrase: str,
    *,
    timestamp_sec: int | None = None,
) -> dict[str, Any]:
    """Generate OKX V5 private WS login frame: Base64(HMAC_SHA256(ts + 'GET' + '/users/self/verify'))."""
    ts = str(int(timestamp_sec) if timestamp_sec is not None else int(time.time()))
    prehash = f"{ts}GET/users/self/verify"
    sig = base64.b64encode(
        hmac.new(api_secret.encode("utf-8"), prehash.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    return {
        "op": "login",
        "args": [{"apiKey": api_key, "passphrase": passphrase, "timestamp": ts, "sign": sig}],
    }


def build_okx_v5_ws_subscribe_payload() -> dict[str, Any]:
    return {
        "op": "subscribe",
        "args": [
            {"channel": "positions", "instType": "SWAP"},
            {"channel": "orders", "instType": "SWAP"},
        ],
    }


def _okx_inst_to_symbol(inst_id: str) -> str:
    parts = str(inst_id or "").upper().split("-")
    return f"{parts[0]}{parts[1]}" if len(parts) >= 2 else str(inst_id or "").upper()


def parse_okx_v5_private_event(frame: Mapping[str, Any]) -> list[NormalizedOrderEvent | NormalizedPositionEvent]:
    """Parse OKX V5 `orders` and `positions` push frames into normalized events."""
    arg = frame.get("arg") or {}
    channel = str(arg.get("channel") or "").lower()
    data = frame.get("data") or []
    if not isinstance(data, list):
        return []
    events: list[NormalizedOrderEvent | NormalizedPositionEvent] = []

    if channel == "orders":
        status_map = {
            "live": "OPEN",
            "partially_filled": "PARTIAL",
            "filled": "FILLED",
            "canceled": "CANCELED",
            "mmp_canceled": "CANCELED",
        }
        for row in data:
            events.append(
                NormalizedOrderEvent(
                    venue="okx",
                    symbol=_okx_inst_to_symbol(str(row.get("instId") or "")),
                    client_order_id=str(row.get("clOrdId") or ""),
                    exchange_order_id=str(row.get("ordId") or ""),
                    side=str(row.get("side") or "").upper(),
                    status=status_map.get(str(row.get("state") or "").lower(), "OPEN"),
                    filled_qty=float(row.get("accFillSz") or 0.0),
                    avg_price=float(row.get("avgPx") or 0.0),
                    fee_usd=abs(float(row.get("fee") or 0.0)),
                )
            )
    elif channel == "positions":
        for row in data:
            raw_pos = float(row.get("pos") or 0.0)
            pos_side = str(row.get("posSide") or "").lower()
            if abs(raw_pos) <= 1e-12:
                side = "FLAT"
            elif pos_side in {"long", "short"}:
                side = pos_side.upper()
            else:
                side = "LONG" if raw_pos > 0 else "SHORT"
            events.append(
                NormalizedPositionEvent(
                    venue="okx",
                    symbol=_okx_inst_to_symbol(str(row.get("instId") or "")),
                    side=side,
                    quantity=abs(raw_pos),
                    entry_price=float(row.get("avgPx") or 0.0),
                    unrealized_pnl=float(row.get("upl") or 0.0),
                )
            )
    return events
