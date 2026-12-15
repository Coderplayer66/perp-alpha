"""加密货币交易所统一协议核心（Binance / Bybit V5 / OKX V5）。

单一事实来源（Single Source of Truth）：
1. 标准密码学签名原语（Binance HMAC-SHA256、Bybit V5 HMAC-SHA256、OKX V5 Base64 HMAC-SHA256）与查询串编码；
2. 统一服务器时钟 RTT 中点校准、进程级共享缓存读写与毫秒时间戳生成；
3. 统一响应错误映射与幂等容灾 / 时钟漂移（-1021 / 10002 / 50102）单次自动重校准重签执行器：
   - 仅只读幂等请求（GET / HEAD）允许在网络层故障时轮换备用官方域名；
   - 非幂等写请求（POST / DELETE / PUT）在网络模糊故障时严禁跨节点重放，杜绝重复下单；
   - 当交易所网关明确以时间戳漂移拒签（未进入撮合引擎执行）时，安全执行 1 次时钟重同步 + 全新签名重试。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Sequence

from perp_alpha.vendor_prism.broker.base import BrokerError
from perp_alpha.vendor_prism.io_utils import ensure_utc
from perp_alpha.vendor_prism.venues.base import (
    TransportFn,
    build_failover_bases,
    clear_cached_time_offset_ms,
    compute_server_time_offset_ms,
    decode_transport_result,
    get_cached_time_offset_ms,
    is_timestamp_drift_error,
    set_cached_time_offset_ms,
    to_float,
)

DEFAULT_BINANCE_BASE_URL = "https://api.binance.com"
BINANCE_SPOT_FALLBACK_BASES: tuple[str, ...] = (
    "https://api.binance.com",
    "https://api3.binance.com",
    "https://api1.binance.com",
    "https://api2.binance.com",
    "https://api4.binance.com",
    "https://api-gcp.binance.com",
)
DEFAULT_BINANCE_FAPI_URL = "https://fapi.binance.com"

DEFAULT_BYBIT_BASE_URL = "https://api.bybit.com"
BYBIT_FALLBACK_BASES: tuple[str, ...] = (
    "https://api.bybit.com",
    "https://api.bytick.com",
    "https://api.bybitglobal.com",
)

DEFAULT_OKX_BASE_URL = "https://www.okx.com"
OKX_FALLBACK_BASES: tuple[str, ...] = (
    "https://www.okx.com",
    "https://app.okx.com",
    "https://my.okx.com",
)

IDEMPOTENT_HTTP_METHODS = frozenset({"GET", "HEAD"})
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ONE_MS = timedelta(milliseconds=1)

_BINANCE_AUTH_CODES = frozenset({-2014, -2015, -1022})
_BYBIT_AUTH_CODES = frozenset({10003, 10004, 10005, 33004})
_OKX_AUTH_CODES = frozenset({"50103", "50104", "50105", "50111", "50113", "50119", "50120"})


def format_decimal(value: float, decimals: int = 8) -> str:
    """将浮点数格式化为无科学计数法、去除尾随零的十进制字符串。"""
    text = f"{float(value):.{decimals}f}".rstrip("0").rstrip(".")
    return text if text and text != "-0" else "0"


def datetime_to_epoch_ms(moment: datetime) -> int:
    """无浮点舍入误差地将 datetime 转换为 UTC 整数毫秒时间戳。"""
    return (ensure_utc(moment) - _EPOCH_UTC) // _ONE_MS


def filter_query_items(params: list[tuple[str, Any]] | dict[str, Any] | None) -> list[tuple[str, Any]]:
    """过滤 None 与空字符串参数，保留原始顺序（兼容 0 与布尔值）。"""
    if not params:
        return []
    raw_items = list(params.items()) if isinstance(params, dict) else list(params)
    return [(str(k), v) for k, v in raw_items if v is not None and v != ""]


def encode_query_params(params: list[tuple[str, Any]] | dict[str, Any] | None) -> str:
    """按 URL 标准编码查询参数列表或字典（自动剔除 None 与空字符串）。"""
    filtered = filter_query_items(params)
    return urllib.parse.urlencode(filtered) if filtered else ""


# ---------------------------------------------------------------------------
# 1. Canonical Cryptographic Signers
# ---------------------------------------------------------------------------


def sign_binance_hmac_sha256(query_string: str, api_secret: str) -> str:
    """计算 Binance 标准 HMAC-SHA256 十六进制小写签名。"""
    return hmac.new(str(api_secret).encode("utf-8"), str(query_string).encode("utf-8"), hashlib.sha256).hexdigest()


def sign_bybit_v5_hmac_sha256(
    timestamp_ms: str | int, api_key: str, recv_window: int | str, payload: str, api_secret: str
) -> str:
    """计算 Bybit V5 标准签名: HMAC_SHA256(secret, timestamp + api_key + recv_window + query_or_body)。"""
    prehash = f"{timestamp_ms}{api_key}{recv_window}{payload}"
    return hmac.new(str(api_secret).encode("utf-8"), prehash.encode("utf-8"), hashlib.sha256).hexdigest()


def format_okx_iso_timestamp(ts_ms: int | datetime) -> str:
    """生成 OKX V5 要求的 ISO-8601 UTC 毫秒级时间戳（如 2026-11-25T09:30:00.123Z）。"""
    utc = ensure_utc(ts_ms) if isinstance(ts_ms, datetime) else (_EPOCH_UTC + timedelta(milliseconds=int(ts_ms)))
    return f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{utc.microsecond // 1000:03d}Z"


def sign_okx_v5_base64(
    iso_timestamp: str, method: str, request_path: str, body_str: str, api_secret: str
) -> str:
    """计算 OKX V5 签名: Base64(HMAC_SHA256(secret, timestamp + method + requestPath + body))。"""
    prehash = f"{iso_timestamp}{method.upper()}{request_path}{body_str}"
    digest = hmac.new(str(api_secret).encode("utf-8"), prehash.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


# ---------------------------------------------------------------------------
# 2. Unified Payload Unwrappers & Error Mapping
# ---------------------------------------------------------------------------


def is_exchange_timestamp_drift(err: Exception) -> bool:
    """检测交易所网关返回的时间戳漂移拒签错误（Binance -1021 / Bybit 10002 / OKX 50102）。"""
    if is_timestamp_drift_error(err):
        return True
    msg = str(err or "").lower()
    return "timestamp for this request" in msg or ("recv_window" in msg and "10002" in msg)


def unwrap_binance_payload(payload: Any, *, venue_label: str = "Binance") -> Any:
    """检查币安 REST 响应中的负值错误码并映射为分类 BrokerError。"""
    if isinstance(payload, dict) and isinstance(payload.get("code"), int) and int(payload["code"]) < 0:
        code = int(payload["code"])
        detail = payload.get("msg") if payload.get("msg") is not None else payload.get("message", "")
        cat = "auth" if code in _BINANCE_AUTH_CODES else "rejected"
        raise BrokerError(cat, f"{venue_label} 错误 ({code}): {detail}")
    return payload


def unwrap_bybit_v5_payload(
    payload: Any, *, venue_label: str = "Bybit V5", preserve_top_time: bool = False
) -> dict[str, Any]:
    """解包 Bybit V5 标准响应（校验 retCode == 0 并返回 result 字典）。"""
    if not isinstance(payload, dict):
        raise BrokerError("other", f"{venue_label} 返回结构无效")
    try:
        code_int = int(payload.get("retCode", 0) or 0)
    except (TypeError, ValueError):
        code_int = -1
    if code_int != 0:
        msg = str(payload.get("retMsg") or "未知错误")
        cat = "auth" if code_int in _BYBIT_AUTH_CODES else "rejected"
        raise BrokerError(cat, f"{venue_label} 错误 ({code_int}): {msg}")
    res = payload.get("result")
    out = res if isinstance(res, dict) else {}
    if preserve_top_time and "time" in payload and "time" not in out:
        return dict(out, _top_time=payload.get("time"))
    return out


def unwrap_okx_v5_payload(
    payload: Any, *, venue_label: str = "OKX V5", check_sub_order: bool = False, dict_only: bool = False
) -> list[Any]:
    """解包 OKX V5 标准响应（校验 code == '0'，可选校验 data[0].sCode 子单状态）。"""
    if not isinstance(payload, dict):
        raise BrokerError("other", f"{venue_label} 返回结构无效")
    data = payload.get("data")
    rows: list[Any] = list(data) if isinstance(data, list) else []
    code = str(payload.get("code", "0")).strip()
    if code != "0":
        sub_msg = str(rows[0].get("sMsg") or "") if rows and isinstance(rows[0], dict) else ""
        base_msg = str(payload.get("msg") or "未知错误")
        detail = f"{base_msg} ({sub_msg})" if sub_msg else base_msg
        cat = "auth" if code in _OKX_AUTH_CODES else "rejected"
        raise BrokerError(cat, f"{venue_label} 错误 ({code}): {detail}")
    if check_sub_order and rows and isinstance(rows[0], dict):
        s_code = str(rows[0].get("sCode") or "0").strip()
        if s_code != "0":
            raise BrokerError("rejected", f"OKX 子单拒单 ({s_code}): {rows[0].get('sMsg')}")
    return [d for d in rows if isinstance(d, dict)] if dict_only else rows


# ---------------------------------------------------------------------------
# 3. Unified Multi-Base Failover & Clock-Drift Re-Signing Executors
# ---------------------------------------------------------------------------


def execute_public_request(
    transport: TransportFn,
    base_url: str,
    path: str,
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    *,
    timeout: float = 10.0,
    venue_label: str = "Exchange",
    unwrap_fn: Callable[[Any], Any] | None = None,
    fallback_bases: Sequence[str] = (),
    method: str = "GET",
    headers: dict[str, str] | None = None,
    on_base_switch: Callable[[str], None] | None = None,
) -> Any:
    """执行免鉴权公开请求，对幂等 GET/HEAD 自动支持多域名网络容灾切换。"""
    verb = method.upper()
    rel = path if path.startswith("/") else f"/{path}"
    qs = encode_query_params(params)
    suffix = f"{rel}?{qs}" if qs else rel
    clean_base = str(base_url or "").strip().rstrip("/")
    is_idempotent = verb in IDEMPOTENT_HTTP_METHODS
    bases = build_failover_bases(clean_base, fallback_bases) if (is_idempotent and fallback_bases) else [clean_base]
    req_headers = dict(headers) if headers else {}

    last_err: BrokerError | None = None
    for base in bases:
        try:
            raw = transport(verb, f"{base}{suffix}", req_headers, None, timeout)
            payload = decode_transport_result(raw, venue_label)
            result = unwrap_fn(payload) if unwrap_fn is not None else payload
            if is_idempotent and base != clean_base and on_base_switch is not None:
                on_base_switch(base)
            return result
        except BrokerError as err:
            last_err = err
            if is_idempotent and err.category == "network":
                continue
            raise
    assert last_err is not None
    raise last_err


def execute_signed_request(
    transport: TransportFn,
    method: str,
    base_url: str,
    *,
    timeout: float = 10.0,
    venue_label: str = "Exchange",
    build_signed_call: Callable[[], tuple[str, dict[str, str], bytes | None]],
    unwrap_fn: Callable[[Any], Any] | None = None,
    fallback_bases: Sequence[str] = (),
    resync_fn: Callable[[], Any] | None = None,
    pre_sync_fn: Callable[[], Any] | None = None,
    cache_key: str | None = None,
    clear_cache_on_drift: bool = True,
    on_base_switch: Callable[[str], None] | None = None,
) -> Any:
    """执行签名请求：GET/HEAD 网络容灾切换；POST/DELETE 严禁重放；时间戳漂移安全重签重试至多 1 次。"""
    if pre_sync_fn is not None:
        try:
            pre_sync_fn()
        except Exception:  # noqa: BLE001
            pass

    verb = method.upper()
    is_idempotent = verb in IDEMPOTENT_HTTP_METHODS
    clean_base = str(base_url or "").strip().rstrip("/")
    bases = build_failover_bases(clean_base, fallback_bases) if (is_idempotent and fallback_bases) else [clean_base]

    def _attempt_once() -> Any:
        request_suffix, headers, body_bytes = build_signed_call()
        last_err: BrokerError | None = None
        for base in bases:
            try:
                raw = transport(verb, f"{base}{request_suffix}", headers, body_bytes, timeout)
                payload = decode_transport_result(raw, venue_label)
                result = unwrap_fn(payload) if unwrap_fn is not None else payload
                if is_idempotent and base != clean_base and on_base_switch is not None:
                    on_base_switch(base)
                return result
            except BrokerError as err:
                last_err = err
                if is_idempotent and err.category == "network":
                    continue
                raise
        assert last_err is not None
        raise last_err

    try:
        return _attempt_once()
    except BrokerError as err:
        if resync_fn is not None and is_exchange_timestamp_drift(err):
            if clear_cache_on_drift and cache_key:
                clear_cached_time_offset_ms(cache_key)
            resync_fn()
            return _attempt_once()
        raise


def execute_binance_signed_request(
    transport: TransportFn,
    method: str,
    base_url: str,
    path: str,
    *,
    api_key: str,
    api_secret: str,
    timestamp_ms_fn: Callable[[], int],
    recv_window: int = 5000,
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    timeout: float = 10.0,
    venue_label: str = "Binance",
    fallback_bases: Sequence[str] = (),
    resync_fn: Callable[[], Any] | None = None,
    pre_sync_fn: Callable[[], Any] | None = None,
    cache_key: str | None = None,
    clear_cache_on_drift: bool = True,
    on_base_switch: Callable[[str], None] | None = None,
    unwrap_fn: Callable[[Any], Any] | None = None,
) -> Any:
    """执行 Binance Spot / Futures / Prediction 标准 HMAC-SHA256 签名请求。"""
    verb = method.upper()
    rel = path if path.startswith("/") else f"/{path}"
    base_items = filter_query_items(params)
    headers = {"X-MBX-APIKEY": api_key}
    body_bytes = b"" if verb in {"POST", "DELETE", "PUT"} else None
    effective_unwrap = unwrap_fn or (lambda p: unwrap_binance_payload(p, venue_label=venue_label))

    def _build_call() -> tuple[str, dict[str, str], bytes | None]:
        items = [*base_items, ("recvWindow", int(recv_window)), ("timestamp", int(timestamp_ms_fn()))]
        query_str = urllib.parse.urlencode(items)
        return f"{rel}?{query_str}&signature={sign_binance_hmac_sha256(query_str, api_secret)}", headers, body_bytes

    return execute_signed_request(
        transport, verb, base_url, timeout=timeout, venue_label=venue_label, build_signed_call=_build_call,
        unwrap_fn=effective_unwrap, fallback_bases=fallback_bases, resync_fn=resync_fn, pre_sync_fn=pre_sync_fn,
        cache_key=cache_key, clear_cache_on_drift=clear_cache_on_drift, on_base_switch=on_base_switch,
    )


def execute_bybit_v5_signed_request(
    transport: TransportFn,
    method: str,
    base_url: str,
    path: str,
    *,
    api_key: str,
    api_secret: str,
    timestamp_ms_fn: Callable[[], int],
    recv_window: int = 5000,
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 10.0,
    venue_label: str = "Bybit V5",
    fallback_bases: Sequence[str] = BYBIT_FALLBACK_BASES,
    resync_fn: Callable[[], Any] | None = None,
    pre_sync_fn: Callable[[], Any] | None = None,
    cache_key: str | None = "bybit",
    clear_cache_on_drift: bool = True,
    on_base_switch: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """执行 Bybit V5 Spot / Linear 标准 HMAC-SHA256 签名请求。"""
    verb = method.upper()
    rel = path if path.startswith("/") else f"/{path}"
    rw_str = str(recv_window)
    is_get = verb in IDEMPOTENT_HTTP_METHODS
    query_str = encode_query_params(params) if is_get else ""
    body_str = "" if is_get else json.dumps(dict(json_body or {}), separators=(",", ":"), ensure_ascii=False)
    body_bytes = None if is_get else body_str.encode("utf-8")
    suffix = (f"{rel}?{query_str}" if query_str else rel) if is_get else rel

    def _build_call() -> tuple[str, dict[str, str], bytes | None]:
        ts_str = str(int(timestamp_ms_fn()))
        sign = sign_bybit_v5_hmac_sha256(ts_str, api_key, rw_str, query_str if is_get else body_str, api_secret)
        headers = {
            "X-BAPI-API-KEY": api_key,
            "X-BAPI-TIMESTAMP": ts_str,
            "X-BAPI-RECV-WINDOW": rw_str,
            "X-BAPI-SIGN": sign,
        }
        if not is_get:
            headers["Content-Type"] = "application/json"
        return suffix, headers, body_bytes

    return execute_signed_request(
        transport, verb, base_url, timeout=timeout, venue_label=venue_label, build_signed_call=_build_call,
        unwrap_fn=lambda p: unwrap_bybit_v5_payload(p, venue_label=venue_label), fallback_bases=fallback_bases,
        resync_fn=resync_fn, pre_sync_fn=pre_sync_fn, cache_key=cache_key, clear_cache_on_drift=clear_cache_on_drift,
        on_base_switch=on_base_switch,
    )


def execute_okx_v5_signed_request(
    transport: TransportFn,
    method: str,
    base_url: str,
    path: str,
    *,
    api_key: str,
    api_secret: str,
    passphrase: str,
    timestamp_ms_fn: Callable[[], int | datetime],
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 10.0,
    venue_label: str = "OKX V5",
    fallback_bases: Sequence[str] = OKX_FALLBACK_BASES,
    resync_fn: Callable[[], Any] | None = None,
    pre_sync_fn: Callable[[], Any] | None = None,
    cache_key: str | None = "okx",
    clear_cache_on_drift: bool = True,
    on_base_switch: Callable[[str], None] | None = None,
    check_sub_order: bool = False,
    dict_only: bool = False,
) -> list[Any]:
    """执行 OKX V5 Spot / SWAP 标准 Base64 HMAC-SHA256 签名请求。"""
    verb = method.upper()
    rel = path if path.startswith("/") else f"/{path}"
    is_get = verb in IDEMPOTENT_HTTP_METHODS
    query_str = encode_query_params(params) if is_get else ""
    request_path = (f"{rel}?{query_str}" if query_str else rel) if is_get else rel
    body_str = "" if is_get else json.dumps(dict(json_body or {}), separators=(",", ":"), ensure_ascii=False)
    body_bytes = None if is_get else body_str.encode("utf-8")

    def _build_call() -> tuple[str, dict[str, str], bytes | None]:
        ts_iso = format_okx_iso_timestamp(timestamp_ms_fn())
        sign = sign_okx_v5_base64(ts_iso, verb, request_path, body_str, api_secret)
        headers = {
            "Content-Type": "application/json",
            "OK-ACCESS-KEY": api_key,
            "OK-ACCESS-SIGN": sign,
            "OK-ACCESS-TIMESTAMP": ts_iso,
            "OK-ACCESS-PASSPHRASE": passphrase,
        }
        return request_path, headers, body_bytes

    return execute_signed_request(
        transport, verb, base_url, timeout=timeout, venue_label=venue_label, build_signed_call=_build_call,
        unwrap_fn=lambda p: unwrap_okx_v5_payload(p, venue_label=venue_label, check_sub_order=check_sub_order, dict_only=dict_only),
        fallback_bases=fallback_bases, resync_fn=resync_fn, pre_sync_fn=pre_sync_fn, cache_key=cache_key,
        clear_cache_on_drift=clear_cache_on_drift, on_base_switch=on_base_switch,
    )


# ---------------------------------------------------------------------------
# 4. Unified Server-Clock Synchronization Helpers
# ---------------------------------------------------------------------------


def _now_ms(clock: Callable[[], datetime] | None = None) -> int:
    return datetime_to_epoch_ms(clock()) if clock is not None else int(time.time() * 1000)


def sync_binance_server_time(
    transport: TransportFn,
    base_url: str,
    time_path: str = "/api/v3/time",
    *,
    timeout: float = 10.0,
    cache_key: str = "binance_spot",
    clock: Callable[[], datetime] | None = None,
    persist_cache: bool = True,
    fallback_bases: Sequence[str] = (),
    on_base_switch: Callable[[str], None] | None = None,
    default_offset_ms: int = 0,
) -> int:
    """调用币安公共授时接口（/api/v3/time 或 /fapi/v1/time）计算并缓存服务器时钟偏移（毫秒）。"""
    t0 = _now_ms(clock)
    payload = execute_public_request(
        transport, base_url, time_path, timeout=timeout, venue_label="Binance ServerTime",
        unwrap_fn=lambda p: unwrap_binance_payload(p, venue_label="Binance"),
        fallback_bases=fallback_bases, on_base_switch=on_base_switch,
    )
    t1 = _now_ms(clock)
    if isinstance(payload, dict) and payload.get("serverTime"):
        offset_ms = compute_server_time_offset_ms(t0, t1, int(payload["serverTime"]))
        if persist_cache and cache_key:
            set_cached_time_offset_ms(cache_key, offset_ms)
        return offset_ms
    return int(default_offset_ms)


def sync_bybit_server_time(
    transport: TransportFn,
    base_url: str = DEFAULT_BYBIT_BASE_URL,
    *,
    timeout: float = 10.0,
    cache_key: str = "bybit",
    clock: Callable[[], datetime] | None = None,
    persist_cache: bool = True,
    fallback_bases: Sequence[str] = BYBIT_FALLBACK_BASES,
    on_base_switch: Callable[[str], None] | None = None,
    default_offset_ms: int = 0,
) -> int:
    """调用 Bybit 公共授时接口 /v5/market/time 计算并缓存服务器时钟偏移（毫秒）。"""
    t0 = _now_ms(clock)
    res = execute_public_request(
        transport, base_url, "/v5/market/time", timeout=timeout, venue_label="Bybit V5",
        unwrap_fn=lambda p: unwrap_bybit_v5_payload(p, venue_label="Bybit V5", preserve_top_time=True),
        fallback_bases=fallback_bases, on_base_switch=on_base_switch,
    )
    t1 = _now_ms(clock)
    srv_ms = 0
    if res.get("timeNano"):
        srv_ms = int(res["timeNano"]) // 1_000_000
    elif res.get("_top_time"):
        srv_ms = int(to_float(res.get("_top_time"), 0.0))
    elif res.get("timeSecond"):
        srv_ms = int(to_float(res.get("timeSecond"), 0.0) * 1000.0)
    if srv_ms > 0:
        offset_ms = compute_server_time_offset_ms(t0, t1, srv_ms)
        if persist_cache and cache_key:
            set_cached_time_offset_ms(cache_key, offset_ms)
        return offset_ms
    return int(default_offset_ms)


def sync_okx_server_time(
    transport: TransportFn,
    base_url: str = DEFAULT_OKX_BASE_URL,
    *,
    timeout: float = 10.0,
    cache_key: str = "okx",
    clock: Callable[[], datetime] | None = None,
    persist_cache: bool = True,
    fallback_bases: Sequence[str] = OKX_FALLBACK_BASES,
    on_base_switch: Callable[[str], None] | None = None,
    default_offset_ms: int = 0,
) -> int:
    """调用 OKX 公共授时接口 /api/v5/public/time 计算并缓存服务器时钟偏移（毫秒）。"""
    t0 = _now_ms(clock)
    rows = execute_public_request(
        transport, base_url, "/api/v5/public/time", timeout=timeout, venue_label="OKX V5",
        unwrap_fn=lambda p: unwrap_okx_v5_payload(p, venue_label="OKX V5"),
        fallback_bases=fallback_bases, on_base_switch=on_base_switch,
    )
    t1 = _now_ms(clock)
    if rows and isinstance(rows[0], dict) and rows[0].get("ts"):
        srv_ms = int(to_float(rows[0]["ts"], 0.0))
        if srv_ms > 0:
            offset_ms = compute_server_time_offset_ms(t0, t1, srv_ms)
            if persist_cache and cache_key:
                set_cached_time_offset_ms(cache_key, offset_ms)
            return offset_ms
    return int(default_offset_ms)


def current_exchange_timestamp_ms(
    cache_key: str,
    sync_fn: Callable[[], int] | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    ttl_seconds: float = 600.0,
) -> int:
    """获取校准后的当前交易所服务器毫秒时间戳（优先命中共享偏移缓存，未命中时按需触发 sync_fn）。"""
    offset_ms = get_cached_time_offset_ms(cache_key, ttl_seconds=ttl_seconds)
    if offset_ms is None and sync_fn is not None:
        try:
            offset_ms = int(sync_fn())
        except Exception:  # noqa: BLE001
            offset_ms = 0
    return _now_ms(clock) + int(offset_ms or 0)
