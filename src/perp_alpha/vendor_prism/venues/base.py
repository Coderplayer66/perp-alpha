"""五通道统一市场/交易协议 (MarketVenue)、能力声明、符号映射与安全 HTTP 传输底座。"""

from __future__ import annotations

import json
import math
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Protocol, Sequence, runtime_checkable

from perp_alpha.vendor_prism.broker.base import BrokerError, OpenOrder, Position, Quote
from perp_alpha.vendor_prism.data.bars import Bar
from perp_alpha.vendor_prism.engine.journal import sanitize_text
from perp_alpha.vendor_prism.io_utils import ensure_utc

MAX_HTTP_RESPONSE_BYTES = 8_388_608
_DEFAULT_HARDENED_SSL_CTX: ssl.SSLContext | None = None
_SSL_CTX_INIT_LOCK = threading.Lock()


def _get_default_hardened_ssl_context() -> ssl.SSLContext:
    global _DEFAULT_HARDENED_SSL_CTX
    if _DEFAULT_HARDENED_SSL_CTX is not None:
        return _DEFAULT_HARDENED_SSL_CTX
    with _SSL_CTX_INIT_LOCK:
        if _DEFAULT_HARDENED_SSL_CTX is None:
            from perp_alpha.vendor_prism.security.host_sentinel import HostSecuritySentinel

            _DEFAULT_HARDENED_SSL_CTX = HostSecuritySentinel.create_hardened_ssl_context(verify_cert=True)
        return _DEFAULT_HARDENED_SSL_CTX
TransportFn = Callable[[str, str, dict[str, str], bytes | None, float], Any]

_CRYPTO_SEP_RE = re.compile(r"^([A-Z0-9]{2,12})[-/_](USDT|USDC|USD|BTC|ETH)$")
_CRYPTO_CONCAT_RE = re.compile(r"^([A-Z0-9]{2,12})(USDT|USDC)$")


@dataclass(frozen=True)
class VenueCapabilities:
    """交易通道静态能力与风控边界声明。"""

    venue_id: str
    market_track: str  # "us_equity" | "crypto_spot"
    supports_public_quotes_without_key: bool
    supports_fractional_qty: bool = True
    session_24_7: bool = False
    spot_only: bool = True
    qty_decimals: int = 6
    price_decimals: int = 4


def from_venue_symbol(symbol: str, venue_id: str | None = None) -> str:
    """将交易所原生交易对（如 OKX/KuCoin BTC-USDT、Gate BTC_USDT、Hyperliquid BTC）统一归一化为内部标准代码。"""
    vid = str(venue_id or "").strip().lower()
    clean = str(symbol or "").strip().upper()
    if not clean:
        return ""
    if vid == "kucoin" and clean in {"XBTUSDTM", "XBT-USDT", "XBTUSDT"}:
        return "BTCUSDT"
    if clean.endswith("USDTM") and len(clean) > 5:
        base = clean[:-5]
        return "BTCUSDT" if base == "XBT" else f"{base}USDT"
    if clean.endswith("-USDT-SWAP"):
        return f"{clean[:-10]}USDT"
    if vid == "hyperliquid" and not clean.endswith(("USDT", "USDC", "USD")) and "-" not in clean and "_" not in clean:
        return f"{clean}USDT"
    m = _CRYPTO_SEP_RE.match(clean)
    if m:
        base = "BTC" if m.group(1) == "XBT" else m.group(1)
        return f"{base}{m.group(2)}"
    return clean


def to_venue_symbol(symbol: str, venue_id: str) -> str:
    """将内部标准代码转换为目标通道原生交易对格式。"""
    vid = str(venue_id or "").strip().lower()
    clean = str(symbol or "").strip().upper()
    if not clean:
        return ""
    if vid in {"okx", "kucoin"}:
        m_sep = _CRYPTO_SEP_RE.match(clean)
        if m_sep:
            return f"{m_sep.group(1)}-{m_sep.group(2)}"
        m_cat = _CRYPTO_CONCAT_RE.match(clean)
        if m_cat:
            return f"{m_cat.group(1)}-{m_cat.group(2)}"
        if clean.endswith("USD") and len(clean) > 3 and "-" not in clean:
            return f"{clean[:-3]}-USD"
        return clean
    if vid == "gateio":
        m_sep = _CRYPTO_SEP_RE.match(clean)
        if m_sep:
            return f"{m_sep.group(1)}_{m_sep.group(2)}"
        m_cat = _CRYPTO_CONCAT_RE.match(clean)
        if m_cat:
            return f"{m_cat.group(1)}_{m_cat.group(2)}"
        if clean.endswith("USD") and len(clean) > 3 and "_" not in clean:
            return f"{clean[:-3]}_USD"
        return clean
    if vid == "hyperliquid":
        norm = from_venue_symbol(clean)
        for suffix in ("USDT", "USDC", "USD"):
            if norm.endswith(suffix) and len(norm) > len(suffix):
                return norm[: -len(suffix)]
        return norm
    return from_venue_symbol(clean, vid)


def to_float(value: Any, default: float = 0.0) -> float:
    """安全有限浮点数转换（拒绝 bool、NaN、Inf，兼容字符串数值）。"""
    if isinstance(value, bool) or value is None or value == "":
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return num if math.isfinite(num) else default


def ms_to_utc(raw: Any, fallback: datetime | None = None) -> datetime:
    """将毫秒/秒级时间戳或 ISO 字符串统一转换为 UTC datetime。"""
    fb = ensure_utc(fallback) if fallback is not None else datetime.now(timezone.utc)
    if raw is None or raw == "":
        return fb
    if isinstance(raw, datetime):
        return ensure_utc(raw)
    try:
        val = float(raw)
        if not math.isfinite(val) or val <= 0:
            return fb
        if val > 1e11:
            val /= 1000.0
        return datetime.fromtimestamp(val, tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        pass
    text = str(raw).strip()
    try:
        iso_str = text[:-1] + "+00:00" if text.endswith("Z") else text
        return ensure_utc(datetime.fromisoformat(iso_str))
    except ValueError:
        return fb


def unpack_place_limit_args(*args: Any, **kwargs: Any) -> tuple[str | None, str, str, float, float]:
    """同时兼容 LiveBroker 5 参数 `(account_id, symbol, side, qty, limit_price)` 与直接 4 参数调用。"""
    if len(args) == 5:
        acct, sym, side, qty, price = args
        return (str(acct) if acct else None, str(sym), str(side), float(qty), float(price))
    if len(args) == 4:
        if "limit_price" in kwargs or "price" in kwargs:
            acct, sym, side, qty = args
            price = kwargs.get("limit_price", kwargs.get("price"))
            return (str(acct) if acct else None, str(sym), str(side), float(qty), float(price))
        sym, side, qty, price = args
        acct = kwargs.get("account_id", kwargs.get("account_hash"))
        return (str(acct) if acct else None, str(sym), str(side), float(qty), float(price))
    acct = kwargs.get("account_id", kwargs.get("account_hash"))
    if len(args) >= 1 and "symbol" not in kwargs:
        raise TypeError("place_limit 参数数量无效，期望 (symbol, side, qty, limit_price) 或 (account_id, symbol, side, qty, limit_price)")
    sym = kwargs["symbol"]
    side = kwargs["side"]
    qty = kwargs.get("qty", kwargs.get("quantity"))
    price = kwargs.get("limit_price", kwargs.get("price"))
    if qty is None or price is None:
        raise TypeError("place_limit 缺少 qty 或 limit_price")
    return (str(acct) if acct else None, str(sym), str(side), float(qty), float(price))


def unpack_order_ref_args(*args: Any, **kwargs: Any) -> tuple[str | None, str, str | None]:
    """同时兼容 `(account_id, order_id)`、`(order_id,)` 与显式 `symbol=` 关键字。"""
    symbol = kwargs.get("symbol")
    if len(args) == 3:
        acct, oid, sym = args
        return (str(acct) if acct else None, str(oid), str(sym) if sym else None)
    if len(args) == 2:
        acct, oid = args
        return (str(acct) if acct else None, str(oid), str(symbol) if symbol else None)
    if len(args) == 1:
        if "order_id" in kwargs:
            return (str(args[0]) if args[0] else None, str(kwargs["order_id"]), str(symbol) if symbol else None)
        acct = kwargs.get("account_id", kwargs.get("account_hash"))
        return (str(acct) if acct else None, str(args[0]), str(symbol) if symbol else None)
    if "order_id" in kwargs:
        acct = kwargs.get("account_id", kwargs.get("account_hash"))
        return (str(acct) if acct else None, str(kwargs["order_id"]), str(symbol) if symbol else None)
    raise TypeError("缺少有效的 order_id 参数")


def decode_transport_result(raw: Any, venue_label: str) -> Any:
    if isinstance(raw, (bytes, bytearray)):
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BrokerError("other", f"{venue_label} 返回非合法 JSON") from None
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise BrokerError("other", f"{venue_label} 返回非合法 JSON") from None
    return raw


_IDEMPOTENT_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_TIME_OFFSET_LOCK = threading.Lock()
_TIME_OFFSET_CACHE: dict[str, tuple[int, float]] = {}

_PROXY_CACHE_LOCK = threading.Lock()
_PROXY_CACHE_TS: float = 0.0
_PROXY_CACHE_FN: Any = None
_PROXY_CACHE_VALUE: dict[str, str] = {}

_HTTPX_POOL_LOCK = threading.Lock()
_HTTPX_POOLS: dict[tuple[str, int], Any] = {}


def get_cached_time_offset_ms(venue_key: str, *, ttl_seconds: float = 600.0) -> int | None:
    """读取进程级共享服务器时钟偏移缓存（默认 10 分钟 TTL），避免新建客户端重复发 /time 往返。"""
    key = str(venue_key or "").strip().lower()
    if not key:
        return None
    now = time.monotonic()
    with _TIME_OFFSET_LOCK:
        entry = _TIME_OFFSET_CACHE.get(key)
        if entry is None:
            return None
        offset_ms, saved_at = entry
        if now - saved_at <= max(1.0, float(ttl_seconds)):
            return offset_ms
        _TIME_OFFSET_CACHE.pop(key, None)
        return None


def set_cached_time_offset_ms(venue_key: str, offset_ms: int) -> None:
    key = str(venue_key or "").strip().lower()
    if not key:
        return
    with _TIME_OFFSET_LOCK:
        _TIME_OFFSET_CACHE[key] = (int(offset_ms), time.monotonic())


def clear_cached_time_offset_ms(venue_key: str | None = None) -> None:
    with _TIME_OFFSET_LOCK:
        if venue_key is None:
            _TIME_OFFSET_CACHE.clear()
        else:
            _TIME_OFFSET_CACHE.pop(str(venue_key).strip().lower(), None)


def compute_server_time_offset_ms(local_before_ms: int, local_after_ms: int, server_ms: int) -> int:
    """根据授时请求往返中点计算本机相对交易所服务器的精确毫秒偏移（server - local_mid）。"""
    mid_local = (int(local_before_ms) + int(local_after_ms)) // 2
    return int(server_ms) - mid_local


def is_timestamp_drift_error(err: Exception) -> bool:
    """判断异常是否为交易所网关层的时间戳漂移拒签（Binance -1021 / Bybit 10002 / OKX 50102）。"""
    msg = str(err or "").lower()
    if "-1021" in msg or "ahead of the server" in msg or "outside of the recvwindow" in msg:
        return True
    if "(10002)" in msg or ("10002" in msg and "timestamp" in msg) or "check your server timestamp" in msg:
        return True
    if "(50102)" in msg or "timestamp request expired" in msg:
        return True
    return False


def build_failover_bases(current_base: str, fallback_bases: Sequence[str]) -> list[str]:
    """构建主备节点轮换序列：仅当当前地址位于官方默认节点池内时启用多节点自动容灾，尊重用户自定义网关。"""
    clean_current = str(current_base or "").strip().rstrip("/")
    pool = [str(b).strip().rstrip("/") for b in fallback_bases if str(b).strip()]
    if not clean_current:
        return pool
    if clean_current not in pool:
        return [clean_current]
    ordered = [clean_current]
    for cand in pool:
        if cand not in ordered:
            ordered.append(cand)
    return ordered


def _is_local_host(url: str) -> bool:
    """判断目标 URL 是否为本机回环地址（如 IBKR Client Portal localhost:5000），避免被误导流至外部代理。"""
    try:
        host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    except Exception:  # noqa: BLE001
        return False
    return host in {"localhost", "127.0.0.1", "::1"} or host.startswith("127.") or host.endswith(".local")


_DEFAULT_GETPROXIES = urllib.request.getproxies
_LOCAL_PROXY_PROBE_LOCK = threading.Lock()
_LOCAL_PROXY_PROBE_CACHE: dict[tuple[str, int], tuple[float, bool]] = {}


def _is_proxy_conn_refused(err: Exception) -> bool:
    reason = getattr(err, "reason", err)
    if isinstance(reason, ConnectionRefusedError):
        return True
    txt = str(reason or "").lower()
    return "10061" in txt or "connection refused" in txt or "actively refused" in txt


def _is_proxy_transport_failure(err: Exception) -> bool:
    """判断错误是否属于代理隧道不可达/超时/断连（可安全回退直连重试）。"""
    if _is_proxy_conn_refused(err):
        return True
    name = type(err).__name__.lower()
    if any(k in name for k in ("proxy", "connecterror", "connecttimeout", "remoteprotocol", "connectionreset")):
        return True
    txt = str(getattr(err, "reason", err) or "").lower()
    return any(
        k in txt
        for k in (
            "proxy",
            "10061",
            "10054",
            "connection refused",
            "connection reset",
            "timed out",
            "cannot connect",
            "tunnel",
        )
    )


def _is_local_proxy_reachable(proxy_url: str, *, probe_timeout: float = 0.08) -> bool:
    """对指向本机回环的代理端口执行 80ms 快速 TCP 探活（2.5s 缓存），关闭代理软件后毫秒级免撞墙切直连。"""
    raw = str(proxy_url or "").strip()
    if not raw:
        return False
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urllib.parse.urlparse(candidate)
        host = (parsed.hostname or "").strip().lower()
        port = int(parsed.port or (443 if parsed.scheme == "https" else 80))
    except Exception:  # noqa: BLE001
        return True
    if host not in {"127.0.0.1", "localhost", "::1"}:
        return True
    key = (host, port)
    now = time.monotonic()
    with _LOCAL_PROXY_PROBE_LOCK:
        cached = _LOCAL_PROXY_PROBE_CACHE.get(key)
        if cached is not None and (now - cached[0]) < 2.5:
            return cached[1]
    ok = False
    try:
        with socket.create_connection((host, port), timeout=probe_timeout):
            ok = True
    except OSError:
        ok = False
    with _LOCAL_PROXY_PROBE_LOCK:
        _LOCAL_PROXY_PROBE_CACHE[key] = (now, ok)
    return ok


def _filter_dead_local_proxies(proxies: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in proxies.items():
        if k == "no":
            out[k] = v
            continue
        if v and _is_local_proxy_reachable(v):
            out[k] = v
    return out


def _proxy_route_for(target_url: str):
    """按域名规则返回代理路由（opt-in）；无规则或异常时返回 None，保持旧行为。"""
    try:
        from perp_alpha.vendor_prism.net.proxy_router import resolve_proxy_route

        return resolve_proxy_route(target_url)
    except Exception:  # noqa: BLE001
        return None


def _resolve_live_proxies(target_url: str = "") -> dict[str, str]:
    """实时读取最新代理配置（2 秒轻量缓存 + 本机死代理 80ms 剔除 + 代理拓扑切换自动清连接池）。"""
    if target_url and _is_local_host(target_url):
        return {}
    route = _proxy_route_for(target_url)
    if route is not None:
        if route.mode == "direct":
            return {}
        if route.proxy_url:
            return {"http": route.proxy_url, "https": route.proxy_url}
    global _PROXY_CACHE_TS, _PROXY_CACHE_FN, _PROXY_CACHE_VALUE
    now = time.monotonic()
    cur_fn = urllib.request.getproxies
    with _PROXY_CACHE_LOCK:
        if _PROXY_CACHE_FN is cur_fn and (now - _PROXY_CACHE_TS) < 2.0:
            return dict(_PROXY_CACHE_VALUE)
        prev_value = dict(_PROXY_CACHE_VALUE)
        had_prev = _PROXY_CACHE_TS > 0.0

    is_default_fn = cur_fn is _DEFAULT_GETPROXIES
    resolved: dict[str, str] = {}
    try:
        from perp_alpha.vendor_prism.runtime_config import load_runtime_config

        custom = str(load_runtime_config().http_proxy_url or "").strip()
        if custom:
            resolved = {"http": custom, "https": custom}
    except Exception:  # noqa: BLE001
        pass

    if not resolved:
        try:
            if is_default_fn and os.name == "nt" and hasattr(urllib.request, "getproxies_registry"):
                # Windows 上优先读实时注册表（用户在代理软件里一键关闭系统代理后立即清空，不被进程启动时冻结的环境变量绑架）
                raw_reg = urllib.request.getproxies_registry()
                if isinstance(raw_reg, dict) and any(raw_reg.get(k) for k in ("http", "https")):
                    resolved = {k: str(v) for k, v in raw_reg.items() if k in {"http", "https", "no"} and v}
                else:
                    raw_env = urllib.request.getproxies_environment()
                    if isinstance(raw_env, dict):
                        resolved = {k: str(v) for k, v in raw_env.items() if k in {"http", "https", "no"} and v}
            else:
                raw = cur_fn()
                if isinstance(raw, dict):
                    resolved = {k: str(v) for k, v in raw.items() if k in {"http", "https", "no"} and v}
        except Exception:  # noqa: BLE001
            pass

    # 真实运行模式下自动过滤已关闭的本机死代理端口（保留单测 monkeypatch getproxies 行为不变）
    if is_default_fn and resolved:
        resolved = _filter_dead_local_proxies(resolved)

    proxy_changed = had_prev and (prev_value != resolved)
    with _PROXY_CACHE_LOCK:
        _PROXY_CACHE_TS = now
        _PROXY_CACHE_FN = cur_fn
        _PROXY_CACHE_VALUE = dict(resolved)

    # 代理开/关或端口切换时，强制销毁所有旧 Keep-Alive 连接池，根治旧 TUN/代理半开 Socket 挂死
    if proxy_changed:
        close_all_http_pools()
    return resolved


def open_url_live(
    req: urllib.request.Request | str,
    *,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
    proxies: dict[str, str] | None = None,
):
    """使用逐请求实时代理构建 opener 发起标准 urllib 请求，彻底避免全局 _opener 缓存失效。"""
    target_url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
    parsed_target = urllib.parse.urlparse(target_url)
    scheme_l = parsed_target.scheme.lower()
    if scheme_l not in {"http", "https"}:
        raise BrokerError("rejected", f"禁止访问非 HTTP(S) 协议地址: {scheme_l or 'unknown'}")
    eff_ssl = ssl_context
    if eff_ssl is None and scheme_l == "https":
        eff_ssl = _get_default_hardened_ssl_context()
    effective_proxies = proxies if proxies is not None else _resolve_live_proxies(target_url)
    handlers: list[Any] = [urllib.request.ProxyHandler(effective_proxies)]
    if eff_ssl is not None:
        handlers.append(urllib.request.HTTPSHandler(context=eff_ssl))
    opener = urllib.request.build_opener(*handlers)
    try:
        return opener.open(req, timeout=timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        # 仅当代理隧道不可达/断开且为只读请求时，自动降级直连兜底
        method = (req.get_method() if isinstance(req, urllib.request.Request) else "GET").upper()
        if effective_proxies and method in _IDEMPOTENT_HTTP_METHODS and _is_proxy_transport_failure(err):
            direct_handlers: list[Any] = [urllib.request.ProxyHandler({})]
            if eff_ssl is not None:
                direct_handlers.append(urllib.request.HTTPSHandler(context=eff_ssl))
            return urllib.request.build_opener(*direct_handlers).open(req, timeout=timeout)
        raise


_DEFAULT_OPEN_URL_LIVE = open_url_live


def _ssl_context_semantic_key(ssl_context: ssl.SSLContext | None) -> tuple[Any, ...]:
    """用 TLS 安全属性元组替代易发生 GC 内存地址复用的 `id(ssl_context)`，消除连接池无限膨胀与串台风险。"""
    if ssl_context is None:
        return ("default_hardened", True, int(ssl.CERT_REQUIRED))
    return (
        "custom_ctx",
        bool(ssl_context.check_hostname),
        int(ssl_context.verify_mode),
        int(getattr(ssl_context, "minimum_version", 0)),
    )


def _get_httpx_pool(proxy_url: str, ssl_context: ssl.SSLContext | None) -> Any | None:
    """获取或按需创建进程级共享 httpx Keep-Alive 长连接池（代理切换自动回收旧代理池）。"""
    try:
        import httpx
    except ImportError:
        return None

    clean_proxy = str(proxy_url or "").strip()
    eff_ctx = ssl_context if ssl_context is not None else _get_default_hardened_ssl_context()
    ssl_key = _ssl_context_semantic_key(eff_ctx)
    pool_key = (clean_proxy, ssl_key)
    stale_clients: list[Any] = []
    with _HTTPX_POOL_LOCK:
        existing = _HTTPX_POOLS.get(pool_key)
        if existing is not None:
            return existing
        # 回收同一个 ssl_key 下已过时的旧外部代理连接池，保留直连池 ("", ssl_key)（真正网络切换时由 _resolve_live_proxies 全量清池）
        if clean_proxy:
            for k in list(_HTTPX_POOLS.keys()):
                if k[1] == ssl_key and k[0] and k[0] != clean_proxy:
                    stale_clients.append(_HTTPX_POOLS.pop(k))
        kwargs: dict[str, Any] = {
            "trust_env": False,
            "verify": eff_ctx,
            "limits": httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=25.0),
        }
        if clean_proxy:
            kwargs["proxy"] = clean_proxy
        client = httpx.Client(**kwargs)
        _HTTPX_POOLS[pool_key] = client

    for old in stale_clients:
        try:
            old.close()
        except Exception:  # noqa: BLE001
            pass
    return client


def _evict_httpx_pool(proxy_url: str, ssl_context: ssl.SSLContext | None) -> None:
    """在连接超时/断流/代理故障时主动淘汰并关闭损坏连接池，避免重试时继续复用半开僵死 Socket。"""
    clean_proxy = str(proxy_url or "").strip()
    eff_ctx = ssl_context if ssl_context is not None else _get_default_hardened_ssl_context()
    ssl_key = _ssl_context_semantic_key(eff_ctx)
    pool_key = (clean_proxy, ssl_key)
    stale = None
    with _HTTPX_POOL_LOCK:
        stale = _HTTPX_POOLS.pop(pool_key, None)
    if stale is not None:
        try:
            stale.close()
        except Exception:  # noqa: BLE001
            pass


def close_all_http_pools() -> None:
    """关闭所有进程级共享长连接池（供测试或退出清理调用）。"""
    with _HTTPX_POOL_LOCK:
        clients = list(_HTTPX_POOLS.values())
        _HTTPX_POOLS.clear()
    for c in clients:
        try:
            c.close()
        except Exception:  # noqa: BLE001
            pass


def make_json_transport(
    *,
    venue_label: str,
    ssl_context: ssl.SSLContext | None = None,
    max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    retries: int = 2,
) -> TransportFn:
    """构建低延迟安全 JSON 传输器（优先进程级 httpx Keep-Alive 长连接池、动态代理感知、仅只读重试防下单重放、本机直连保护）。"""

    def _open_urllib(req: urllib.request.Request, timeout: float, proxies: dict[str, str] | None) -> Any:
        cap = max(1024, int(max_bytes))
        with open_url_live(req, timeout=timeout, ssl_context=ssl_context, proxies=proxies) as resp:
            raw = resp.read(cap + 1)
            if not raw:
                return {}
            if len(raw) > cap:
                raise BrokerError("other", f"{venue_label} 响应体积超过安全上限 ({cap} bytes)")
            return json.loads(raw.decode("utf-8"))

    def _open_httpx(
        verb: str,
        url: str,
        req_headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        proxies: dict[str, str],
        is_idempotent: bool,
    ) -> Any:
        import httpx

        scheme = urllib.parse.urlparse(url).scheme.lower()
        proxy_url = str(proxies.get(scheme) or proxies.get("https") or proxies.get("http") or "").strip()
        pool = _get_httpx_pool(proxy_url, ssl_context)
        if pool is None:
            req = urllib.request.Request(url, data=body, headers=req_headers, method=verb)
            return _open_urllib(req, timeout, proxies)
        req_timeout = httpx.Timeout(timeout, connect=min(5.0, float(timeout)))
        try:
            resp = pool.request(verb, url, headers=req_headers, content=body, timeout=req_timeout)
        except (httpx.ConnectError, httpx.ProxyError, httpx.ConnectTimeout, httpx.RemoteProtocolError, httpx.ReadTimeout) as err:
            # 发生连接/代理/读超时立即淘汰损坏池，防止半开僵死 Keep-Alive 连接污染后续重试
            _evict_httpx_pool(proxy_url, ssl_context)
            if proxy_url and is_idempotent and _is_proxy_transport_failure(err):
                # 同步失效代理缓存，避免后续请求继续撞死代理
                global _PROXY_CACHE_TS
                with _PROXY_CACHE_LOCK:
                    _PROXY_CACHE_TS = 0.0
                direct_pool = _get_httpx_pool("", ssl_context)
                if direct_pool is not None:
                    resp = direct_pool.request(verb, url, headers=req_headers, content=body, timeout=req_timeout)
                else:
                    raise
            else:
                raise

        if resp.status_code >= 400:
            snippet = sanitize_text(resp.text[:160].strip()) if resp.content else ""
            if resp.status_code in {401, 403}:
                cat = "auth"
            elif resp.status_code == 429:
                cat = "rate_limit"
            else:
                cat = "rejected"
            detail = f" ({snippet})" if snippet else ""
            err = BrokerError(cat, f"{venue_label} HTTP {resp.status_code}{detail}")
            err._http_status = resp.status_code  # type: ignore[attr-defined]
            raise err

        cap = max(1024, int(max_bytes))
        if len(resp.content) > cap:
            raise BrokerError("other", f"{venue_label} 响应体积超过安全上限 ({cap} bytes)")
        raw = resp.content
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def _transport(
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> Any:
        verb = method.upper()
        req_headers = {"User-Agent": "PrismQuant/2.0", "Accept": "application/json"}
        req_headers.update(headers)
        # 安全红线：仅幂等只读请求（GET/HEAD/OPTIONS）允许自动重试；POST/PUT/DELETE 绝不自动重放以防重复下单
        is_idempotent = verb in _IDEMPOTENT_HTTP_METHODS
        max_attempts = max(1, int(retries) + 1) if is_idempotent else 1
        use_httpx = open_url_live is _DEFAULT_OPEN_URL_LIVE
        last_err: BrokerError | None = None

        for attempt in range(max_attempts):
            try:
                proxies = _resolve_live_proxies(url)
                if use_httpx:
                    return _open_httpx(verb, url, req_headers, body, timeout, proxies, is_idempotent)
                req = urllib.request.Request(url, data=body, headers=req_headers, method=verb)
                return _open_urllib(req, timeout, proxies)
            except BrokerError as err:
                last_err = err
                code = int(getattr(err, "_http_status", 0) or 0)
                if is_idempotent and code in {429, 502, 503, 504} and attempt + 1 < max_attempts:
                    time.sleep(0.4 * (attempt + 1))
                    continue
                raise
            except urllib.error.HTTPError as err:
                snippet = ""
                try:
                    err_bytes = err.read(1024)
                    snippet = sanitize_text(err_bytes.decode("utf-8", errors="replace").strip()[:160])
                except Exception:  # noqa: BLE001
                    snippet = ""
                if err.code in {401, 403}:
                    cat = "auth"
                elif err.code == 429:
                    cat = "rate_limit"
                else:
                    cat = "rejected"
                detail = f" ({snippet})" if snippet else ""
                last_err = BrokerError(cat, f"{venue_label} HTTP {err.code}{detail}")
                if is_idempotent and err.code in {429, 502, 503, 504} and attempt + 1 < max_attempts:
                    time.sleep(0.4 * (attempt + 1))
                    continue
                raise last_err from None
            except urllib.error.URLError as err:
                safe_reason = sanitize_text(str(err.reason))
                last_err = BrokerError("network", f"{venue_label} 网络连接失败：{safe_reason}")
                if is_idempotent and attempt + 1 < max_attempts:
                    time.sleep(0.35 * (attempt + 1))
                    continue
                raise last_err from None
            except (TimeoutError, OSError) as err:
                last_err = BrokerError("network", f"{venue_label} 请求超时或网络中断：{type(err).__name__}")
                if is_idempotent and attempt + 1 < max_attempts:
                    time.sleep(0.35 * (attempt + 1))
                    continue
                raise last_err from None
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise BrokerError("other", f"{venue_label} 响应 JSON 解析失败") from None
            except Exception as err:  # noqa: BLE001
                # 捕获 httpx.TimeoutException / httpx.TransportError 等网络异常并脱敏归类为 network
                mod = type(err).__module__ or ""
                if mod.startswith(("httpx", "httpcore")):
                    last_err = BrokerError("network", f"{venue_label} 网络连接失败：{type(err).__name__}")
                    if is_idempotent and attempt + 1 < max_attempts:
                        time.sleep(0.35 * (attempt + 1))
                        continue
                    raise last_err from None
                raise

        if last_err is not None:
            raise last_err
        raise BrokerError("network", f"{venue_label} 请求失败")

    return _transport


@runtime_checkable
class MarketVenue(Protocol):
    """统一市场行情与现货/证券交易接口（美股 Schwab/IBKR + 加密现货 Binance/Bybit/OKX）。"""

    venue_id: str
    market_track: str
    capabilities: VenueCapabilities

    def quotes(self, symbols: Sequence[str]) -> dict[str, Quote]: ...

    def daily_bars(
        self,
        symbol: str,
        start: datetime | None = None,
        end: datetime | None = None,
        *,
        days: int = 400,
    ) -> list[Bar]: ...

    def minute_bars(
        self,
        symbol: str,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> list[Bar]: ...

    def account_snapshot(self, account_id: str | None = None) -> tuple[str, float, dict[str, Position]]: ...

    def open_orders(self, account_id: str | None = None, *, now: datetime | None = None) -> list[OpenOrder]: ...

    def place_limit(self, *args: Any, **kwargs: Any) -> str: ...

    def cancel(self, *args: Any, **kwargs: Any) -> None: ...

    def get_order_status(self, *args: Any, **kwargs: Any) -> tuple[str, float]: ...

    def test_connection(self) -> dict[str, Any]: ...
