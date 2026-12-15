"""零外部依赖纯 Python RFC 6455 TLS WebSocket 实时盘口与主动成交流（Binance / Bybit / OKX）。

提供亚秒级 (100ms-1s) 实时买一/卖一、标记价、点差 bps 与近 15 秒主动成交 CVD，
支撑 Alpha-X 快通道每秒级保本/硬止损盯市与清算插针捕捉（零额外第三方依赖）。
"""

from __future__ import annotations

import base64
import collections
import hashlib
import json
import os
import random
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass
from typing import Any, Deque, Sequence

from perp_alpha.vendor_prism.security.host_sentinel import HostSecuritySentinel

_WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def compute_reconnect_backoff(
    attempt: int,
    *,
    base_s: float = 1.0,
    max_s: float = 30.0,
    jitter_mode: str = "full",
    rng: random.Random | None = None,
) -> float:
    """计算带随机抖动的指数退避重连时长（防交易所闪断恢复时的惊群重连风暴）。"""
    base = max(0.05, float(base_s))
    cap = max(base, float(max_s))
    exp_delay = min(cap, base * (2.0 ** max(0, min(int(attempt), 10))))
    mode = str(jitter_mode or "full").strip().lower()
    r = rng if rng is not None else random
    if mode == "none":
        return round(exp_delay, 4)
    if mode == "equal":
        return round(exp_delay * 0.5 + r.uniform(0.0, exp_delay * 0.5), 4)
    # Default: AWS-style Full Jitter with a small floor to avoid zero-sleep hot loops
    floor = min(base * 0.25, exp_delay)
    return round(r.uniform(floor, exp_delay), 4)


@dataclass
class LiveMicroTick:
    """单标的实时微结构内存快照（由 WebSocket 逐笔事件驱动刷新）。"""

    symbol: str
    venue_id: str
    bid: float = 0.0
    ask: float = 0.0
    mid: float = 0.0
    last_price: float = 0.0
    mark_price: float = 0.0
    index_price: float = 0.0
    spread_bps: float = 0.0
    buy_vol_15s: float = 0.0
    sell_vol_15s: float = 0.0
    cvd_ratio_15s: float = 1.0
    trades_15s: int = 0
    last_update_ms: int = 0
    mark_update_ms: int = 0
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_ws_client_frame(payload: bytes | str, *, opcode: int = 0x1) -> bytes:
    """按 RFC 6455 构造客户端加掩码 WebSocket 帧（文本=0x1，Ping=0x9，Pong=0xA，Close=0x8）。"""
    raw = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    n = len(raw)
    mask_key = os.urandom(4)
    header = bytearray()
    header.append(0x80 | (opcode & 0x0F))
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(raw))
    return bytes(header) + masked


MAX_WS_FRAME_BYTES = 4_194_304


def _parse_ws_server_frame_ex(buf: bytearray, *, max_frame_bytes: int = MAX_WS_FRAME_BYTES) -> tuple[bool, int, bytes] | None:
    """从字节缓冲区增量解析一帧 RFC 6455 服务端帧，返回 (fin, opcode, payload)；超限抛 ConnectionError。"""
    if len(buf) < 2:
        return None
    b0, b1 = buf[0], buf[1]
    fin = bool(b0 & 0x80)
    rsv = (b0 >> 4) & 0x07
    if rsv != 0:
        raise ConnectionError(f"Unsupported WebSocket RSV bits: {rsv}")
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    idx = 2
    if length == 126:
        if len(buf) < 4:
            return None
        length = struct.unpack("!H", buf[2:4])[0]
        idx = 4
    elif length == 127:
        if len(buf) < 10:
            return None
        length = struct.unpack("!Q", buf[2:10])[0]
        idx = 10
    if length > max_frame_bytes:
        raise ConnectionError(f"WebSocket frame length {length} exceeds cap {max_frame_bytes}")
    mask_key = b""
    if masked:
        if len(buf) < idx + 4:
            return None
        mask_key = bytes(buf[idx : idx + 4])
        idx += 4
    if len(buf) < idx + length:
        return None
    payload = bytes(buf[idx : idx + length])
    del buf[: idx + length]
    if masked and mask_key:
        payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return fin, opcode, payload


def parse_ws_server_frame(buf: bytearray) -> tuple[int, bytes] | None:
    """从字节缓冲区增量解析一帧 RFC 6455 服务端帧；数据不足时返回 None。"""
    res = _parse_ws_server_frame_ex(buf)
    if res is None:
        return None
    _, opcode, payload = res
    return opcode, payload


def _to_f(val: Any, default: float = 0.0) -> float:
    import math

    try:
        v = float(val)
        return v if math.isfinite(v) else default
    except (TypeError, ValueError):
        return default


def _norm_okx_inst_to_sym(inst_id: str) -> str:
    parts = str(inst_id or "").upper().split("-")
    if len(parts) >= 2:
        return f"{parts[0]}{parts[1]}"
    return str(inst_id or "").upper()


def is_tick_fresh(
    tick: dict[str, Any] | LiveMicroTick | None,
    *,
    max_age_ms: int = 15_000,
    now_ms: int | None = None,
) -> bool:
    """校验实时微结构快照是否在有效新鲜窗口内（默认 <= 15s），防止断流僵尸价污染特征。"""
    if tick is None:
        return False
    ts_now = int(now_ms if now_ms is not None else time.time() * 1000)
    upd = int(tick.last_update_ms if isinstance(tick, LiveMicroTick) else _to_f(tick.get("last_update_ms"), 0))
    mp = float(tick.mark_price if isinstance(tick, LiveMicroTick) else _to_f(tick.get("mark_price"), 0.0))
    if upd <= 0 or mp <= 0.0:
        return False
    age = ts_now - upd
    return -5_000 <= age <= max(1_000, int(max_age_ms))


def _calibrated_latency_ms(
    ts_now: int,
    ev_ms: int,
    clock_state: dict[str, float] | None,
) -> float:
    """剥离本机系统时钟与交易所 NTP 的固定秒级偏差，还原真实毫秒级网络传输延迟。"""
    if ev_ms <= 0:
        return 0.0
    raw_diff = float(ts_now - ev_ms)
    if clock_state is None:
        return round(max(0.0, min(5000.0, raw_diff)), 1)
    if abs(raw_diff) > 600_000.0:
        return round(max(5.0, min(5000.0, float(clock_state.get("rtt_ms", 60.0)) * 0.5)), 1)
    min_diff = clock_state.get("min_diff_ms")
    if min_diff is None or raw_diff < min_diff:
        min_diff = raw_diff
    else:
        min_diff = min_diff * 0.999 + raw_diff * 0.001
    clock_state["min_diff_ms"] = min_diff
    one_way_base = max(5.0, min(500.0, float(clock_state.get("rtt_ms", 60.0)) * 0.5))
    jitter = max(0.0, raw_diff - min_diff)
    return round(min(5000.0, one_way_base + jitter), 1)


def ingest_exchange_message(
    venue_id: str,
    msg: dict[str, Any],
    ticks: dict[str, LiveMicroTick],
    trade_windows: dict[str, Deque[tuple[int, bool, float]]],
    *,
    now_ms: int | None = None,
    clock_state: dict[str, float] | None = None,
) -> str | None:
    """纯函数解析 Binance / Bybit / OKX 逐笔 WebSocket JSON 并更新内存盘口与 15 秒 CVD。"""
    vid = str(venue_id or "binance").lower()
    ts_now = int(now_ms if now_ms is not None else time.time() * 1000)

    def _get_tick(sym: str) -> LiveMicroTick:
        s = str(sym or "").upper()
        if s not in ticks:
            ticks[s] = LiveMicroTick(symbol=s, venue_id=vid)
        return ticks[s]

    def _record_trade(sym: str, is_buy: bool, notional: float, ev_ms: int) -> None:
        s = str(sym or "").upper()
        q = trade_windows.setdefault(s, collections.deque(maxlen=400))
        q.append((ev_ms or ts_now, is_buy, max(0.0, notional)))
        cutoff = ts_now - 15_000
        while q and q[0][0] < cutoff:
            q.popleft()
        buy_v = sum(v for _, b, v in q if b)
        sell_v = sum(v for _, b, v in q if not b)
        t = _get_tick(s)
        t.buy_vol_15s = round(buy_v, 2)
        t.sell_vol_15s = round(sell_v, 2)
        t.trades_15s = len(q)
        t.cvd_ratio_15s = round((buy_v + 1.0) / (sell_v + 1.0), 3) if (buy_v + sell_v) > 0 else 1.0
        t.last_update_ms = ts_now
        if ev_ms > 0:
            t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)

    if vid == "binance":
        data = msg.get("data") if isinstance(msg.get("data"), dict) else msg
        ev = str(data.get("e") or "")
        sym = str(data.get("s") or "").upper()
        if not sym:
            return None
        ev_ms = int(_to_f(data.get("E"), ts_now))
        if ev == "bookTicker" or ("b" in data and "a" in data and not ev):
            bid = _to_f(data.get("b"), 0.0)
            ask = _to_f(data.get("a"), 0.0)
            if bid > 0 and ask > 0:
                t = _get_tick(sym)
                t.bid = bid
                t.ask = ask
                t.mid = round((bid + ask) * 0.5, 6)
                t.spread_bps = round((ask - bid) / t.mid * 10_000.0, 2) if t.mid > 0 else 0.0
                if t.mark_price <= 0:
                    t.mark_price = t.mid
                t.last_update_ms = ts_now
                t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
                return sym
        elif ev == "markPriceUpdate":
            mp = _to_f(data.get("p"), 0.0)
            ip = _to_f(data.get("i"), 0.0)
            if mp > 0:
                t = _get_tick(sym)
                t.mark_price = mp
                t.mark_update_ms = ts_now
                if ip > 0:
                    t.index_price = ip
                if t.mid <= 0:
                    t.mid = mp
                t.last_update_ms = ts_now
                t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
                return sym
        elif ev == "depthUpdate":
            bids = data.get("b") or []
            asks = data.get("a") or []
            bid = _to_f(bids[0][0], 0.0) if (bids and isinstance(bids[0], (list, tuple)) and bids[0]) else 0.0
            ask = _to_f(asks[0][0], 0.0) if (asks and isinstance(asks[0], (list, tuple)) and asks[0]) else 0.0
            if bid > 0 and ask > 0:
                t = _get_tick(sym)
                t.bid = bid
                t.ask = ask
                t.mid = round((bid + ask) * 0.5, 6)
                t.spread_bps = round((ask - bid) / t.mid * 10_000.0, 2) if t.mid > 0 else 0.0
                if t.mark_price <= 0 or (ts_now - t.mark_update_ms) > 2500:
                    t.mark_price = t.mid
                t.last_update_ms = ts_now
                t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
                return sym
        elif ev == "24hrMiniTicker":
            lp = _to_f(data.get("c"), 0.0)
            if lp > 0:
                t = _get_tick(sym)
                t.last_price = lp
                if t.mid <= 0:
                    t.mid = lp
                if t.mark_price <= 0:
                    t.mark_price = lp
                t.last_update_ms = ts_now
                t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
                return sym
        elif ev == "aggTrade":
            px = _to_f(data.get("p"), 0.0)
            qty = _to_f(data.get("q"), 0.0)
            is_buyer_maker = bool(data.get("m"))
            if px > 0 and qty > 0:
                t = _get_tick(sym)
                t.last_price = px
                _record_trade(sym, not is_buyer_maker, px * qty, ev_ms)
                return sym
        return None

    if vid == "bybit":
        topic = str(msg.get("topic") or "")
        ev_ms = int(_to_f(msg.get("ts"), ts_now))
        data = msg.get("data")
        if topic.startswith("tickers.") and isinstance(data, dict):
            sym = str(data.get("symbol") or topic.split(".")[-1]).upper()
            t = _get_tick(sym)
            bid = _to_f(data.get("bid1Price"), t.bid)
            ask = _to_f(data.get("ask1Price"), t.ask)
            mp = _to_f(data.get("markPrice"), t.mark_price)
            lp = _to_f(data.get("lastPrice"), t.mid)
            if bid > 0:
                t.bid = bid
            if ask > 0:
                t.ask = ask
            if t.bid > 0 and t.ask > 0:
                t.mid = round((t.bid + t.ask) * 0.5, 6)
                t.spread_bps = round((t.ask - t.bid) / t.mid * 10_000.0, 2)
            elif lp > 0:
                t.mid = lp
            if mp > 0:
                t.mark_price = mp
            elif t.mid > 0 and t.mark_price <= 0:
                t.mark_price = t.mid
            t.last_update_ms = ts_now
            t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
            return sym
        if topic.startswith("publicTrade.") and isinstance(data, list):
            last_sym = None
            for tr in data:
                if not isinstance(tr, dict):
                    continue
                sym = str(tr.get("s") or topic.split(".")[-1]).upper()
                px = _to_f(tr.get("p"), 0.0)
                qty = _to_f(tr.get("v"), 0.0)
                side = str(tr.get("S") or "").lower()
                if px > 0 and qty > 0:
                    _record_trade(sym, side == "buy", px * qty, int(_to_f(tr.get("T"), ev_ms)))
                    last_sym = sym
            return last_sym
        return None

    if vid == "okx":
        arg = msg.get("arg") if isinstance(msg.get("arg"), dict) else {}
        ch = str(arg.get("channel") or "")
        rows = msg.get("data") if isinstance(msg.get("data"), list) else []
        last_sym = None
        for row in rows:
            if not isinstance(row, dict):
                continue
            sym = _norm_okx_inst_to_sym(str(row.get("instId") or arg.get("instId") or ""))
            if not sym:
                continue
            ev_ms = int(_to_f(row.get("ts"), ts_now))
            if ch == "mark-price":
                mp = _to_f(row.get("markPx"), 0.0)
                if mp > 0:
                    t = _get_tick(sym)
                    t.mark_price = mp
                    if t.mid <= 0:
                        t.mid = mp
                    t.last_update_ms = ts_now
                    t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
                    last_sym = sym
            elif ch == "tickers":
                t = _get_tick(sym)
                bid = _to_f(row.get("bidPx"), t.bid)
                ask = _to_f(row.get("askPx"), t.ask)
                lp = _to_f(row.get("last"), t.mid)
                if bid > 0:
                    t.bid = bid
                if ask > 0:
                    t.ask = ask
                if t.bid > 0 and t.ask > 0:
                    t.mid = round((t.bid + t.ask) * 0.5, 6)
                    t.spread_bps = round((t.ask - t.bid) / t.mid * 10_000.0, 2)
                elif lp > 0:
                    t.mid = lp
                if t.mark_price <= 0 and lp > 0:
                    t.mark_price = lp
                t.last_update_ms = ts_now
                t.latency_ms = _calibrated_latency_ms(ts_now, ev_ms, clock_state)
                last_sym = sym
            elif ch == "trades":
                px = _to_f(row.get("px"), 0.0)
                sz = _to_f(row.get("sz"), 0.0)
                side = str(row.get("side") or "").lower()
                if px > 0 and sz > 0:
                    _record_trade(sym, side == "buy", px * sz, ev_ms)
                    last_sym = sym
        return last_sym

    return None


MAX_WS_SUB_SYMBOLS = 48


def open_tls_socket(host: str, port: int, timeout: float = 8.0) -> ssl.SSLSocket:
    """建立直连或自动穿透 Windows/环境变量 HTTP 代理 (HTTP CONNECT) 的 TLS 套接字。"""
    proxy_url = ""
    route = None
    try:
        from perp_alpha.vendor_prism.net.proxy_router import resolve_proxy_route

        route = resolve_proxy_route(f"https://{host}:{port}")
    except Exception:  # noqa: BLE001
        route = None
    if route is not None and route.mode == "direct":
        proxy_url = ""
    elif route is not None and route.mode == "proxy" and route.proxy_url:
        proxy_url = route.proxy_url
    else:
        try:
            from perp_alpha.vendor_prism.runtime_config import load_runtime_config

            proxy_url = str(load_runtime_config().http_proxy_url or "").strip()
        except Exception:  # noqa: BLE001
            proxy_url = ""
        if not proxy_url:
            import urllib.request
            from perp_alpha.vendor_prism.venues.base import _DEFAULT_GETPROXIES, _filter_dead_local_proxies

            cur_fn = urllib.request.getproxies
            if cur_fn is _DEFAULT_GETPROXIES and os.name == "nt" and hasattr(urllib.request, "getproxies_registry"):
                raw_reg = urllib.request.getproxies_registry()
                proxies = raw_reg if (isinstance(raw_reg, dict) and any(raw_reg.get(k) for k in ("http", "https"))) else urllib.request.getproxies_environment()
                proxies = _filter_dead_local_proxies(proxies) if isinstance(proxies, dict) else {}
            else:
                proxies = cur_fn()
            proxy_url = str((proxies or {}).get("https") or (proxies or {}).get("http") or "").strip()
        elif proxy_url:
            from perp_alpha.vendor_prism.venues.base import _is_local_proxy_reachable

            if not _is_local_proxy_reachable(proxy_url):
                proxy_url = ""

    raw_sock: socket.socket
    if proxy_url and proxy_url.lower().startswith(("http://", "https://")):
        pp = urllib.parse.urlparse(proxy_url)
        p_host = pp.hostname or "127.0.0.1"
        p_port = pp.port or 8080
        raw_sock = None
        try:
            raw_sock = socket.create_connection((p_host, p_port), timeout=min(3.0, timeout))
            connect_req = (
                f"CONNECT {host}:{port} HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Proxy-Connection: Keep-Alive\r\n\r\n"
            )
            raw_sock.sendall(connect_req.encode("ascii"))
            p_resp = b""
            while b"\r\n\r\n" not in p_resp and len(p_resp) < 4096:
                ch = raw_sock.recv(1024)
                if not ch:
                    raise ConnectionError("Proxy CONNECT EOF")
                p_resp += ch
            first_line = p_resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            if " 200 " not in first_line and not first_line.endswith(" 200"):
                raise ConnectionError(f"Proxy CONNECT rejected: {first_line}")
        except (ConnectionError, TimeoutError, OSError):
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            # 本地代理已关闭、拒绝或超时时自动无缝回退直连
            raw_sock = socket.create_connection((host, port), timeout=timeout)
        except BaseException:
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            raise
    else:
        raw_sock = socket.create_connection((host, port), timeout=timeout)

    try:
        ctx = HostSecuritySentinel.create_hardened_ssl_context(verify_cert=True)
        sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        sock.settimeout(3.0)
        return sock
    except BaseException:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise


class CryptoRealtimeFeed:
    """独立心跳线程 + 抖动指数退避的零依赖 TLS WebSocket 实时行情流（热增量订阅、Dead-Peer 强拆、线程安全快照）。"""

    def __init__(
        self,
        venue_id: str,
        symbols: Sequence[str],
        *,
        ping_interval_s: float | None = None,
        pong_timeout_s: float | None = None,
        backoff_base_s: float | None = None,
        backoff_max_s: float | None = None,
        jitter_mode: str | None = None,
        stable_reset_s: float | None = None,
    ) -> None:
        self.venue_id = str(venue_id or "binance").strip().lower()
        self.symbols = tuple(dict.fromkeys(str(s).strip().upper() for s in symbols if str(s).strip()))[:MAX_WS_SUB_SYMBOLS]
        net_defaults = {
            "ws_ping_interval_s": 15.0,
            "ws_pong_timeout_s": 10.0,
            "ws_backoff_base_s": 1.0,
            "ws_backoff_max_s": 30.0,
            "ws_jitter_mode": "full",
            "ws_stable_reset_s": 30.0,
        }
        try:
            from perp_alpha.vendor_prism.runtime_config import load_runtime_config, resolve_param_group

            net_defaults.update(resolve_param_group(load_runtime_config(), "network"))
        except Exception:  # noqa: BLE001
            pass
        self.ping_interval_s = max(0.05, float(ping_interval_s if ping_interval_s is not None else net_defaults["ws_ping_interval_s"]))
        self.pong_timeout_s = max(0.05, float(pong_timeout_s if pong_timeout_s is not None else net_defaults["ws_pong_timeout_s"]))
        self.backoff_base_s = max(0.05, float(backoff_base_s if backoff_base_s is not None else net_defaults["ws_backoff_base_s"]))
        self.backoff_max_s = max(self.backoff_base_s, float(backoff_max_s if backoff_max_s is not None else net_defaults["ws_backoff_max_s"]))
        self.jitter_mode = str(jitter_mode if jitter_mode is not None else net_defaults["ws_jitter_mode"]).strip().lower()
        self.stable_reset_s = max(0.1, float(stable_reset_s if stable_reset_s is not None else net_defaults["ws_stable_reset_s"]))

        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._ticks: dict[str, LiveMicroTick] = {}
        self._trade_windows: dict[str, Deque[tuple[int, bool, float]]] = {}
        self._pending_sub_symbols: list[str] = []
        self._sub_req_id = 1
        self._stop_ev = threading.Event()
        self._lifecycle_lock = threading.Lock()
        self._active_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._hb_thread: threading.Thread | None = None
        self._connected = False
        self._messages_count = 0
        self._reconnect_count = 0
        self._dead_peer_cuts = 0
        self._last_error = ""
        self._connected_at = 0.0
        self._clock_state: dict[str, float] = {"rtt_ms": 60.0}
        self._rtt_samples: Deque[float] = collections.deque(maxlen=64)
        self._last_ping_perf: float = 0.0
        self._ping_sent_mono: float = 0.0
        self._last_pong_mono: float = 0.0
        self._endpoint_idx = 0

    def subscribe_symbols(self, extra_symbols: Sequence[str]) -> list[str]:
        """在不中断现有长连接的前提下，热增量追加待订阅合约标的（受 MAX_WS_SUB_SYMBOLS 保护）。"""
        added: list[str] = []
        with self._lock:
            existing = set(self.symbols)
            cur_list = list(self.symbols)
            for raw in extra_symbols:
                sym = str(raw or "").strip().upper()
                if not sym or sym in existing:
                    continue
                if len(cur_list) >= MAX_WS_SUB_SYMBOLS:
                    break
                cur_list.append(sym)
                existing.add(sym)
                added.append(sym)
                if sym not in self._pending_sub_symbols:
                    self._pending_sub_symbols.append(sym)
            if added:
                self.symbols = tuple(cur_list)
        return added

    def start(self) -> None:
        while True:
            old_thread: threading.Thread | None = None
            with self._lifecycle_lock:
                cur = self._thread
                if cur is not None and cur.is_alive():
                    if not self._stop_ev.is_set():
                        return
                    old_thread = cur
                else:
                    self._stop_ev.clear()
                    self._thread = threading.Thread(
                        target=self._run_loop,
                        name=f"prism-ws-{self.venue_id}",
                        daemon=True,
                    )
                    self._thread.start()
                    return
            # 若旧线程正处于 stop() 收尾中，等待其退出后再重新拉起，杜绝 stop->start 竞态永久断连
            if old_thread is not None and old_thread is not threading.current_thread():
                old_thread.join(timeout=3.0)
                if old_thread.is_alive():
                    with self._lifecycle_lock:
                        self._stop_ev.clear()
                        self._thread = threading.Thread(
                            target=self._run_loop,
                            name=f"prism-ws-{self.venue_id}",
                            daemon=True,
                        )
                        self._thread.start()
                        return

    def stop(self, *, wait: bool = True, timeout: float = 3.0) -> None:
        sock_to_close: socket.socket | None = None
        old_thread: threading.Thread | None = None
        with self._lifecycle_lock:
            self._stop_ev.set()
            self._connected = False
            sock_to_close = self._active_sock
            self._active_sock = None
            old_thread = self._thread
        if sock_to_close is not None:
            try:
                sock_to_close.close()
            except OSError:
                pass
        if wait and old_thread is not None and old_thread.is_alive() and old_thread is not threading.current_thread():
            old_thread.join(timeout=max(0.1, float(timeout)))

    def snapshot(self, symbol: str) -> LiveMicroTick | None:
        with self._lock:
            t = self._ticks.get(str(symbol or "").upper())
            return LiveMicroTick(**asdict(t)) if t is not None else None

    def all_snapshots(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: v.to_dict() for k, v in self._ticks.items()}

    def status(self) -> dict[str, Any]:
        with self._lock:
            now_ms = int(time.time() * 1000)
            lats = [t.latency_ms for t in self._ticks.values() if t.last_update_ms > 0 and (now_ms - t.last_update_ms) < 30_000]
            avg_lat = round(sum(lats) / len(lats), 1) if lats else None
            fresh_syms = sum(1 for t in self._ticks.values() if t.last_update_ms > 0 and (now_ms - t.last_update_ms) < 15_000)
            rtts = sorted(self._rtt_samples)
            p50 = round(rtts[len(rtts) // 2], 1) if rtts else None
            p95 = round(rtts[min(len(rtts) - 1, int(len(rtts) * 0.95))], 1) if rtts else None
            pong_age = round(max(0.0, time.monotonic() - self._last_pong_mono), 2) if self._last_pong_mono > 0 else None
            hb_alive = bool(self._hb_thread is not None and self._hb_thread.is_alive())
            return {
                "venue": self.venue_id,
                "connected": bool(self._connected),
                "symbols_subscribed": list(self.symbols),
                "fresh_symbols": fresh_syms,
                "messages_received": self._messages_count,
                "avg_latency_ms": avg_lat,
                "ping_rtt_ms": round(float(self._clock_state.get("rtt_ms", 0.0)), 1) if self._connected else None,
                "ping_rtt_p50_ms": p50,
                "ping_rtt_p95_ms": p95,
                "reconnect_count": self._reconnect_count,
                "dead_peer_cuts": self._dead_peer_cuts,
                "last_pong_age_s": pong_age,
                "heartbeat_alive": hb_alive,
                "jitter_mode": self.jitter_mode,
                "last_error": self._last_error,
            }

    def _safe_send(self, sock: socket.socket, frame: bytes) -> None:
        with self._send_lock:
            sock.sendall(frame)

    def _record_pong(self) -> None:
        now_m = time.monotonic()
        with self._lock:
            self._last_pong_mono = now_m
            if self._last_ping_perf > 0:
                rtt = max(0.5, min(2000.0, (time.perf_counter() - self._last_ping_perf) * 1000.0))
                self._clock_state["rtt_ms"] = rtt
                self._rtt_samples.append(rtt)
                self._last_ping_perf = 0.0

    def _build_ping_frame(self) -> bytes:
        if self.venue_id == "bybit":
            return build_ws_client_frame('{"op":"ping"}')
        if self.venue_id == "okx":
            return build_ws_client_frame("ping")
        return build_ws_client_frame(b"", opcode=0x9)

    def _heartbeat_loop(self, sock: socket.socket, conn_stop: threading.Event) -> None:
        """独立 Ping 心跳守卫线程：周期发 Ping 并在 Pong 超时时强拆半开僵尸 TCP 连接。"""
        check_step = min(0.5, max(0.05, self.pong_timeout_s / 4.0))
        while not conn_stop.is_set() and not self._stop_ev.is_set():
            if conn_stop.wait(self.ping_interval_s):
                return
            if self._stop_ev.is_set():
                return
            sent_mono = time.monotonic()
            with self._lock:
                self._last_ping_perf = time.perf_counter()
                self._ping_sent_mono = sent_mono
            try:
                self._safe_send(sock, self._build_ping_frame())
            except OSError:
                return
            deadline = sent_mono + self.pong_timeout_s
            while not conn_stop.is_set() and not self._stop_ev.is_set():
                with self._lock:
                    if self._last_pong_mono >= sent_mono:
                        break
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    # Dead-Peer Detected: 主动 shutdown + close 强制唤醒阻塞在 recv() 的主读线程
                    with self._lock:
                        self._dead_peer_cuts += 1
                        self._last_error = f"Heartbeat pong timeout ({self.pong_timeout_s:.1f}s)"
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        sock.close()
                    except OSError:
                        pass
                    return
                if conn_stop.wait(min(check_step, rem)):
                    return

    def _build_sub_messages(self, symbols: Sequence[str]) -> list[dict[str, Any]]:
        """构造分批 SUBSCRIBE 协议帧（遵守交易所单帧参数长度与限频约束）。"""
        syms = [str(s).strip().upper() for s in symbols if str(s).strip()]
        if not syms:
            return []
        msgs: list[dict[str, Any]] = []
        if self.venue_id == "binance":
            streams: list[str] = []
            for s in syms:
                sl = s.lower()
                streams.extend([f"{sl}@markPrice@1s", f"{sl}@depth5@500ms", f"{sl}@miniTicker"])
            for i in range(0, len(streams), 24):
                self._sub_req_id += 1
                msgs.append({"method": "SUBSCRIBE", "params": streams[i : i + 24], "id": self._sub_req_id})
            return msgs
        if self.venue_id == "bybit":
            args: list[str] = []
            for s in syms:
                args.extend([f"tickers.{s}", f"publicTrade.{s}"])
            for i in range(0, len(args), 20):
                msgs.append({"op": "subscribe", "args": args[i : i + 20]})
            return msgs
        if self.venue_id == "okx":
            args_okx: list[dict[str, str]] = []
            for s in syms:
                inst = f"{s[:-4]}-USDT-SWAP" if s.endswith("USDT") else f"{s}-USDT-SWAP"
                args_okx.append({"channel": "mark-price", "instId": inst})
                args_okx.append({"channel": "tickers", "instId": inst})
                args_okx.append({"channel": "trades", "instId": inst})
            for i in range(0, len(args_okx), 24):
                msgs.append({"op": "subscribe", "args": args_okx[i : i + 24]})
            return msgs
        return []

    def _endpoint_candidates(self) -> tuple[list[str], list[dict[str, Any]]]:
        with self._lock:
            cur_syms = list(self.symbols)
        if self.venue_id == "binance":
            # URL 仅挂前 8 个核心标的防超长，其余通过标准 SUBSCRIBE 帧分批热订阅
            head_syms = cur_syms[:8]
            tail_syms = cur_syms[8:]
            streams: list[str] = []
            for s in head_syms:
                sl = s.lower()
                streams.extend([f"{sl}@markPrice@1s", f"{sl}@depth5@500ms", f"{sl}@miniTicker"])
            q = "/".join(streams)
            url = f"wss://fstream.binance.com/stream?streams={q}" if q else "wss://fstream.binance.com/stream"
            return [url], self._build_sub_messages(tail_syms)
        if self.venue_id == "bybit":
            return [
                "wss://stream.bybit.com/v5/public/linear",
                "wss://stream.bytick.com/v5/public/linear",
            ], self._build_sub_messages(cur_syms)
        if self.venue_id == "okx":
            return [
                "wss://ws.okx.com:8443/ws/v5/public",
                "wss://wsmy.okx.com:8443/ws/v5/public",
            ], self._build_sub_messages(cur_syms)
        raise ValueError(f"Unsupported WS venue: {self.venue_id}")

    def _endpoint_and_sub(self) -> tuple[str, list[dict[str, Any]]]:
        urls, subs = self._endpoint_candidates()
        idx = self._endpoint_idx % len(urls)
        return urls[idx], subs

    def _open_tls_socket(self, host: str, port: int, timeout: float = 8.0) -> ssl.SSLSocket:
        """兼容旧调用：委托给模块级 open_tls_socket。"""
        return open_tls_socket(host, port, timeout=timeout)

    def _connect_and_stream_once(self) -> None:
        url, sub_msgs = self._endpoint_and_sub()
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        sock = self._open_tls_socket(host, port, timeout=8.0)
        with self._lifecycle_lock:
            if self._stop_ev.is_set():
                try:
                    sock.close()
                except OSError:
                    pass
                return
            self._active_sock = sock
        try:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "User-Agent: PrismQuant/0.11.0\r\n\r\n"
            )
            t_hs0 = time.perf_counter()
            sock.sendall(req.encode("ascii"))
            resp = b""
            while b"\r\n\r\n" not in resp and len(resp) < 8192:
                chunk = sock.recv(2048)
                if not chunk:
                    raise ConnectionError("WebSocket handshake EOF")
                resp += chunk
            hs_rtt_ms = max(4.0, min(1000.0, (time.perf_counter() - t_hs0) * 1000.0))
            hdr_end = resp.index(b"\r\n\r\n") + 4
            hdr_text = resp[:hdr_end].decode("latin-1", errors="replace")
            if "101" not in hdr_text.splitlines()[0]:
                raise ConnectionError(f"WebSocket upgrade rejected: {hdr_text.splitlines()[0]}")
            exp_acc = base64.b64encode(hashlib.sha1((key + _WS_MAGIC).encode("ascii")).digest()).decode("ascii")
            if exp_acc not in hdr_text:
                raise ConnectionError("WebSocket Sec-WebSocket-Accept mismatch")

            for sub in sub_msgs:
                self._safe_send(sock, build_ws_client_frame(json.dumps(sub, separators=(",", ":"))))

            now_mono = time.monotonic()
            with self._lock:
                self._clock_state = {"rtt_ms": hs_rtt_ms}
                self._rtt_samples.append(hs_rtt_ms)
                self._pending_sub_symbols.clear()
                self._last_ping_perf = 0.0
                self._ping_sent_mono = 0.0
                self._last_pong_mono = now_mono
            self._connected = True
            self._last_error = ""
            self._connected_at = time.time()
            buf = bytearray(resp[hdr_end:])
            frag_buf = bytearray()
            frag_opcode = 0

            # 启动独立 Ping 心跳守卫线程（与主读循环完全解耦）
            conn_stop = threading.Event()
            hb_thread = threading.Thread(
                target=self._heartbeat_loop,
                args=(sock, conn_stop),
                name=f"prism-ws-hb-{self.venue_id}",
                daemon=True,
            )
            self._hb_thread = hb_thread
            hb_thread.start()

            try:
                while not self._stop_ev.is_set():
                    # 零断线热增量订阅：切观察池时不断开健康长连接，直接在线下发 SUBSCRIBE 帧
                    pending_batch: list[str] = []
                    with self._lock:
                        if self._pending_sub_symbols:
                            pending_batch = list(self._pending_sub_symbols)
                            self._pending_sub_symbols.clear()
                    if pending_batch:
                        for sub_msg in self._build_sub_messages(pending_batch):
                            self._safe_send(sock, build_ws_client_frame(json.dumps(sub_msg, separators=(",", ":"))))

                    while True:
                        frame = _parse_ws_server_frame_ex(buf)
                        if frame is None:
                            break
                        fin, opcode, payload = frame
                        if opcode == 0x8:  # Close
                            return
                        if opcode == 0x9:  # Ping -> Pong
                            self._safe_send(sock, build_ws_client_frame(payload, opcode=0xA))
                            continue
                        if opcode == 0xA:  # Pong
                            self._record_pong()
                            continue
                        # RFC 6455 分片帧重组支持 (FIN=0 + Continuation 0x0)
                        if opcode in (0x1, 0x2) and not fin:
                            frag_opcode = opcode
                            frag_buf.clear()
                            frag_buf.extend(payload)
                            continue
                        if opcode == 0x0:
                            if frag_opcode == 0:
                                continue
                            if len(frag_buf) + len(payload) > MAX_WS_FRAME_BYTES * 2:
                                raise ConnectionError("Fragmented WebSocket message exceeds buffer cap")
                            frag_buf.extend(payload)
                            if not fin:
                                continue
                            opcode = frag_opcode
                            payload = bytes(frag_buf)
                            frag_buf.clear()
                            frag_opcode = 0
                        if opcode == 0x1:  # Text
                            txt = payload.decode("utf-8", errors="ignore").strip()
                            if txt == "pong":
                                self._record_pong()
                                continue
                            if txt == "ping":
                                self._safe_send(sock, build_ws_client_frame("pong"))
                                continue
                            try:
                                obj = json.loads(txt)
                            except json.JSONDecodeError:
                                continue
                            if isinstance(obj, dict):
                                if str(obj.get("op") or obj.get("ret_msg") or "").lower() == "pong":
                                    self._record_pong()
                                    continue
                                with self._lock:
                                    ingest_exchange_message(
                                        self.venue_id,
                                        obj,
                                        self._ticks,
                                        self._trade_windows,
                                        clock_state=self._clock_state,
                                    )
                                    self._messages_count += 1

                    try:
                        chunk = sock.recv(16384)
                        if not chunk:
                            return
                        buf.extend(chunk)
                    except socket.timeout:
                        continue
            finally:
                conn_stop.set()
                if hb_thread.is_alive() and hb_thread is not threading.current_thread():
                    hb_thread.join(timeout=1.0)
                if self._hb_thread is hb_thread:
                    self._hb_thread = None
        finally:
            self._connected = False
            with self._lifecycle_lock:
                if self._active_sock is sock:
                    self._active_sock = None
            try:
                sock.close()
            except OSError:
                pass

    def _poll_omni_http_once(self) -> None:
        """为 Bitget / Gate.io / KuCoin / Hyperliquid 提供免密钥秒级公共行情流（复用统一 OmniExchangeAdapter）。"""
        from perp_alpha.vendor_prism.venues.perps.registry import get_omni_adapter

        adapter = get_omni_adapter(self.venue_id, timeout=6.0)
        t0 = time.monotonic()
        prem = adapter.premium_index()
        lat_ms = round((time.monotonic() - t0) * 1000.0, 1)
        now_ms = int(time.time() * 1000)
        with self._lock:
            target_syms = set(self._symbols)
            updated = 0
            for sym, row in (prem or {}).items():
                if target_syms and sym not in target_syms:
                    continue
                mark = float(row.get("mark_price") or 0.0)
                idx = float(row.get("index_price") or mark)
                if mark <= 0.0:
                    continue
                snap = self._ticks.get(sym)
                if snap is None:
                    snap = LiveMicroTick(venue_id=self.venue_id, symbol=sym)
                    self._ticks[sym] = snap
                snap.bid = mark
                snap.ask = mark
                snap.mid = mark
                snap.last_price = mark
                snap.mark_price = mark
                snap.index_price = idx
                snap.spread_bps = 0.0
                snap.last_update_ms = now_ms
                snap.mark_update_ms = now_ms
                snap.latency_ms = lat_ms
                updated += 1
            if updated > 0:
                self._connected = True
                self._last_error = ""
                self._messages_count += updated
                self._endpoint_url = f"http-poll://{self.venue_id}"

    def _run_loop(self) -> None:
        if self.venue_id not in {"binance", "bybit", "okx"}:
            while not self._stop_ev.is_set():
                try:
                    self._poll_omni_http_once()
                except Exception as err:  # noqa: BLE001
                    self._connected = False
                    self._last_error = f"{type(err).__name__}: {err}"
                if self._stop_ev.wait(1.5):
                    break
            return
        attempt = 0
        while not self._stop_ev.is_set():
            t_start = time.monotonic()
            try:
                self._connect_and_stream_once()
            except Exception as err:  # noqa: BLE001
                self._connected = False
                self._last_error = f"{type(err).__name__}: {err}"
                self._endpoint_idx += 1
            if self._stop_ev.is_set():
                break
            alive_dur = time.monotonic() - t_start
            if alive_dur >= self.stable_reset_s:
                attempt = 0
            delay = compute_reconnect_backoff(
                attempt,
                base_s=self.backoff_base_s,
                max_s=self.backoff_max_s,
                jitter_mode=self.jitter_mode,
            )
            with self._lock:
                self._reconnect_count += 1
            attempt += 1
            if self._stop_ev.wait(delay):
                break


_FEED_LOCK = threading.Lock()
_FEEDS: dict[str, CryptoRealtimeFeed] = {}


def get_realtime_feed(venue_id: str, symbols: Sequence[str] | None = None, *, auto_start: bool = True) -> CryptoRealtimeFeed | None:
    """获取并按需启动指定加密交易所（含 Bitget / Gate.io / KuCoin / Hyperliquid）的常驻实时流单例。"""
    from perp_alpha.vendor_prism.runtime_config import MICRO_CHALLENGE_UNIVERSE, is_crypto_venue

    vid = str(venue_id or "").strip().lower()
    if not is_crypto_venue(vid):
        return None

    syms = tuple(dict.fromkeys(str(s).strip().upper() for s in (symbols or MICRO_CHALLENGE_UNIVERSE) if str(s).strip()))
    with _FEED_LOCK:
        feed = _FEEDS.get(vid)
        if feed is not None:
            if symbols is not None:
                # 严禁暴力 stop() 掐断健康长连接！改用零断线热增量订阅
                feed.subscribe_symbols(syms)
        else:
            feed = CryptoRealtimeFeed(vid, syms)
            _FEEDS[vid] = feed
        if auto_start:
            feed.start()
        return feed
