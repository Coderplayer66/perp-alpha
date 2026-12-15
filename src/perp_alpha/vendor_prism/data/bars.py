"""1 分钟 K 线数据结构、已收盘严格过滤、内存滚动窗口与历史 CSV 读取。"""

from __future__ import annotations

import csv
import math
from collections import deque
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from perp_alpha.vendor_prism.calendar import ET, is_regular_session
from perp_alpha.vendor_prism.io_utils import ensure_utc
from perp_alpha.vendor_prism.paths import ROOT

DEFAULT_MAX_HISTORY_DATE = date(2024, 12, 31)


@dataclass(frozen=True)
class Bar:
    """单根 1 分钟 K 线（时间戳为该分钟起点，UTC）。"""

    symbol: str
    timestamp: datetime
    open: float
    high: float
    low: float
    close: float
    volume: float


def minute_start_utc(moment: datetime) -> datetime:
    """将任意时间向下取整到所在分钟起点（UTC）。"""
    utc = ensure_utc(moment)
    return utc.replace(second=0, microsecond=0)


def filter_closed_bars(bars: Iterable[Bar], now: datetime) -> list[Bar]:
    """严格剔除未收盘 K 线：仅保留 timestamp < 当前分钟起点 的已收盘柱。"""
    cutoff = minute_start_utc(now)
    closed = [
        bar for bar in bars
        if ensure_utc(bar.timestamp) < cutoff
    ]
    closed.sort(key=lambda b: ensure_utc(b.timestamp))
    return closed


def filter_closed_daily_bars(bars: Iterable[Bar], now: datetime, *, is_crypto: bool = False) -> list[Bar]:
    """日线过滤：美股保留美东日期早于今天的柱；7×24 加密日线要求完整走满 24 小时 (ts + 24h <= now)。"""
    ref_utc = ensure_utc(now)
    if is_crypto:
        by_utc_day: dict[date, Bar] = {}
        for bar in sorted(bars, key=lambda b: ensure_utc(b.timestamp)):
            ts = ensure_utc(bar.timestamp)
            if ts + timedelta(hours=24) <= ref_utc:
                by_utc_day[ts.date()] = bar
        return [by_utc_day[d] for d in sorted(by_utc_day)]

    today = ref_utc.astimezone(ET).date()
    by_day: dict[date, Bar] = {}
    for bar in sorted(bars, key=lambda b: ensure_utc(b.timestamp)):
        ts = ensure_utc(bar.timestamp)
        day = ts.astimezone(ET).date()
        if day < today:
            by_day[day] = bar
    return [by_day[d] for d in sorted(by_day)]


class BarStore:
    """每个标的保存最近 400 根已收盘 1 分钟 K 线的内存滚动窗口。"""

    def __init__(self, maxlen: int = 400) -> None:
        self._maxlen = int(maxlen)
        self._bars: dict[str, deque[Bar]] = {}

    def update(self, symbol: str, bars: Iterable[Bar], now: datetime) -> list[Bar]:
        sym = symbol.strip().upper()
        closed = filter_closed_bars(bars, now)
        by_ts: dict[datetime, Bar] = {
            ensure_utc(b.timestamp): b for b in self._bars.get(sym, ())
        }
        for bar in closed:
            ts = ensure_utc(bar.timestamp)
            by_ts[ts] = Bar(
                symbol=sym,
                timestamp=ts,
                open=bar.open,
                high=bar.high,
                low=bar.low,
                close=bar.close,
                volume=bar.volume,
            )
        ordered = sorted(by_ts.values(), key=lambda b: ensure_utc(b.timestamp))[-self._maxlen:]
        self._bars[sym] = deque(ordered, maxlen=self._maxlen)
        return list(self._bars[sym])

    def closed_bars(self, symbol: str, now: datetime) -> list[Bar]:
        sym = symbol.strip().upper()
        return filter_closed_bars(self._bars.get(sym, ()), now)


def _parse_csv_time(raw: str) -> datetime:
    text = raw.strip()
    if text.isdigit():
        ival = int(text)
        if ival > 10_000_000_000_000_000:      # > 1e16: nanoseconds
            sec, rem_ns = divmod(ival, 1_000_000_000)
            return datetime.fromtimestamp(sec, timezone.utc).replace(microsecond=rem_ns // 1000)
        if ival > 10_000_000_000_000:          # > 1e13: microseconds
            sec, rem_us = divmod(ival, 1_000_000)
            return datetime.fromtimestamp(sec, timezone.utc).replace(microsecond=rem_us)
        if ival > 10_000_000_000:              # > 1e10: milliseconds
            sec, rem_ms = divmod(ival, 1_000)
            return datetime.fromtimestamp(sec, timezone.utc).replace(microsecond=rem_ms * 1000)
        return datetime.fromtimestamp(ival, timezone.utc)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=ET)
    return dt.astimezone(timezone.utc)


def load_minute_csv(
    path: Path,
    symbol: str,
    *,
    max_date: date | None = DEFAULT_MAX_HISTORY_DATE,
    regular_only: bool = True,
) -> list[Bar]:
    """读取历史 1 分钟 CSV（time,open,high,low,close,volume），禁止触碰 holdout。"""
    holdout = (ROOT / "holdout").resolve()
    resolved = Path(path).resolve()
    if resolved == holdout or holdout in resolved.parents:
        raise PermissionError(f"严禁读取封存目录 holdout：{resolved}")
    if not resolved.is_file():
        return []
    sym = symbol.strip().upper()
    bars: list[Bar] = []
    with resolved.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            raw_time = (row.get("time") or row.get("datetime") or "").strip()
            if not raw_time:
                continue
            ts = _parse_csv_time(raw_time)
            et_dt = ts.astimezone(ET)
            if max_date is not None and et_dt.date() > max_date:
                raise ValueError(f"历史分钟数据 {resolved.name} 含超出上限 {max_date} 的日期 {et_dt.date()}")
            if regular_only and not is_regular_session(et_dt):
                continue
            try:
                o = float(row["open"])
                h = float(row["high"])
                l = float(row["low"])
                c = float(row["close"])
                v = float(row.get("volume") or 0.0)
            except (TypeError, ValueError, KeyError):
                continue
            if not (
                math.isfinite(o)
                and math.isfinite(h)
                and math.isfinite(l)
                and math.isfinite(c)
                and math.isfinite(v)
            ):
                continue
            if o <= 0 or h <= 0 or l <= 0 or c <= 0 or h < l or v < 0:
                continue
            bars.append(Bar(symbol=sym, timestamp=ts, open=o, high=h, low=l, close=c, volume=v))
    bars.sort(key=lambda b: ensure_utc(b.timestamp))
    return bars
