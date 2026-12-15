"""Paginated real historical K-line & 3-venue funding-rate downloader (Binance / Bybit / OKX).

Features:
- Multi-month/multi-year paginated 1h K-line downloads with automatic Binance -> Bybit fallback (handles HTTP 451).
- Multi-venue historical funding-rate pagination across Binance FAPI, Bybit V5, and OKX V5.
- Clean local CSV caching under `.runtime/market_cache/` for fast reproducible backtests.
"""

from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

import httpx
import pandas as pd


def _utc_ms(dt: datetime) -> int:
    return int(dt.astimezone(timezone.utc).timestamp() * 1000)


def _resolve_exchange_now_ms(timeout: float = 6.0) -> int:
    """Resolve real exchange UTC time in ms so local clock skew never breaks historical queries."""
    endpoints = (
        ("https://data-api.binance.vision/api/v3/time", lambda d: int(d["serverTime"])),
        ("https://www.okx.com/api/v5/public/time", lambda d: int(d["data"][0]["ts"])),
        ("https://fapi.binance.com/fapi/v1/time", lambda d: int(d["serverTime"])),
        ("https://api.bybit.com/v5/market/time", lambda d: int(d["time"])),
    )
    with httpx.Client(timeout=timeout) as client:
        for url, parser in endpoints:
            try:
                r = client.get(url)
                if r.status_code == 200:
                    ts = parser(r.json())
                    if ts > 1_500_000_000_000:
                        return ts
            except Exception:
                continue
    return _utc_ms(datetime.now(timezone.utc))


def fetch_klines_1h_paginated(
    symbol: str,
    *,
    days: int = 180,
    prefer_venue: str = "binance_vision",
    timeout: float = 12.0,
) -> pd.DataFrame:
    """Download paginated 1h K-lines with geo-block-free fallback:
    binance_vision (no 451) -> okx_swap -> binance_fapi -> bybit.
    """
    sym = symbol.strip().upper()
    now_ms = _resolve_exchange_now_ms(timeout=min(timeout, 6.0))
    end_ms = (now_ms // 3_600_000) * 3_600_000
    start_ms = end_ms - max(1, int(days)) * 86_400_000

    order = ["binance_vision", "okx_swap", "binance", "bybit"]
    if prefer_venue.lower() in order:
        order.remove(prefer_venue.lower())
        order.insert(0, prefer_venue.lower())

    last_err: Exception | None = None
    for venue in order:
        try:
            if venue == "binance_vision":
                df = _fetch_binance_vision_klines_range(sym, start_ms, end_ms, timeout=timeout)
            elif venue == "okx_swap":
                df = _fetch_okx_swap_klines_range(sym, start_ms, end_ms, timeout=timeout)
            elif venue == "binance":
                df = _fetch_binance_klines_range(sym, start_ms, end_ms, timeout=timeout)
            else:
                df = _fetch_bybit_klines_range(sym, start_ms, end_ms, timeout=timeout)
            if not df.empty:
                df["source_venue"] = venue
                return df
        except Exception as exc:
            last_err = exc
            continue
    if last_err is not None:
        raise RuntimeError(f"Failed to download 1h klines for {sym} from {order}: {last_err}") from last_err
    return pd.DataFrame()


def _fetch_binance_vision_klines_range(symbol: str, start_ms: int, end_ms: int, *, timeout: float) -> pd.DataFrame:
    """Geo-block-free Binance Vision 1h K-line endpoint (data-api.binance.vision)."""
    rows: list[dict[str, Any]] = []
    cursor = start_ms
    with httpx.Client(timeout=timeout) as client:
        while cursor < end_ms:
            resp = client.get(
                "https://data-api.binance.vision/api/v3/klines",
                params={"symbol": symbol, "interval": "1h", "startTime": cursor, "endTime": end_ms, "limit": 1000},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            for r in batch:
                rows.append({
                    "ts_ms": int(r[0]),
                    "open": float(r[1]),
                    "high": float(r[2]),
                    "low": float(r[3]),
                    "close": float(r[4]),
                    "volume": float(r[5]),
                    "quote_volume_usd": float(r[7]),
                })
            last_ts = int(batch[-1][0])
            if last_ts <= cursor:
                break
            cursor = last_ts + 3_600_000
            time.sleep(0.05)
    return _finalize_kline_df(rows)


def _fetch_okx_swap_klines_range(symbol: str, start_ms: int, end_ms: int, *, timeout: float) -> pd.DataFrame:
    """OKX V5 SWAP historical 1H candles (geo-friendly backup)."""
    base = symbol[:-4] if symbol.endswith("USDT") else symbol
    inst_id = f"{base}-USDT-SWAP"
    rows: list[dict[str, Any]] = []
    cursor_after = end_ms
    with httpx.Client(timeout=timeout) as client:
        while cursor_after > start_ms:
            resp = client.get(
                "https://www.okx.com/api/v5/market/history-candles",
                params={"instId": inst_id, "bar": "1H", "after": str(cursor_after), "limit": "100"},
            )
            resp.raise_for_status()
            batch = resp.json().get("data") or []
            if not batch:
                break
            oldest = cursor_after
            for r in batch:
                ts = int(r[0])
                if ts < start_ms:
                    continue
                oldest = min(oldest, ts)
                rows.append({
                    "ts_ms": ts,
                    "open": float(r[1]),
                    "high": float(r[2]),
                    "low": float(r[3]),
                    "close": float(r[4]),
                    "volume": float(r[5]),
                    "quote_volume_usd": float(r[7]) if len(r) > 7 else float(r[5]) * float(r[4]),
                })
            if oldest >= cursor_after or len(batch) < 100:
                break
            cursor_after = oldest
            time.sleep(0.06)
    return _finalize_kline_df(rows)


def _fetch_binance_klines_range(symbol: str, start_ms: int, end_ms: int, *, timeout: float) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    cursor = start_ms
    with httpx.Client(timeout=timeout) as client:
        while cursor < end_ms:
            resp = client.get(
                "https://fapi.binance.com/fapi/v1/klines",
                params={"symbol": symbol, "interval": "1h", "startTime": cursor, "endTime": end_ms, "limit": 1500},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            for r in batch:
                rows.append({
                    "ts_ms": int(r[0]),
                    "open": float(r[1]),
                    "high": float(r[2]),
                    "low": float(r[3]),
                    "close": float(r[4]),
                    "volume": float(r[5]),
                    "quote_volume_usd": float(r[7]),
                })
            last_ts = int(batch[-1][0])
            if last_ts <= cursor:
                break
            cursor = last_ts + 3_600_000
            time.sleep(0.08)
    return _finalize_kline_df(rows)


def _fetch_bybit_klines_range(symbol: str, start_ms: int, end_ms: int, *, timeout: float) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    cursor_end = end_ms
    with httpx.Client(timeout=timeout) as client:
        while cursor_end > start_ms:
            resp = client.get(
                "https://api.bybit.com/v5/market/kline",
                params={"category": "linear", "symbol": symbol, "interval": "60", "end": cursor_end, "limit": 1000},
            )
            resp.raise_for_status()
            payload = resp.json()
            batch = (payload.get("result") or {}).get("list") or []
            if not batch:
                break
            oldest_ts = cursor_end
            for r in batch:
                ts = int(r[0])
                if ts < start_ms:
                    continue
                oldest_ts = min(oldest_ts, ts)
                rows.append({
                    "ts_ms": ts,
                    "open": float(r[1]),
                    "high": float(r[2]),
                    "low": float(r[3]),
                    "close": float(r[4]),
                    "volume": float(r[5]),
                    "quote_volume_usd": float(r[6]),
                })
            if oldest_ts >= cursor_end or len(batch) < 2:
                break
            cursor_end = oldest_ts - 3_600_000
            time.sleep(0.08)
    return _finalize_kline_df(rows)


def _fetch_binance_vision_funding_monthly(
    client: httpx.Client,
    symbol: str,
    start_ms: int,
    end_ms: int,
) -> list[dict[str, Any]]:
    """Download geo-block-free Binance Vision monthly USD-M Perp fundingRate ZIPs."""
    start_dt = datetime.fromtimestamp(start_ms / 1000.0, tz=timezone.utc)
    end_dt = datetime.fromtimestamp(end_ms / 1000.0, tz=timezone.utc)
    cur_y, cur_m = start_dt.year, start_dt.month
    rows: list[dict[str, Any]] = []
    while (cur_y, cur_m) <= (end_dt.year, end_dt.month):
        ym = f"{cur_y:04d}-{cur_m:02d}"
        url = f"https://data.binance.vision/data/futures/um/monthly/fundingRate/{symbol}/{symbol}-fundingRate-{ym}.zip"
        try:
            r = client.get(url)
            if r.status_code == 200:
                with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                    csv_name = zf.namelist()[0]
                    df = pd.read_csv(zf.open(csv_name))
                    if "calc_time" in df.columns and "last_funding_rate" in df.columns:
                        for ts_val, fr_val in zip(df["calc_time"], df["last_funding_rate"]):
                            ts_i = int(ts_val)
                            if start_ms <= ts_i <= end_ms:
                                rows.append({
                                    "ts_ms": ts_i,
                                    "funding_rate": float(fr_val),
                                    "venue": "binance",
                                    "symbol": symbol,
                                })
        except Exception:
            pass
        cur_m += 1
        if cur_m > 12:
            cur_m = 1
            cur_y += 1
    return rows


def _finalize_kline_df(rows: list[dict[str, Any]]) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows).drop_duplicates(subset=["ts_ms"]).sort_values("ts_ms").reset_index(drop=True)
    df["dt_utc"] = pd.to_datetime(df["ts_ms"], unit="ms", utc=True)
    return df


def fetch_funding_history_venue(
    venue: str,
    symbol: str,
    *,
    days: int = 180,
    timeout: float = 12.0,
) -> pd.DataFrame:
    """Download paginated historical funding rates for one symbol on binance / bybit / okx."""
    v = venue.strip().lower()
    sym = symbol.strip().upper()
    end_ms = _resolve_exchange_now_ms(timeout=min(timeout, 6.0))
    start_ms = end_ms - max(1, int(days)) * 86_400_000
    rows: list[dict[str, Any]] = []

    with httpx.Client(timeout=timeout) as client:
        if v == "binance":
            try:
                cursor = start_ms
                while cursor < end_ms:
                    resp = client.get(
                        "https://fapi.binance.com/fapi/v1/fundingRate",
                        params={"symbol": sym, "startTime": cursor, "endTime": end_ms, "limit": 1000},
                    )
                    resp.raise_for_status()
                    batch = resp.json()
                    if not batch:
                        break
                    for item in batch:
                        rows.append({
                            "ts_ms": int(item["fundingTime"]),
                            "funding_rate": float(item["fundingRate"]),
                            "venue": "binance",
                            "symbol": sym,
                        })
                    last_ts = int(batch[-1]["fundingTime"])
                    if last_ts <= cursor or len(batch) < 1000:
                        break
                    cursor = last_ts + 1
                    time.sleep(0.08)
            except Exception:
                # Fallback to geo-block-free Binance Vision monthly USD-M funding archives
                rows.extend(_fetch_binance_vision_funding_monthly(client, sym, start_ms, end_ms))

        elif v == "bybit":
            cursor_end = end_ms
            while cursor_end > start_ms:
                resp = client.get(
                    "https://api.bybit.com/v5/market/funding/history",
                    params={"category": "linear", "symbol": sym, "endTime": cursor_end, "limit": 200},
                )
                resp.raise_for_status()
                batch = (resp.json().get("result") or {}).get("list") or []
                if not batch:
                    break
                oldest = cursor_end
                for item in batch:
                    ts = int(item["fundingRateTimestamp"])
                    if ts < start_ms:
                        continue
                    oldest = min(oldest, ts)
                    rows.append({
                        "ts_ms": ts,
                        "funding_rate": float(item["fundingRate"]),
                        "venue": "bybit",
                        "symbol": sym,
                    })
                if oldest >= cursor_end or len(batch) < 200:
                    break
                cursor_end = oldest - 1
                time.sleep(0.08)

        elif v == "okx":
            base = sym[:-4] if sym.endswith("USDT") else sym
            inst_id = f"{base}-USDT-SWAP"
            cursor_after: int | None = None
            while True:
                params: dict[str, Any] = {"instId": inst_id, "limit": 100}
                if cursor_after is not None:
                    params["after"] = str(cursor_after)
                resp = client.get("https://www.okx.com/api/v5/public/funding-rate-history", params=params)
                resp.raise_for_status()
                batch = resp.json().get("data") or []
                if not batch:
                    break
                oldest = end_ms
                stop = False
                for item in batch:
                    ts = int(item["fundingTime"])
                    if ts < start_ms:
                        stop = True
                        continue
                    oldest = min(oldest, ts)
                    rows.append({
                        "ts_ms": ts,
                        "funding_rate": float(item["realizedRate"] or item["fundingRate"] or 0.0),
                        "venue": "okx",
                        "symbol": sym,
                    })
                if stop or len(batch) < 100:
                    break
                cursor_after = oldest
                time.sleep(0.10)
        else:
            raise ValueError(f"Unsupported venue: {venue}")

    if not rows:
        return pd.DataFrame(columns=["ts_ms", "funding_rate", "venue", "symbol"])
    df = pd.DataFrame(rows).drop_duplicates(subset=["ts_ms"]).sort_values("ts_ms").reset_index(drop=True)
    df["dt_utc"] = pd.to_datetime(df["ts_ms"], unit="ms", utc=True)
    return df


def fetch_funding_snapshot_3venues(
    symbols: Sequence[str],
    *,
    timeout: float = 8.0,
) -> dict[str, list[dict[str, Any]]]:
    """Fetch live funding rates + mark prices across Binance, Bybit V5, and OKX V5."""
    out: dict[str, list[dict[str, Any]]] = {"binance": [], "bybit": [], "okx": []}
    sym_set = {s.strip().upper() for s in symbols}

    with httpx.Client(timeout=timeout) as client:
        r_bn = client.get("https://fapi.binance.com/fapi/v1/premiumIndex")
        if r_bn.status_code == 200:
            for item in r_bn.json():
                s = str(item.get("symbol") or "").upper()
                if s in sym_set:
                    out["binance"].append({
                        "venue": "binance",
                        "symbol": s,
                        "funding_rate_dec": float(item.get("lastFundingRate") or 0.0),
                        "funding_interval_sec": 28_800,
                        "mark_price": float(item.get("markPrice") or 0.0),
                        "fetched_utc": datetime.now(timezone.utc).isoformat(),
                    })

        r_bb = client.get("https://api.bybit.com/v5/market/tickers", params={"category": "linear"})
        if r_bb.status_code == 200:
            for item in (r_bb.json().get("result") or {}).get("list") or []:
                s = str(item.get("symbol") or "").upper()
                if s in sym_set:
                    out["bybit"].append({
                        "venue": "bybit",
                        "symbol": s,
                        "funding_rate_dec": float(item.get("fundingRate") or 0.0),
                        "funding_interval_sec": int(item.get("fundingIntervalHour") or 8) * 3600,
                        "mark_price": float(item.get("markPrice") or 0.0),
                        "fetched_utc": datetime.now(timezone.utc).isoformat(),
                    })

        # Fetch OKX SWAP mark prices in one bulk call so OKX participates in Carry scanning!
        okx_mark_prices: dict[str, float] = {}
        try:
            r_ok_mp = client.get("https://www.okx.com/api/v5/public/mark-price", params={"instType": "SWAP"})
            if r_ok_mp.status_code == 200:
                for row in r_ok_mp.json().get("data") or []:
                    iid = str(row.get("instId") or "").upper()
                    mp = float(row.get("markPx") or 0.0)
                    if iid and mp > 0:
                        okx_mark_prices[iid] = mp
        except Exception:
            pass

        for s in sorted(sym_set):
            base = s[:-4] if s.endswith("USDT") else s
            inst_id = f"{base}-USDT-SWAP"
            r_ok = client.get("https://www.okx.com/api/v5/public/funding-rate", params={"instId": inst_id})
            if r_ok.status_code == 200:
                data = r_ok.json().get("data") or []
                if data:
                    d0 = data[0]
                    ft = int(d0.get("fundingTime") or 0)
                    nft = int(d0.get("nextFundingTime") or 0)
                    iv_sec = (nft - ft) // 1000 if (nft > ft and (nft - ft) // 1000 in {3600, 7200, 14400, 28800}) else 28_800
                    out["okx"].append({
                        "venue": "okx",
                        "symbol": s,
                        "funding_rate_dec": float(d0.get("fundingRate") or 0.0),
                        "funding_interval_sec": iv_sec,
                        "mark_price": float(okx_mark_prices.get(inst_id, 0.0)),
                        "fetched_utc": datetime.now(timezone.utc).isoformat(),
                    })
    return out


def save_snapshot_json(payload: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
