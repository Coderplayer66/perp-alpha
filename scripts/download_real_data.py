#!/usr/bin/env python3
"""Download real 1h K-lines + 3-venue historical funding rates into `.runtime/market_cache/`.

Usage:
    python3 scripts/download_real_data.py --days 365 --symbols BTCUSDT,ETHUSDT,SOLUSDT,BNBUSDT,XRPUSDT,DOGEUSDT,LINKUSDT,AVAXUSDT,SUIUSDT,ADAUSDT
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.data.market_fetcher import fetch_funding_history_venue, fetch_klines_1h_paginated

DEFAULT_SYMBOLS = [
    "BTCUSDT", "ETHUSDT", "SOLUSDT", "BNBUSDT", "XRPUSDT",
    "DOGEUSDT", "LINKUSDT", "AVAXUSDT", "SUIUSDT", "ADAUSDT",
    "LTCUSDT", "UNIUSDT", "AAVEUSDT", "NEARUSDT", "APTUSDT",
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Download real 1h klines & 3-venue funding history.")
    parser.add_argument("--days", type=int, default=365, help="Lookback window in calendar days")
    parser.add_argument("--symbols", type=str, default=",".join(DEFAULT_SYMBOLS))
    parser.add_argument("--venues", type=str, default="binance,bybit,okx", help="Comma-separated funding venues")
    parser.add_argument("--out-dir", type=Path, default=Path(__file__).resolve().parents[1] / ".runtime" / "market_cache")
    args = parser.parse_args()

    symbols = [s.strip().upper() for s in args.symbols.split(",") if s.strip()]
    venues = [v.strip().lower() for v in args.venues.split(",") if v.strip()]
    kline_dir = args.out_dir / "klines_1h"
    fund_dir = args.out_dir / "funding"
    kline_dir.mkdir(parents=True, exist_ok=True)
    fund_dir.mkdir(parents=True, exist_ok=True)

    for sym in symbols:
        print(f"[KLINE] Downloading {sym} ({args.days}d 1h)...", flush=True)
        try:
            df_k = fetch_klines_1h_paginated(sym, days=args.days)
            if not df_k.empty:
                df_k.to_csv(kline_dir / f"{sym}.csv", index=False)
                print(f"  -> saved {len(df_k)} bars ({df_k['source_venue'].iloc[0]})", flush=True)
        except Exception as exc:
            print(f"  -> WARN kline failed for {sym}: {exc}", flush=True)

        for venue in venues:
            try:
                df_f = fetch_funding_history_venue(venue, sym, days=args.days)
                if not df_f.empty:
                    df_f.to_csv(fund_dir / f"{venue}_{sym}.csv", index=False)
                    print(f"  [FUND {venue:7s}] {sym}: {len(df_f)} settlements", flush=True)
            except Exception as exc:
                print(f"  [FUND {venue:7s}] WARN {sym}: {exc}", flush=True)

    print(f"\nDone! Cached data stored in: {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
