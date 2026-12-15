# PerpAlpha — Multi-Venue Crypto Perpetuals Research, Risk & Live Paper Telemetry Engine

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2563EB.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Tests: 16/16 Passing](https://img.shields.io/badge/Tests-16%2F16%20Passing-10B981.svg)](tests/)
[![Mode: Paper Telemetry Only](https://img.shields.io/badge/Live%20Demo-Read--Only%20Paper%20Telemetry-06B6D4.svg)](#live-public-dashboard)

> **Research & Engineering Disclaimer**: PerpAlpha is an open-source quantitative research, backtesting, execution-safety, and **24×7 live paper-telemetry** engineering project. It runs **strictly in Paper / Read-Only mode** with zero real-money capital deployed and is **not financial advice**.

---

## Why PerpAlpha?

Most open-source crypto trading bots either (a) overfit noisy intraday signals without transaction-cost realism, or (b) mix massive UI bloat and unsafe execution logic into one coupled monolith.

**PerpAlpha** is a lean, strictly decoupled quantitative engine designed around **Binance, Bybit V5, and OKX V5** perpetual futures:

- **Zero heavy bloat**: ~20 clean Python modules (no `sklearn`, no `duckdb`, no multi-megabyte frontend build chain; full Docker daemon + dashboard runs in **< 90 MiB RAM**).
- **Mathematically rigorous core**:
  - **Analytical Ledoit-Wolf (2004)** optimal diagonal covariance shrinkage from sample fourth moments ([cov_shrinkage.py](src/perp_alpha/core/cov_shrinkage.py));
  - **365-day crypto-calibrated Sharpe, Sortino, Calmar & Deflated Sharpe Ratio (DSR)** plus **behavioral future-perturbation anti-lookahead verification** ([stats_audit.py](src/perp_alpha/core/stats_audit.py));
  - **Gârleanu & Pedersen (2013)** dynamic transaction-cost optimal rebalancing + **Man AHL (2015)** non-monotonic bell response ([gp_rebalancer.py](src/perp_alpha/core/gp_rebalancer.py)).
- **Production-grade execution & safety architecture**:
  - **SQLite WAL transactional state store** with idempotent `client_order_id` order state machine ([state_store.py](src/perp_alpha/execution/state_store.py));
  - **Dual-Leg Carry Executor with Legging Guard** — quotes Post-Only Maker on the shallower venue first, hedges immediately via IOC on the deeper venue, and auto-flattens unhedged delta via `reduceOnly` if Leg B fails ([carry_executor.py](src/perp_alpha/execution/carry_executor.py));
  - **Post-Only MakerChaser** ([maker_chaser.py](src/perp_alpha/execution/maker_chaser.py)), **3-Venue Reconciler + Naked Stop-Order Watchdog + MMR Margin Guard** ([reconciler.py](src/perp_alpha/execution/reconciler.py)), **Bybit V5 / OKX V5 Private WebSocket** auth & parsers ([private_streams.py](src/perp_alpha/execution/private_streams.py)), and **Zero-CDN Read-Only Public Visual Dashboard** ([dashboard/server.py](src/perp_alpha/dashboard/server.py)).

---

## System Architecture

```mermaid
flowchart TB
    subgraph DATA["1. Real-Time & Historical Market Layer (Binance / Bybit V5 / OKX V5)"]
        F["market_fetcher.py<br/>Paginated 1h K-lines (geo-safe fallback)<br/>+ Live 3-Venue Funding & Mark Prices"]
    end

    subgraph CORE["2. Strictly Causal Quantitative Engines"]
        CARRY["60% Budget · Cross-Venue Carry<br/>Binance/Bybit/OKX Perp-Perp + UTA Spot-Perp"]
        CTA["40% Budget · Low-Turnover 24h CTA v4.1<br/>True Ledoit-Wolf · GP-2013 · Man AHL 2015"]
    end

    subgraph EXEC["3. Execution, Risk & Crash-Safe Persistence"]
        BRIDGE["ThreeVenueExecutionBridge<br/>DualLegCarryExecutor (Legging Guard) · MakerChaser"]
        REC["Reconciler + Stop-Order Watchdog + MMR Guard<br/>Global KILL_SWITCH · API Withdrawal Scope Blocker"]
        DB[("SQLite WAL State Store<br/>Idempotent Orders · Pairs · Audit Events")]
    end

    subgraph OBS["4. 24×7 Observability & Read-Only Public Showcase"]
        TG["Telegram Bot<br/>Daily Digest & /status /kill"]
        DASH["Loopback/Caddy HTTPS Read-Only Dashboard<br/>Live 3-Venue Funding Matrix · Soak Telemetry · 365d Evidence"]
    end

    DATA --> CARRY & CTA
    CARRY & CTA --> BRIDGE --> REC --> DB
    DB --> TG & DASH
```

---

## Real-Market 365-Day Stress Benchmark (Zero Lookahead, 2× Friction)

Evaluated on **15 liquid perpetual contracts** (`2025-12-15` to `2026-12-15`, 8,761 hourly bars, 1,095 Binance + 1,095 Bybit + 293 OKX real funding settlements). Full reproducible JSON artifact committed at [`docs/evidence/backtest_365d_3venues.json`](docs/evidence/backtest_365d_3venues.json):

| Portfolio / Benchmark (365d Real Data) | CAGR | Ann. Vol | Sharpe | Max Drawdown | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **BTC Buy & Hold (Benchmark)** | −49.30% | 46.49% | −1.225 | 57.68% | Severe bear-market regime |
| **15-Coin Equal Weight (Benchmark)** | −51.86% | 60.05% | −0.917 | 58.62% | Broad altcoin drawdown |
| **CTA v4.1 (2× Red-Team Friction · Full Year)** | **+8.47%** | 8.39% | **1.010** | 7.81% | Only **12.35×/yr turnover** (`1.08%` 2× cost drag) |
| **CTA v4.1 (2× Friction · Final 73d OOS)** | **+13.52%** | 6.59% | **1.958** | **2.07%** | Calmar `6.53` |
| **3-Venue Carry Engine (Model)** | **+14.75%** | 0.10%* | — | ~0%* | *Idealized bar-level replay; live basis adds ~1.5–2.5% vol* |
| **Dual-Engine 60/40 Combined (2× Stress)** | **+12.28%** | **3.36%** | **3.461** | **2.92%** | Carry/CTA corr **`−0.006`**, zero-lookahead diff **`1.46e-16`** |

> **Honest Modeling Boundary**: The Carry replay models real historical funding settlements with a conservative 25% haircut and 4% idle USDT yield, but does not simulate intra-hour mark-to-market basis fluctuations; live paper/realized Carry exhibits higher short-term basis volatility (~1.5%–2.5%) than the bar-level replay.

---

## Live Public Dashboard (GitHub Pages · Zero Open Ports)

- **Live Read-Only Telemetry**: [**https://coderplayer66.github.io/perp-alpha/**](https://coderplayer66.github.io/perp-alpha/) *(hosted 100% on GitHub Pages — zero public VPS ports, zero Azure DNS exposure, automatic HTTPS, permanently online)*
- **How it stays live**: The headless daemon running on a non-restricted VPS periodically executes `scripts/export_public_snapshot.py --push-gh-pages git@github.com:Coderplayer66/perp-alpha.git` (every 10 minutes via a repo Deploy Key) to force-push a single clean commit to an orphan `gh-pages` branch without polluting `main` history.
- Displays: live 3-venue annualized funding rate matrix (`Binance` vs `Bybit` vs `OKX` + cross-venue spreads), 60-cycle soak telemetry SVG chart, 365-day real stress benchmark scorecard, and real-time reconciler audit stream.

---

## Quickstart (Local 60 Seconds)

```bash
# 1. Clone & install lightweight dependencies
git clone https://github.com/Coderplayer66/perp-alpha.git
cd perp-alpha
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# 2. Run all 16 unit & behavioral tests (Ledoit-Wolf, zero-lookahead proof, SQLite WAL, legging recovery, read-only dashboard)
python3 -m unittest discover -s tests -v

# 3. Run offline multi-regime stress smoke test
python3 scripts/run_phase1_validation.py

# 4. Preview the visual dashboard locally (auto-loads docs/evidence/backtest_365d_3venues.json)
PYTHONPATH=src python3 -m perp_alpha.dashboard.server --read-only --port 8780
# Open http://127.0.0.1:8780
```

### Real Historical Backtest (Requires Non-Restricted IP)

```bash
python3 scripts/download_real_data.py --days 365 --venues binance,bybit,okx
python3 scripts/run_real_backtest.py --capital 30000
```

### Public Read-Only HTTPS Deployment (Docker + Caddy)

```bash
echo "PUBLIC_DOMAIN=<your-domain-or-azure-dns>" > .runtime/public.env
docker compose -f docker-compose.yml -f docker-compose.public.yml --env-file .runtime/public.env up -d --build
```

---

## License & Attribution

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution of the decoupled security and exchange signing primitives adapted from [PrismQuant](https://github.com/Alan-su712/PrismQuant).
