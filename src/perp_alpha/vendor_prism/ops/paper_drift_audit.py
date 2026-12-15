"""Alpha-X 每日 Paper-vs-Backtest 偏差对账审计器（Phase 0 · G5 · 对接 EDFS PAPER_DRIFT P0 触发器）。"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from perp_alpha.vendor_prism.io_utils import atomic_write_json, safe_read_json
from perp_alpha.vendor_prism.paths import ALPHA_X_PAPER_DRIFT_PATH, crypto_alpha_state_path
from perp_alpha.vendor_prism.research_os.edfs.models import TriggerEvent, TriggerEventType

DEFAULT_MODEL_MAKER_BPS = 2.0
DEFAULT_MODEL_TAKER_BPS = 5.0
DEFAULT_MODEL_SLIPPAGE_BPS = 3.0
DEFAULT_COST_DRIFT_TOLERANCE_PCT = 20.0
DEFAULT_SLIPPAGE_MULT_THRESHOLD = 1.5


def _parse_utc(raw: str | None) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def audit_alpha_x_paper_drift(
    state: Mapping[str, Any] | None = None,
    *,
    venue: str = "binance",
    state_path: Path | None = None,
    backtest_replay: Mapping[str, Any] | None = None,
    lookback_days: int = 7,
    model_maker_bps: float = DEFAULT_MODEL_MAKER_BPS,
    model_taker_bps: float = DEFAULT_MODEL_TAKER_BPS,
    model_slippage_bps: float = DEFAULT_MODEL_SLIPPAGE_BPS,
    cost_drift_tolerance_pct: float = DEFAULT_COST_DRIFT_TOLERANCE_PCT,
    slippage_multiplier_threshold: float = DEFAULT_SLIPPAGE_MULT_THRESHOLD,
    save_path: Path | None = ALPHA_X_PAPER_DRIFT_PATH,
    persist: bool = True,
    edfs_scheduler: Any | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """对账 Alpha-X 模拟盘实际摩擦/资金费/信号与同期回测重放，超容忍带时生成 EDFS PAPER_DRIFT 事件。"""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    src_state = dict(state) if isinstance(state, Mapping) else (
        safe_read_json(state_path or crypto_alpha_state_path(venue), default={}) or {}
    )

    cutoff = ref_now - timedelta(days=max(1, int(lookback_days)))
    closed_all = [t for t in (src_state.get("closed_trades") or []) if isinstance(t, Mapping)]
    window_trades: list[Mapping[str, Any]] = []
    for tr in closed_all:
        dt = _parse_utc(str(tr.get("closed_utc") or tr.get("closed_at") or ""))
        if dt is None or dt >= cutoff:
            window_trades.append(tr)

    # 1) 汇总窗口内实际手续费与理论模型手续费（入场 Maker 2bp + 止损/轮动 Taker 5bp）
    actual_fee_usd = 0.0
    expected_fee_usd = 0.0
    est_turnover_usd = 0.0
    actual_slip_samples_bps: list[float] = []
    leverage_vals: list[int] = []
    for tr in window_trades:
        fee = max(0.0, float(tr.get("fee_usd") or 0.0))
        actual_fee_usd += fee
        lev = int(tr.get("leverage") or 2)
        leverage_vals.append(lev)

        # 若记录包含 notional_usd 直接用；否则按手续费反推双边名义或由 pnl/价格保守估算
        notional = float(tr.get("notional_usd") or 0.0)
        if notional <= 0.0:
            # 双边默认费率 = (maker + taker) * 1e-4 = 7bps
            notional = (fee / max(1e-6, (model_maker_bps + model_taker_bps) * 1e-4)) if fee > 0 else 0.0
        est_turnover_usd += notional * 2.0

        # 根据实际出场类型判断模型理论费率：所有出场按 Taker 5bp，入场默认 Maker 2bp
        in_bps = model_maker_bps if str(tr.get("entry_fee_mode") or "MAKER").upper() == "MAKER" else model_taker_bps
        expected_fee_usd += notional * (in_bps + model_taker_bps) * 1e-4

        if tr.get("realized_slippage_bps") is not None:
            actual_slip_samples_bps.append(abs(float(tr["realized_slippage_bps"])))

    # 若外部传入同期回测重放结果，直接使用其权威理论费用/资金费/信号对齐率
    replay = dict(backtest_replay) if isinstance(backtest_replay, Mapping) else {}
    if replay.get("expected_fee_usd") is not None:
        expected_fee_usd = max(0.0, float(replay["expected_fee_usd"]))

    actual_funding_usd = float(src_state.get("funding_net_usd") or 0.0)
    expected_funding_usd = (
        float(replay["expected_funding_usd"])
        if replay.get("expected_funding_usd") is not None
        else actual_funding_usd
    )

    fee_drift_pct = (
        abs(actual_fee_usd - expected_fee_usd) / max(0.50, expected_fee_usd) * 100.0
        if (actual_fee_usd > 0.0 or expected_fee_usd > 0.0)
        else 0.0
    )
    funding_drift_pct = (
        abs(actual_funding_usd - expected_funding_usd) / max(0.50, abs(expected_funding_usd)) * 100.0
        if abs(expected_funding_usd) >= 0.50
        else 0.0
    )
    avg_slip_bps = (
        sum(actual_slip_samples_bps) / len(actual_slip_samples_bps)
        if actual_slip_samples_bps
        else float(replay.get("actual_slippage_bps") or model_slippage_bps)
    )
    slippage_multiplier = avg_slip_bps / max(0.5, float(model_slippage_bps))
    signal_mismatch_ratio = float(replay.get("signal_mismatch_ratio") or 0.0)

    # 2) 判定偏差门禁
    drift_reasons: list[str] = []
    if fee_drift_pct > float(cost_drift_tolerance_pct):
        drift_reasons.append(f"FEE_DRIFT:{fee_drift_pct:.1f}%>{cost_drift_tolerance_pct:.0f}%")
    if funding_drift_pct > float(cost_drift_tolerance_pct):
        drift_reasons.append(f"FUNDING_DRIFT:{funding_drift_pct:.1f}%>{cost_drift_tolerance_pct:.0f}%")
    if slippage_multiplier > float(slippage_multiplier_threshold):
        drift_reasons.append(f"SLIPPAGE_MULT:{slippage_multiplier:.2f}x>{slippage_multiplier_threshold:.2f}x")
    if signal_mismatch_ratio > 0.25:
        drift_reasons.append(f"SIGNAL_MISMATCH:{signal_mismatch_ratio*100:.1f}%>25%")

    drift_detected = bool(drift_reasons)
    edfs_event_dict: dict[str, Any] | None = None
    edfs_enqueued = False
    edfs_note = ""

    if drift_detected:
        ev_id = "pdrift_" + hashlib.sha256(
            f"{venue}:{ref_now.strftime('%Y-%m-%dT%H')}:{','.join(drift_reasons)}".encode("utf-8")
        ).hexdigest()[:12]
        ev = TriggerEvent(
            event_id=ev_id,
            event_type=TriggerEventType.PAPER_DRIFT,
            priority=0,
            timestamp_utc=ref_now,
            payload={
                "venue": venue,
                "reasons": drift_reasons,
                "fee_drift_pct": round(fee_drift_pct, 2),
                "funding_drift_pct": round(funding_drift_pct, 2),
                "slippage_multiplier": round(slippage_multiplier, 3),
                "signal_mismatch_ratio": round(signal_mismatch_ratio, 4),
            },
        )
        edfs_event_dict = {
            "event_id": ev.event_id,
            "event_type": ev.event_type.value,
            "priority": ev.priority,
            "timestamp_utc": ref_now.isoformat(timespec="seconds"),
            "payload": ev.payload,
        }
        if edfs_scheduler is not None and hasattr(edfs_scheduler, "enqueue_event"):
            ok_q, note_q = edfs_scheduler.enqueue_event(ev)
            edfs_enqueued = bool(ok_q)
            edfs_note = str(note_q or "")

    cta_meta = src_state.get("cta_meta") if isinstance(src_state.get("cta_meta"), Mapping) else {}
    report: dict[str, Any] = {
        "ok": True,
        "generated_utc": ref_now.isoformat(timespec="seconds"),
        "venue": str(venue),
        "lookback_days": int(lookback_days),
        "frozen_strategy_version": str(cta_meta.get("frozen_strategy_version") or "alpha_x_cta_v3_frozen_202612"),
        "frozen_param_hash": str(cta_meta.get("frozen_param_hash") or ""),
        "window_closed_trades": len(window_trades),
        "total_closed_trades": len(closed_all),
        "actual_avg_leverage": round(sum(leverage_vals) / len(leverage_vals), 2) if leverage_vals else 2.0,
        "est_turnover_usd": round(est_turnover_usd, 2),
        "actual_fee_usd": round(actual_fee_usd, 4),
        "expected_fee_usd": round(expected_fee_usd, 4),
        "fee_drift_pct": round(fee_drift_pct, 2),
        "actual_funding_usd": round(actual_funding_usd, 4),
        "expected_funding_usd": round(expected_funding_usd, 4),
        "funding_drift_pct": round(funding_drift_pct, 2),
        "avg_slippage_bps": round(avg_slip_bps, 2),
        "slippage_multiplier": round(slippage_multiplier, 3),
        "signal_mismatch_ratio": round(signal_mismatch_ratio, 4),
        "tolerances": {
            "cost_drift_tolerance_pct": float(cost_drift_tolerance_pct),
            "slippage_multiplier_threshold": float(slippage_multiplier_threshold),
            "signal_mismatch_max_ratio": 0.25,
        },
        "drift_detected": drift_detected,
        "drift_reasons": drift_reasons,
        "edfs_event": edfs_event_dict,
        "edfs_enqueued": edfs_enqueued,
        "edfs_note": edfs_note,
    }
    if persist and save_path is not None:
        atomic_write_json(Path(save_path), report)
    return report


def load_alpha_x_paper_drift(path: Path | None = None) -> dict[str, Any]:
    """只读加载最新 Alpha-X Paper-vs-Backtest 偏差对账报告。"""
    doc = safe_read_json(path or ALPHA_X_PAPER_DRIFT_PATH, default={})
    return doc if isinstance(doc, dict) else {}
