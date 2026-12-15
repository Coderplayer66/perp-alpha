"""Minimal runtime paths shim for PerpAlpha."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNTIME = ROOT / ".runtime"
LOGS_DIR = RUNTIME / "logs"
KILL_SWITCH_PATH = RUNTIME / "KILL_SWITCH"
ALPHA_X_PAPER_DRIFT_PATH = RUNTIME / "paper_drift_audit.json"

def crypto_alpha_state_path(venue: str = "binance") -> Path:
    return RUNTIME / "crypto" / venue.strip().lower() / "alpha_state.json"
