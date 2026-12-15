"""Minimal TriggerEvent shim for paper_drift_audit."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

class TriggerEventType(str, Enum):
    PAPER_DRIFT = "PAPER_DRIFT"

@dataclass
class TriggerEvent:
    event_id: str
    event_type: TriggerEventType
    priority: int = 0
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
