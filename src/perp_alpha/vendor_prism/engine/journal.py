"""Minimal secret-redaction helpers for audit_chain and venues/base."""
from __future__ import annotations
import re
from typing import Any

_SECRET_RE = re.compile(
    r'(?i)(api[_-]?key|api[_-]?secret|passphrase|authorization|bearer|token|secret)\s*[:=]\s*[^\s,;"]+'
)

def sanitize_text(text: Any, max_len: int = 2000) -> str:
    raw = str(text or "")
    redacted = _SECRET_RE.sub(r"\1=***REDACTED***", raw)
    return redacted[:max_len]

def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(tok in kl for tok in ("secret", "password", "passphrase", "private_key", "api_key", "token")):
                out[k] = "***REDACTED***"
            else:
                out[k] = _sanitize_obj(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    if isinstance(obj, str):
        return sanitize_text(obj)
    return obj
