"""Shared atomic JSON persistence, cross-process file locking, and safe scalar/UTC utilities.

Consolidates duplicate atomic writers, locks, and NaN/timezone guards across PrismQuant.
"""

from __future__ import annotations

import json
import math
import os
import secrets
import shutil
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_FLOOR
from pathlib import Path
from typing import Any

_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_RLOCKS: dict[str, threading.RLock] = {}


def _get_thread_rlock(key: str) -> threading.RLock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_RLOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_RLOCKS[key] = lock
        return lock


def finite_float(value: Any, default: float | None = None) -> float | None:
    """Return float(value) iff value is a real finite int/float (rejecting bool, None, NaN, Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    f = float(value)
    return f if math.isfinite(f) else default


def sanitize_json_payload(obj: Any) -> Any:
    """Recursively replace non-finite floats (NaN/Inf) with None so RFC-8259 JSON never breaks."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: sanitize_json_payload(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [sanitize_json_payload(v) for v in obj]
    if isinstance(obj, tuple):
        return [sanitize_json_payload(v) for v in obj]
    return obj


def ensure_utc(dt: datetime) -> datetime:
    """Normalize any datetime to timezone-aware UTC (naive timestamps assumed UTC)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def atomic_write_json(
    path: Path | str,
    payload: Any,
    *,
    indent: int | None = 2,
    retries: int = 5,
    retry_delay_s: float = 0.015,
) -> None:
    """Atomically write JSON to disk with Windows WinError 5/32 sharing-violation backoff retries."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    safe_data = sanitize_json_payload(payload)
    encoded = json.dumps(safe_data, ensure_ascii=False, indent=indent, allow_nan=False)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.stem}-",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())

        last_err: OSError | None = None
        for attempt in range(max(1, retries)):
            try:
                os.replace(tmp_path, target)
                tmp_path = None
                return
            except PermissionError as err:
                last_err = err
                if attempt + 1 < retries:
                    time.sleep(retry_delay_s * (attempt + 1))
            except OSError as err:
                last_err = err
                break
        if last_err is not None:
            raise last_err
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


@contextmanager
def FileLock(lock_path: Path | str, *, timeout_s: float = 10.0, poll_s: float = 0.02):
    """Cross-thread and cross-process advisory file lock compatible with Windows (msvcrt) and POSIX (fcntl)."""
    target = Path(lock_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    t_lock = _get_thread_rlock(str(target).lower())

    with t_lock:
        fh = target.open("a+b")
        locked = False
        try:
            fh.seek(0)
            if target.stat().st_size == 0:
                fh.write(b"0")
                fh.flush()
            fh.seek(0)

            deadline = time.monotonic() + max(0.1, timeout_s)
            if os.name == "nt":
                import msvcrt

                while True:
                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"获取文件锁超时: {target}") from None
                        time.sleep(poll_s)
            else:
                import fcntl

                while True:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"获取文件锁超时: {target}") from None
                        time.sleep(poll_s)
            yield
        finally:
            if locked:
                try:
                    if os.name == "nt":
                        import msvcrt

                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            fh.close()


def safe_read_json(
    path: Path | str,
    default: Any = None,
    *,
    retries: int = 5,
    retry_delay_s: float = 0.015,
    backup_corrupt: bool = False,
) -> Any:
    """Read JSON safely with Windows PermissionError retry backoff and optional corrupt-file backup."""
    target = Path(path)
    last_perm_err: OSError | None = None
    raw_text: str | None = None

    for attempt in range(max(1, retries)):
        try:
            if not target.is_file():
                return default
            raw_text = target.read_text(encoding="utf-8")
            break
        except FileNotFoundError:
            return default
        except PermissionError as err:
            last_perm_err = err
            if attempt + 1 < retries:
                time.sleep(retry_delay_s * (attempt + 1))
        except OSError:
            return default
    else:
        if last_perm_err is not None:
            raise last_perm_err

    if raw_text is None or not raw_text.strip():
        return default

    try:
        return json.loads(raw_text)
    except json.JSONDecodeError:
        if backup_corrupt:
            try:
                bak = target.with_suffix(target.suffix + ".corrupt")
                shutil.copy2(target, bak)
            except OSError:
                pass
        return default


def quantize_floor_step(
    value: float | int | str,
    step: float | int | str | None,
    *,
    fallback_decimals: int = 6,
) -> tuple[float, str]:
    """Quantize a positive price or quantity strictly downward (ROUND_FLOOR) to exchange step/tick size."""
    try:
        dec_val = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return 0.0, "0"
    if not dec_val.is_finite() or dec_val <= 0:
        return 0.0, "0"

    dec_step: Decimal | None = None
    if step is not None:
        try:
            cand = Decimal(str(step))
            if cand.is_finite() and cand > 0:
                dec_step = cand
        except (InvalidOperation, ValueError):
            dec_step = None

    if dec_step is None:
        dec_step = Decimal(10) ** (-max(0, int(fallback_decimals)))

    units = (dec_val / dec_step).to_integral_value(rounding=ROUND_FLOOR)
    quantized = units * dec_step
    if quantized <= 0:
        return 0.0, "0"

    norm = quantized.normalize()
    text = format(norm, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".") or "0"
    return float(quantized), text


def generate_client_order_id(prefix: str = "PQ") -> str:
    """Generate an alphanumeric <=28-char idempotent clientOrderId compatible with Binance, Bybit, and OKX."""
    clean_prefix = "".join(ch for ch in str(prefix or "PQ") if ch.isalnum())[:6] or "PQ"
    ts_ms = int(time.time() * 1000)
    rand_hex = secrets.token_hex(5)
    return f"{clean_prefix}{ts_ms}{rand_hex}"[:28]

