"""Crash-safe SQLite WAL transactional state store & idempotent order state machine.

Replaces fragile JSON file persistence so VPS restarts, network drops, or OOM kills
cannot produce duplicate orders or corrupted position state.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VALID_ORDER_STATES = frozenset({"PENDING", "ACK", "PARTIAL", "FILLED", "CANCELED", "REJECTED"})
TERMINAL_ORDER_STATES = frozenset({"FILLED", "CANCELED", "REJECTED"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class ExecutionStateStore:
    """SQLite WAL store for orders, live positions, carry pairs, and audit events."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    client_order_id TEXT PRIMARY KEY,
                    venue TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    strategy TEXT NOT NULL,
                    side TEXT NOT NULL,
                    order_type TEXT NOT NULL,
                    quantity REAL NOT NULL,
                    limit_price REAL,
                    filled_qty REAL NOT NULL DEFAULT 0.0,
                    avg_fill_price REAL NOT NULL DEFAULT 0.0,
                    fee_usd REAL NOT NULL DEFAULT 0.0,
                    status TEXT NOT NULL,
                    exchange_order_id TEXT DEFAULT '',
                    reduce_only INTEGER NOT NULL DEFAULT 0,
                    created_utc TEXT NOT NULL,
                    updated_utc TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS carry_pairs (
                    pair_id TEXT PRIMARY KEY,
                    symbol TEXT NOT NULL,
                    mode TEXT NOT NULL,              -- CROSS_VENUE_PERP | UTA_SPOT_PERP
                    long_venue TEXT NOT NULL,
                    short_venue TEXT NOT NULL,
                    notional_usd REAL NOT NULL,
                    long_qty REAL NOT NULL,
                    short_qty REAL NOT NULL,
                    long_entry_px REAL NOT NULL,
                    short_entry_px REAL NOT NULL,
                    status TEXT NOT NULL,            -- OPENING | HEDGED | LEGGING_RECOVERY | CLOSING | CLOSED
                    opened_utc TEXT NOT NULL,
                    updated_utc TEXT NOT NULL,
                    funding_earned_usd REAL NOT NULL DEFAULT 0.0,
                    fees_paid_usd REAL NOT NULL DEFAULT 0.0,
                    meta_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )

    def create_order_idempotent(
        self,
        *,
        client_order_id: str,
        venue: str,
        symbol: str,
        strategy: str,
        side: str,
        order_type: str,
        quantity: float,
        limit_price: float | None = None,
        reduce_only: bool = False,
        meta: dict[str, Any] | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Insert a new PENDING order idempotently.

        Returns (created_new, order_row). If client_order_id already exists,
        returns (False, existing_row) — preventing duplicate exchange submission.
        """
        now = _utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                "SELECT * FROM orders WHERE client_order_id = ?",
                (client_order_id,),
            )
            existing = cur.fetchone()
            if existing is not None:
                return False, dict(existing)

            conn.execute(
                """
                INSERT INTO orders (
                    client_order_id, venue, symbol, strategy, side, order_type,
                    quantity, limit_price, status, reduce_only, created_utc, updated_utc, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?)
                """,
                (
                    client_order_id,
                    venue.lower(),
                    symbol.upper(),
                    strategy,
                    side.upper(),
                    order_type.upper(),
                    float(quantity),
                    float(limit_price) if limit_price is not None else None,
                    1 if reduce_only else 0,
                    now,
                    now,
                    json.dumps(meta or {}, ensure_ascii=False),
                ),
            )
            row = conn.execute(
                "SELECT * FROM orders WHERE client_order_id = ?",
                (client_order_id,),
            ).fetchone()
            return True, dict(row)

    def transition_order(
        self,
        client_order_id: str,
        new_status: str,
        *,
        exchange_order_id: str | None = None,
        filled_qty: float | None = None,
        avg_fill_price: float | None = None,
        fee_usd: float | None = None,
    ) -> dict[str, Any]:
        """Atomically transition order status while forbidding regression from terminal states."""
        st = new_status.upper()
        if st not in VALID_ORDER_STATES:
            raise ValueError(f"Invalid order status: {new_status}")
        now = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM orders WHERE client_order_id = ?",
                (client_order_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown client_order_id: {client_order_id}")
            old_status = str(row["status"])
            if old_status in TERMINAL_ORDER_STATES and old_status != st:
                raise RuntimeError(f"Illegal transition from terminal state {old_status} -> {st}")

            conn.execute(
                """
                UPDATE orders
                   SET status = ?,
                       exchange_order_id = COALESCE(?, exchange_order_id),
                       filled_qty = COALESCE(?, filled_qty),
                       avg_fill_price = COALESCE(?, avg_fill_price),
                       fee_usd = COALESCE(?, fee_usd),
                       updated_utc = ?
                 WHERE client_order_id = ?
                """,
                (st, exchange_order_id, filled_qty, avg_fill_price, fee_usd, now, client_order_id),
            )
            updated = conn.execute(
                "SELECT * FROM orders WHERE client_order_id = ?",
                (client_order_id,),
            ).fetchone()
            return dict(updated)

    def upsert_carry_pair(self, pair: dict[str, Any]) -> None:
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO carry_pairs (
                    pair_id, symbol, mode, long_venue, short_venue, notional_usd,
                    long_qty, short_qty, long_entry_px, short_entry_px,
                    status, opened_utc, updated_utc, funding_earned_usd, fees_paid_usd, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(pair_id) DO UPDATE SET
                    long_qty = excluded.long_qty,
                    short_qty = excluded.short_qty,
                    status = excluded.status,
                    updated_utc = excluded.updated_utc,
                    funding_earned_usd = excluded.funding_earned_usd,
                    fees_paid_usd = excluded.fees_paid_usd,
                    meta_json = excluded.meta_json
                """,
                (
                    str(pair["pair_id"]),
                    str(pair["symbol"]).upper(),
                    str(pair["mode"]),
                    str(pair["long_venue"]).lower(),
                    str(pair["short_venue"]).lower(),
                    float(pair["notional_usd"]),
                    float(pair["long_qty"]),
                    float(pair["short_qty"]),
                    float(pair["long_entry_px"]),
                    float(pair["short_entry_px"]),
                    str(pair["status"]),
                    str(pair.get("opened_utc") or now),
                    now,
                    float(pair.get("funding_earned_usd") or 0.0),
                    float(pair.get("fees_paid_usd") or 0.0),
                    json.dumps(pair.get("meta") or {}, ensure_ascii=False),
                ),
            )

    def list_active_carry_pairs(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM carry_pairs WHERE status != 'CLOSED' ORDER BY opened_utc ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def append_audit(self, event_type: str, severity: str, payload: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (ts_utc, event_type, severity, payload_json) VALUES (?, ?, ?, ?)",
                (_utc_now_iso(), event_type, severity.upper(), json.dumps(payload, ensure_ascii=False)),
            )
