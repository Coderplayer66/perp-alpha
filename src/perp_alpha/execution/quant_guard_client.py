"""Fail-Closed HTTP Client & Guarded Execution Bridge for QuantGuard v0.3 Gateway.

Keeps PerpAlpha strictly decoupled from QuantGuard:
- `gateway_execute` mode (recommended for CTA): sends order intents ONLY to
  `POST /api/v1/orders` (no caller quote/account/actor); QuantGuard fetches
  authoritative market data, enforces all 8 locks + HITL, and executes Paper/Testnet.
- `pretrade_gate` mode (recommended for Dual-Leg Carry): evaluates via
  `POST /api/v1/evaluate` first, delegating to `ThreeVenueExecutionBridge` ONLY on ALLOW.

Fail-Closed guarantee: any network error, timeout, 401/403/503, HOLD, or REJECT
blocks execution and NEVER falls back to direct exchange placement.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

import httpx

from perp_alpha.execution.carry_executor import LegFillReceipt
from perp_alpha.execution.maker_chaser import BookTop
from perp_alpha.execution.reconciler import ExchangePosition, ExchangeStopOrder, VenueHealth
from perp_alpha.execution.venue_bridge import ThreeVenueExecutionBridge


def _redact(text: str, token: str) -> str:
    out = str(text)
    if token and len(token) >= 4:
        out = out.replace(token, "[REDACTED]")
    return out


@dataclass(frozen=True)
class QuantGuardConfig:
    base_url: str = "http://127.0.0.1:8790"
    bearer_token: str = field(default="", repr=False)
    timeout_sec: float = 15.0
    mode: Literal["gateway_execute", "pretrade_gate"] = "gateway_execute"
    allow_unsafe_pretrade_gate: bool = False
    default_stop_loss_pct: float = 3.5
    max_retries_idempotent: int = 1

    def __post_init__(self) -> None:
        if self.mode == "pretrade_gate" and not self.allow_unsafe_pretrade_gate:
            raise ValueError(
                "PRETRADE_GATE_DISABLED: pretrade_gate uses non-authoritative simulation quotes and "
                "delegates to inner_bridge. Use mode='gateway_execute' or explicitly pass "
                "allow_unsafe_pretrade_gate=True for non-authoritative testing only."
            )


class QuantGuardError(RuntimeError):
    """Raised when QuantGuard returns a non-2xx HTTP status or transport failure."""

    def __init__(self, message: str, *, status_code: int | None = None, error_code: str = "GATEWAY_UNAVAILABLE") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class QuantGuardClient:
    """Thin, fail-closed httpx client for QuantGuard REST Gateway."""

    def __init__(
        self,
        config: QuantGuardConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        timeout = httpx.Timeout(
            connect=min(1.5, config.timeout_sec),
            read=config.timeout_sec,
            write=min(2.0, config.timeout_sec),
            pool=min(1.5, config.timeout_sec),
        )
        self._client = httpx.Client(
            base_url=config.base_url.rstrip("/"),
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def _headers(self) -> dict[str, str]:
        hdrs = {"Content-Type": "application/json"}
        if self.config.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.config.bearer_token}"
        return hdrs

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        allow_idempotent_retry: bool = False,
    ) -> dict[str, Any]:
        attempts = 1 + (max(0, int(self.config.max_retries_idempotent)) if allow_idempotent_retry else 0)
        last_exc: Exception | None = None

        for attempt in range(attempts):
            try:
                resp = self._client.request(
                    method,
                    path,
                    json=payload if payload is not None else None,
                    headers=self._headers(),
                )
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    continue
                raise QuantGuardError(
                    _redact(f"Transport error calling {path}: {exc}", self.config.bearer_token),
                    error_code="GATEWAY_UNAVAILABLE",
                ) from exc

            if resp.status_code in (502, 503, 504) and attempt + 1 < attempts:
                continue

            try:
                body = resp.json()
            except Exception:
                body = {"ok": False, "error": f"HTTP_{resp.status_code}"}

            if resp.status_code >= 400:
                err_code = str(body.get("error") or f"HTTP_{resp.status_code}") if isinstance(body, dict) else f"HTTP_{resp.status_code}"
                msg = _redact(
                    f"QuantGuard HTTP {resp.status_code} ({err_code}) on {path}",
                    self.config.bearer_token,
                )
                raise QuantGuardError(msg, status_code=resp.status_code, error_code=err_code)

            if not isinstance(body, dict):
                raise QuantGuardError(f"Unexpected non-object JSON from {path}", error_code="INVALID_RESPONSE")
            return body

        raise QuantGuardError(
            _redact(f"Gateway request failed after {attempts} attempts: {last_exc}", self.config.bearer_token),
            error_code="GATEWAY_UNAVAILABLE",
        )

    def healthz(self) -> bool:
        try:
            resp = self._client.get("/healthz")
            return resp.status_code == 200 and bool(resp.json().get("ok"))
        except Exception:
            return False

    def get_status(self) -> dict[str, Any]:
        return self._request_json("GET", "/api/status")

    def get_positions(self) -> dict[str, Any]:
        return self._request_json("GET", "/api/v1/positions")

    def get_proposal(self, proposal_id: str) -> dict[str, Any]:
        """Fetch a single HITL proposal by ID for HOLD reconciliation."""
        pid = str(proposal_id).strip()
        if not pid:
            raise ValueError("proposal_id must be non-empty")
        return self._request_json("GET", f"/api/v1/proposals?proposal_id={pid}")

    def list_proposals(self, *, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        """List HITL proposals from QuantGuard (optional status filter)."""
        params = [f"limit={max(1, min(100, int(limit)))}"]
        if status:
            params.append(f"status={status.strip().upper()}")
        return self._request_json("GET", f"/api/v1/proposals?{'&'.join(params)}")

    def place_order(
        self,
        *,
        venue: str,
        symbol: str,
        side: str,
        order_type: str,
        notional_usd: float,
        leverage: int,
        reduce_only: bool,
        stop_loss_price: float | None,
        limit_price: float | None,
        client_order_id: str,
        margin_mode: str = "isolated",
        reason: str = "",
    ) -> dict[str, Any]:
        # Intentionally omit `actor`, `quote`, and `account` — QuantGuard enforces authoritative server state.
        payload: dict[str, Any] = {
            "venue": venue.strip().lower().split(":")[0],
            "symbol": symbol.strip().upper(),
            "side": side.strip().upper(),
            "order_type": "market" if order_type.strip().upper() == "MARKET" else "limit",
            "notional_usd": float(notional_usd),
            "leverage": int(leverage),
            "margin_mode": margin_mode.strip().lower(),
            "reduce_only": bool(reduce_only),
            "client_order_id": str(client_order_id).strip(),
            "reason": str(reason).strip(),
        }
        if stop_loss_price is not None:
            payload["stop_loss_price"] = float(stop_loss_price)
        if limit_price is not None:
            payload["limit_price"] = float(limit_price)

        return self._request_json(
            "POST",
            "/api/v1/orders",
            payload=payload,
            allow_idempotent_retry=bool(payload["client_order_id"]),
        )

    def evaluate_only(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/api/v1/evaluate", payload=payload, allow_idempotent_retry=False)

    def engage_kill_switch(self, *, reason: str) -> dict[str, Any]:
        return self._request_json(
            "POST",
            "/api/v1/kill",
            payload={"confirm": "KILL", "reason": str(reason).strip() or "PERP_ALPHA_SYNC_KILL"},
            allow_idempotent_retry=False,
        )


class GuardedExecutionBridge:
    """Drop-in bridge decorator routing PerpAlpha orders through QuantGuard (Fail-Closed)."""

    def __init__(
        self,
        *,
        client: QuantGuardClient,
        kill_switch_path: Path,
        inner_bridge: ThreeVenueExecutionBridge | None = None,
        max_leverage: int = 2,
        on_hitl_hold: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.client = client
        self.kill_switch_path = Path(kill_switch_path)
        self.inner_bridge = inner_bridge
        self.max_leverage = max(1, min(3, int(max_leverage)))
        self.on_hitl_hold = on_hitl_hold
        self._pending_holds: dict[tuple[str, str], str] = {}

    @property
    def pending_holds(self) -> dict[tuple[str, str], str]:
        """Read-only snapshot of (venue, symbol) -> proposal_id currently paused on HOLD."""
        return dict(self._pending_holds)

    def has_pending_hold(self, venue: str, symbol: str) -> str | None:
        return self._pending_holds.get((venue.strip().lower().split(":")[0], symbol.strip().upper()))

    def reconcile_pending_holds(self) -> list[dict[str, Any]]:
        """Poll QuantGuard for each pending HOLD proposal; unlock symbol once terminal."""
        terminal_statuses = {"APPROVED", "REJECTED", "EXPIRED", "APPROVED_BUT_REVALIDATION_FAILED"}
        events: list[dict[str, Any]] = []
        for key, pid in list(self._pending_holds.items()):
            venue, symbol = key
            try:
                doc = self.client.get_proposal(pid)
            except QuantGuardError as exc:
                events.append(
                    {
                        "venue": venue,
                        "symbol": symbol,
                        "proposal_id": pid,
                        "status": "UNREACHABLE",
                        "unlocked": False,
                        "error": str(exc),
                    }
                )
                continue

            prop = doc.get("proposal") if isinstance(doc.get("proposal"), dict) else {}
            status = str(prop.get("status") or "UNKNOWN").upper()
            if status in terminal_statuses:
                self._pending_holds.pop(key, None)
                events.append(
                    {
                        "venue": venue,
                        "symbol": symbol,
                        "proposal_id": pid,
                        "status": status,
                        "executed": prop.get("executed_at") is not None,
                        "decided_by": prop.get("decided_by"),
                        "unlocked": True,
                    }
                )
            else:
                events.append(
                    {
                        "venue": venue,
                        "symbol": symbol,
                        "proposal_id": pid,
                        "status": status,
                        "executed": False,
                        "unlocked": False,
                    }
                )
        return events

    def _sync_local_kill_switch(self, reason: str) -> None:
        self.kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.kill_switch_path.write_text(f"{stamp} QUANT_GUARD_SYNC: {reason}\n", encoding="utf-8")

    def get_book_top(self, venue: str, symbol: str) -> BookTop:
        if self.inner_bridge is not None:
            return self.inner_bridge.get_book_top(venue, symbol)
        raise RuntimeError("No inner_bridge configured for local get_book_top()")

    def place_emergency_stop(
        self,
        venue: str,
        symbol: str,
        side: str,
        quantity: float,
        stop_price: float,
    ) -> bool:
        if self.inner_bridge is not None:
            return self.inner_bridge.place_emergency_stop(venue, symbol, side, quantity, stop_price)
        return False

    def place_carry_leg_order(
        self,
        venue: str,
        symbol: str,
        side: str,
        order_type: str,
        quantity: float,
        limit_price: float | None,
        reduce_only: bool,
        client_order_id: str,
        *,
        stop_loss_price: float | None = None,
        ref_price: float | None = None,
        quote: dict[str, Any] | None = None,
    ) -> LegFillReceipt:
        """Fail-closed order placement matching `DualLegCarryExecutor.place_order_fn`."""
        v = venue.strip().lower().split(":")[0]
        sym = symbol.strip().upper()
        sd = side.strip().upper()

        # If local KILL_SWITCH is active on a non-reduce_only order, sync to QuantGuard and block.
        if (not reduce_only) and self.kill_switch_path.exists():
            try:
                self.client.engage_kill_switch(reason="PERP_ALPHA_LOCAL_KILL_SWITCH_ACTIVE")
            except QuantGuardError:
                pass
            return LegFillReceipt(ok=False, exchange_order_id="", filled_qty=0.0, avg_price=0.0, fee_usd=0.0, error="KILL_SWITCH_ACTIVE")

        # HOLD guard: pause new opens on (venue, symbol) while a HITL proposal is awaiting decision.
        # Protective reduce_only exits ALWAYS bypass this pause.
        if not reduce_only:
            pending_pid = self._pending_holds.get((v, sym))
            if pending_pid:
                return LegFillReceipt(
                    ok=False,
                    exchange_order_id=pending_pid,
                    filled_qty=0.0,
                    avg_price=0.0,
                    fee_usd=0.0,
                    error=f"SYMBOL_HOLD_PENDING:{pending_pid}",
                )

        px_ref = limit_price if (limit_price is not None and limit_price > 0) else ref_price
        if px_ref is None or not math.isfinite(px_ref) or px_ref <= 0 or not math.isfinite(quantity) or quantity <= 0:
            return LegFillReceipt(
                ok=False,
                exchange_order_id="",
                filled_qty=0.0,
                avg_price=0.0,
                fee_usd=0.0,
                error="INVALID_INPUT:positive_quantity_and_price_required",
            )
        notional_usd = float(quantity) * float(px_ref)

        sl_px = stop_loss_price
        if (not reduce_only) and sl_px is None:
            sl_frac = max(0.005, float(self.client.config.default_stop_loss_pct) / 100.0)
            sl_px = round(px_ref * (1.0 - sl_frac if sd == "BUY" else 1.0 + sl_frac), 6)

        if self.client.config.mode == "pretrade_gate":
            return self._run_pretrade_gate(
                venue=v,
                symbol=sym,
                side=sd,
                order_type=order_type,
                quantity=quantity,
                notional_usd=notional_usd,
                limit_price=limit_price,
                stop_loss_price=sl_px,
                reduce_only=reduce_only,
                client_order_id=client_order_id,
                quote=quote,
            )

        # Default: gateway_execute -> POST /api/v1/orders
        try:
            resp = self.client.place_order(
                venue=v,
                symbol=sym,
                side=sd,
                order_type=order_type,
                notional_usd=notional_usd,
                leverage=self.max_leverage,
                reduce_only=reduce_only,
                stop_loss_price=sl_px,
                limit_price=limit_price if order_type.strip().upper() != "MARKET" else None,
                client_order_id=client_order_id,
                reason=f"perp_alpha:{v}:{sym}",
            )
        except QuantGuardError as exc:
            return LegFillReceipt(
                ok=False,
                exchange_order_id="",
                filled_qty=0.0,
                avg_price=0.0,
                fee_usd=0.0,
                error=f"{exc.error_code}:{exc}",
            )

        decision = resp.get("decision") or {}
        action = str(decision.get("action") or "")
        reason_code = str(decision.get("reason_code") or "")
        execution = resp.get("execution") or {}

        if action == "HOLD_FOR_HUMAN_APPROVAL":
            prop_id = str(decision.get("proposal_id") or "")
            if prop_id:
                self._pending_holds[(v, sym)] = prop_id
            if self.on_hitl_hold is not None:
                try:
                    self.on_hitl_hold(decision)
                except Exception:
                    pass
            return LegFillReceipt(
                ok=False,
                exchange_order_id=prop_id,
                filled_qty=0.0,
                avg_price=0.0,
                fee_usd=0.0,
                error=f"HOLD_FOR_HUMAN_APPROVAL:{prop_id}",
            )

        if reason_code == "KILL_SWITCH_ACTIVE":
            self._sync_local_kill_switch(str(decision.get("message") or "KILL_SWITCH_ACTIVE"))

        # Idempotent replay may have decision=None and execution populated
        if execution and execution.get("ok") and str(execution.get("status")) == "FILLED":
            fill_px = float(execution.get("fill_price") or px_ref)
            exec_notional = float(execution.get("notional_usd") or notional_usd)
            filled_qty = exec_notional / fill_px if fill_px > 0 else float(quantity)
            fee_bps = 2.0 if "MAKER" in order_type.upper() else 5.0
            fee_usd = round(exec_notional * fee_bps * 1e-4, 6)
            return LegFillReceipt(
                ok=True,
                exchange_order_id=str(execution.get("order_id") or client_order_id),
                filled_qty=filled_qty,
                avg_price=fill_px,
                fee_usd=fee_usd,
            )

        if execution and execution.get("ok") and str(execution.get("status")) == "RESTING":
            return LegFillReceipt(
                ok=True,
                exchange_order_id=str(execution.get("order_id") or client_order_id),
                filled_qty=0.0,
                avg_price=float(limit_price or px_ref),
                fee_usd=0.0,
            )

        err_label = reason_code or str(execution.get("status") or resp.get("error") or "REJECTED")
        return LegFillReceipt(
            ok=False,
            exchange_order_id="",
            filled_qty=0.0,
            avg_price=0.0,
            fee_usd=0.0,
            error=f"REJECT:{err_label}",
        )

    def _run_pretrade_gate(
        self,
        *,
        venue: str,
        symbol: str,
        side: str,
        order_type: str,
        quantity: float,
        notional_usd: float,
        limit_price: float | None,
        stop_loss_price: float | None,
        reduce_only: bool,
        client_order_id: str,
        quote: dict[str, Any] | None,
    ) -> LegFillReceipt:
        if self.inner_bridge is None:
            return LegFillReceipt(ok=False, exchange_order_id="", filled_qty=0.0, avg_price=0.0, fee_usd=0.0, error="MISSING_INNER_BRIDGE")

        px = float(limit_price or (notional_usd / quantity))
        q_payload = quote or {"bid": px * 0.9999, "ask": px * 1.0001, "last": px, "funding_rate_8h": 0.0}
        eval_body: dict[str, Any] = {
            "venue": venue,
            "symbol": symbol,
            "side": side,
            "order_type": "market" if order_type.strip().upper() == "MARKET" else "limit",
            "notional_usd": notional_usd,
            "leverage": self.max_leverage,
            "margin_mode": "isolated",
            "reduce_only": reduce_only,
            "stop_loss_price": stop_loss_price,
            "limit_price": limit_price if order_type.strip().upper() != "MARKET" else None,
            "simulate": False,
            "quote": q_payload,
            "account": {"equity_usd": 10_000.0, "daily_pnl_pct": 0.0},
        }
        try:
            resp = self.client.evaluate_only(eval_body)
        except QuantGuardError as exc:
            return LegFillReceipt(ok=False, exchange_order_id="", filled_qty=0.0, avg_price=0.0, fee_usd=0.0, error=f"{exc.error_code}:{exc}")

        dec = resp.get("decision") or {}
        action = str(dec.get("action") or "")
        reason_code = str(dec.get("reason_code") or "")

        if action == "HOLD_FOR_HUMAN_APPROVAL":
            prop_id = str(dec.get("proposal_id") or "")
            if self.on_hitl_hold is not None:
                try:
                    self.on_hitl_hold(dec)
                except Exception:
                    pass
            return LegFillReceipt(ok=False, exchange_order_id=prop_id, filled_qty=0.0, avg_price=0.0, fee_usd=0.0, error=f"HOLD_FOR_HUMAN_APPROVAL:{prop_id}")

        if reason_code == "KILL_SWITCH_ACTIVE":
            self._sync_local_kill_switch(str(dec.get("message") or "KILL_SWITCH_ACTIVE"))

        if action not in ("ALLOW", "ALLOW_REDUCE_ONLY_ESCAPE"):
            return LegFillReceipt(ok=False, exchange_order_id="", filled_qty=0.0, avg_price=0.0, fee_usd=0.0, error=f"REJECT:{reason_code}")

        return self.inner_bridge.place_carry_leg_order(
            venue=venue,
            symbol=symbol,
            side=side,
            order_type=order_type,
            quantity=quantity,
            limit_price=limit_price,
            reduce_only=reduce_only,
            client_order_id=client_order_id,
        )

    def fetch_exchange_snapshot(
        self,
        venues: tuple[str, ...] = ("binance", "bybit", "okx"),
    ) -> tuple[list[ExchangePosition], list[ExchangeStopOrder], list[VenueHealth]]:
        """Fetch Paper/Testnet positions & open stops from QuantGuard for `reconciler.py`."""
        if self.client.config.mode == "pretrade_gate" and self.inner_bridge is not None:
            return self.inner_bridge.fetch_exchange_snapshot(venues=venues)

        data = self.client.get_positions()
        positions: list[ExchangePosition] = []
        stops: list[ExchangeStopOrder] = []

        for raw_p in data.get("positions") or []:
            qty = abs(float(raw_p.get("qty") or 0.0))
            if qty <= 1e-12:
                continue
            raw_side = str(raw_p.get("side") or "BUY").upper()
            pos_side = "LONG" if raw_side in ("BUY", "LONG") else "SHORT"
            entry = float(raw_p.get("entry_price") or 0.0)
            positions.append(
                ExchangePosition(
                    venue=str(raw_p.get("venue") or "").lower(),
                    symbol=str(raw_p.get("symbol") or "").upper(),
                    side=pos_side,
                    quantity=qty,
                    entry_price=entry,
                    mark_price=entry,
                    strategy_tag="cta",
                )
            )

        for raw_s in data.get("open_stops") or []:
            qty = abs(float(raw_s.get("qty") or 0.0))
            if qty <= 1e-12:
                continue
            stops.append(
                ExchangeStopOrder(
                    venue=str(raw_s.get("venue") or "").lower(),
                    symbol=str(raw_s.get("symbol") or "").upper(),
                    side=str(raw_s.get("side") or "SELL").upper(),
                    quantity=qty,
                    stop_price=float(raw_s.get("trigger_price") or 0.0),
                    reduce_only=True,
                )
            )

        health = [VenueHealth(venue=v, equity_usd=10_000.0, maint_margin_ratio=0.0) for v in venues]
        return positions, stops, health
