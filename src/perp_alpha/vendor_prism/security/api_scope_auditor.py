"""交易所 API 提币权限红灯拦截器与实盘失控刷单/肥手指断路器。"""

from __future__ import annotations

import math
import threading
import time
import urllib.parse
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from perp_alpha.vendor_prism.broker.base import BrokerError
from perp_alpha.vendor_prism.io_utils import ensure_utc
from perp_alpha.vendor_prism.paths import KILL_SWITCH_PATH
from perp_alpha.vendor_prism.security.audit_chain import TamperEvidentAuditChain
from perp_alpha.vendor_prism.venues.base import TransportFn, decode_transport_result, make_json_transport
from perp_alpha.vendor_prism.venues.binance_client import DEFAULT_BINANCE_BASE_URL, binance_hmac_sha256
from perp_alpha.vendor_prism.venues.bybit_client import DEFAULT_BYBIT_BASE_URL, bybit_v5_hmac_sha256
from perp_alpha.vendor_prism.venues.okx_client import DEFAULT_OKX_BASE_URL, format_okx_timestamp, okx_sign_base64


def _is_truthy_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on", "enabled"}
    return False


def _record_scope_audit(
    audit_chain: TamperEvidentAuditChain | None,
    event: str,
    severity: str,
    details: dict[str, Any],
) -> None:
    if audit_chain is None:
        return
    try:
        audit_chain.append(event, severity, details)
    except Exception:  # noqa: BLE001
        pass


def _audit_binance_payload(payload: Any, *, fallback_used: bool = False) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": "Binance 权限返回结构无效，拒绝解锁实盘",
            "permissions": {},
        }
    if "code" in payload and isinstance(payload.get("code"), int) and payload["code"] < 0:
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": f"Binance API 权限校验报错 ({payload['code']}): {payload.get('msg')}",
            "permissions": {},
        }
    if "enableWithdrawals" not in payload and "canWithdraw" not in payload:
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": "Binance 权限载荷缺少显式提币权限字段 (enableWithdrawals / canWithdraw)，按 Fail-Closed 阻断实盘",
            "permissions": {},
        }

    withdraw_flag = _is_truthy_flag(payload.get("enableWithdrawals")) or _is_truthy_flag(
        payload.get("canWithdraw")
    )
    transfer_flag = _is_truthy_flag(payload.get("enableInternalTransfer")) or _is_truthy_flag(
        payload.get("permitsUniversalTransfer")
    )
    if withdraw_flag or transfer_flag:
        flags = []
        if withdraw_flag:
            flags.append("enableWithdrawals")
        if _is_truthy_flag(payload.get("enableInternalTransfer")):
            flags.append("enableInternalTransfer")
        if _is_truthy_flag(payload.get("permitsUniversalTransfer")):
            flags.append("permitsUniversalTransfer")
        return {
            "safe_for_live": False,
            "withdraw_enabled": True,
            "reason": f"Binance API 密钥开启了高危提币/划转权限 ({', '.join(flags)})，强制阻断实盘解锁",
            "permissions": {
                "enableWithdrawals": withdraw_flag,
                "enableInternalTransfer": _is_truthy_flag(payload.get("enableInternalTransfer")),
                "permitsUniversalTransfer": _is_truthy_flag(payload.get("permitsUniversalTransfer")),
                "enableSpotAndMarginTrading": _is_truthy_flag(
                    payload.get("enableSpotAndMarginTrading")
                ),
                "enableReading": _is_truthy_flag(payload.get("enableReading")),
            },
        }

    note = (
        "Binance /sapi 权限接口受限，已验证只读账户接口正常且无提币权限标志"
        if fallback_used
        else "Binance API 权限核验通过：未开启提币/资金划转权限"
    )
    return {
        "safe_for_live": True,
        "withdraw_enabled": False,
        "reason": note,
        "permissions": {
            "enableWithdrawals": False,
            "enableInternalTransfer": False,
            "permitsUniversalTransfer": False,
            "enableSpotAndMarginTrading": _is_truthy_flag(
                payload.get("enableSpotAndMarginTrading")
            ),
            "enableReading": _is_truthy_flag(payload.get("enableReading", True)),
            "canTrade": _is_truthy_flag(payload.get("canTrade")),
            "ipRestrict": _is_truthy_flag(payload.get("ipRestrict")),
        },
    }


def _audit_bybit_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": "Bybit 权限返回结构无效，拒绝解锁实盘",
            "permissions": {},
        }
    if "retCode" in payload:
        try:
            ret_code = int(payload["retCode"])
        except (TypeError, ValueError):
            ret_code = -1
        if ret_code != 0:
            return {
                "safe_for_live": False,
                "withdraw_enabled": False,
                "reason": f"Bybit API 权限校验报错 ({ret_code}): {payload.get('retMsg')}",
                "permissions": {},
            }

    result = payload.get("result") if isinstance(payload.get("result"), dict) else payload
    perms = result.get("permissions") if isinstance(result.get("permissions"), dict) else result
    raw_wallet = perms.get("Wallet") if "Wallet" in perms else perms.get("wallet")
    if isinstance(raw_wallet, str):
        wallet_items = [x.strip() for x in raw_wallet.split(",") if x.strip()]
    elif isinstance(raw_wallet, (list, tuple)):
        wallet_items = [str(x).strip() for x in raw_wallet if str(x).strip()]
    else:
        wallet_items = []

    dangerous_wallet = [
        item
        for item in wallet_items
        if any(tok in item.lower() for tok in ("withdraw", "submembertransfer", "transfer"))
    ]
    if dangerous_wallet:
        return {
            "safe_for_live": False,
            "withdraw_enabled": True,
            "reason": f"Bybit API 密钥开启了 Wallet 提币/划转权限 ({', '.join(dangerous_wallet)})，强制阻断实盘解锁",
            "permissions": {
                "Wallet": wallet_items,
                "Spot": perms.get("Spot", []),
                "ContractTrade": perms.get("ContractTrade", []),
                "readOnly": result.get("readOnly"),
            },
        }

    return {
        "safe_for_live": True,
        "withdraw_enabled": False,
        "reason": "Bybit API 权限核验通过：Wallet 提币与划转权限均未开启",
        "permissions": {
            "Wallet": wallet_items,
            "Spot": perms.get("Spot", []),
            "ContractTrade": perms.get("ContractTrade", []),
            "readOnly": result.get("readOnly"),
        },
    }


def _audit_okx_payload(payload: Any) -> dict[str, Any]:
    row: dict[str, Any] | None = None
    if isinstance(payload, dict):
        if "code" in payload and str(payload.get("code", "0")).strip() != "0":
            return {
                "safe_for_live": False,
                "withdraw_enabled": False,
                "reason": f"OKX API 权限校验报错 ({payload.get('code')}): {payload.get('msg')}",
                "permissions": {},
            }
        data = payload.get("data")
        if isinstance(data, list) and data and isinstance(data[0], dict):
            row = data[0]
        elif isinstance(data, dict):
            row = data
        elif "perm" in payload or "perms" in payload:
            row = payload
    elif isinstance(payload, list) and payload and isinstance(payload[0], dict):
        row = payload[0]

    if row is None:
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": "OKX 权限返回结构无效，拒绝解锁实盘",
            "permissions": {},
        }

    raw_perm = row.get("perm") if "perm" in row else row.get("perms")
    if isinstance(raw_perm, str):
        perm_tokens = [x.strip() for x in raw_perm.split(",") if x.strip()]
    elif isinstance(raw_perm, (list, tuple)):
        perm_tokens = [str(x).strip() for x in raw_perm if str(x).strip()]
    else:
        perm_tokens = []

    dangerous = [p for p in perm_tokens if "withdraw" in p.lower() or "transfer" in p.lower()]
    if dangerous:
        return {
            "safe_for_live": False,
            "withdraw_enabled": True,
            "reason": f"OKX API 密钥开启了高危提币权限 ({', '.join(dangerous)})，强制阻断实盘解锁",
            "permissions": {"perm": perm_tokens, "acctLv": row.get("acctLv")},
        }

    return {
        "safe_for_live": True,
        "withdraw_enabled": False,
        "reason": "OKX API 权限核验通过：未包含 withdraw 提币权限",
        "permissions": {"perm": perm_tokens, "acctLv": row.get("acctLv")},
    }


def _fetch_binance_permissions(
    *,
    api_key: str,
    api_secret: str,
    base_url: str,
    transport: TransportFn,
    timeout: float,
) -> dict[str, Any]:
    clean_base = str(base_url or DEFAULT_BINANCE_BASE_URL).strip().rstrip("/")

    def _signed_get(path: str) -> Any:
        ts_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        qs = urllib.parse.urlencode([("recvWindow", 5000), ("timestamp", ts_ms)])
        sig = binance_hmac_sha256(qs, api_secret)
        url = f"{clean_base}{path}?{qs}&signature={sig}"
        raw = transport("GET", url, {"X-MBX-APIKEY": api_key}, None, timeout)
        return decode_transport_result(raw, "Binance API Scope")

    try:
        payload = _signed_get("/sapi/v1/account/apiRestrictions")
        return _audit_binance_payload(payload, fallback_used=False)
    except BrokerError as err:
        if err.category == "auth":
            return {
                "safe_for_live": False,
                "withdraw_enabled": False,
                "reason": f"Binance 鉴权失败，无法完成权限核验: {err}",
                "permissions": {},
            }
        # 仅允许降级至包含显式 canWithdraw 字段的现货 /api/v3/account；合约 /fapi/v2/account 不含提币标志，严禁盲目放行！
        if "fapi." in clean_base.lower():
            return {
                "safe_for_live": False,
                "withdraw_enabled": False,
                "reason": "Binance /sapi 权限接口不可达且合约域名不含提币权限校验字段，按 Fail-Closed 拒绝自动放行实盘",
                "permissions": {},
            }
        try:
            acct_payload = _signed_get("/api/v3/account")
            if not isinstance(acct_payload, dict) or "canWithdraw" not in acct_payload:
                return {
                    "safe_for_live": False,
                    "withdraw_enabled": False,
                    "reason": "Binance 降级账户接口缺少 canWithdraw 权限字段，拒绝解锁实盘",
                    "permissions": {},
                }
            return _audit_binance_payload(acct_payload, fallback_used=True)
        except Exception as fb_err:  # noqa: BLE001
            return {
                "safe_for_live": False,
                "withdraw_enabled": False,
                "reason": f"Binance 权限接口与只读账户接口均校验失败: {fb_err}",
                "permissions": {},
            }
    except Exception as err:  # noqa: BLE001
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": f"Binance 权限接口请求异常: {err}",
            "permissions": {},
        }


def _fetch_bybit_permissions(
    *,
    api_key: str,
    api_secret: str,
    base_url: str,
    transport: TransportFn,
    timeout: float,
) -> dict[str, Any]:
    clean_base = str(base_url or DEFAULT_BYBIT_BASE_URL).strip().rstrip("/")
    ts_ms = str(int(datetime.now(timezone.utc).timestamp() * 1000))
    recv_window = "5000"
    sign = bybit_v5_hmac_sha256(ts_ms, api_key, recv_window, "", api_secret)
    headers = {
        "X-BAPI-API-KEY": api_key,
        "X-BAPI-TIMESTAMP": ts_ms,
        "X-BAPI-RECV-WINDOW": recv_window,
        "X-BAPI-SIGN": sign,
    }
    url = f"{clean_base}/v5/user/query-api"
    try:
        raw = transport("GET", url, headers, None, timeout)
        payload = decode_transport_result(raw, "Bybit API Scope")
        return _audit_bybit_payload(payload)
    except Exception as err:  # noqa: BLE001
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": f"Bybit 权限接口请求失败: {err}",
            "permissions": {},
        }


def _fetch_okx_permissions(
    *,
    api_key: str,
    api_secret: str,
    passphrase: str,
    base_url: str,
    transport: TransportFn,
    timeout: float,
) -> dict[str, Any]:
    clean_base = str(base_url or DEFAULT_OKX_BASE_URL).strip().rstrip("/")
    req_path = "/api/v5/account/config"
    ts_iso = format_okx_timestamp(datetime.now(timezone.utc))
    sign = okx_sign_base64(ts_iso, "GET", req_path, "", api_secret)
    headers = {
        "Content-Type": "application/json",
        "OK-ACCESS-KEY": api_key,
        "OK-ACCESS-SIGN": sign,
        "OK-ACCESS-TIMESTAMP": ts_iso,
        "OK-ACCESS-PASSPHRASE": passphrase,
    }
    url = f"{clean_base}{req_path}"
    try:
        raw = transport("GET", url, headers, None, timeout)
        payload = decode_transport_result(raw, "OKX API Scope")
        return _audit_okx_payload(payload)
    except Exception as err:  # noqa: BLE001
        return {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "reason": f"OKX 权限接口请求失败: {err}",
            "permissions": {},
        }


def audit_exchange_api_permissions(
    venue: str,
    *,
    api_key: str = "",
    api_secret: str = "",
    passphrase: str = "",
    base_url: str = "",
    permissions_payload: Any = None,
    transport: TransportFn | None = None,
    timeout: float = 8.0,
    audit_chain: TamperEvidentAuditChain | None = None,
) -> dict[str, Any]:
    """核验交易所实盘 API 权限，一旦发现提币/转账权限开启则立即红灯阻断。"""
    norm_venue = str(venue or "").strip().lower()
    checked_at = datetime.now(timezone.utc).isoformat()

    from perp_alpha.vendor_prism.runtime_config import VENUE_PRESETS, is_tradfi_venue

    if norm_venue not in VENUE_PRESETS:
        res = {
            "safe_for_live": False,
            "withdraw_enabled": False,
            "scope_verifiable": False,
            "verification_mode": "unsupported",
            "venue": norm_venue,
            "reason": f"未知交易渠道，拒绝解锁实盘: {venue}",
            "permissions": {},
            "checked_at_utc": checked_at,
        }
        _record_scope_audit(audit_chain, "API_SCOPE_AUDIT", "WARNING", res)
        return res

    is_tradfi_broker = is_tradfi_venue(norm_venue)

    if permissions_payload is not None:
        if norm_venue == "binance":
            core = _audit_binance_payload(permissions_payload)
        elif norm_venue == "bybit":
            core = _audit_bybit_payload(permissions_payload)
        elif norm_venue == "okx":
            core = _audit_okx_payload(permissions_payload)
        else:
            # schwab / ibkr 若显式传入自定义权限载荷也做防御性检查，同时诚实标注无远程权限自省
            if isinstance(permissions_payload, dict) and (
                _is_truthy_flag(permissions_payload.get("enableWithdrawals"))
                or _is_truthy_flag(permissions_payload.get("withdraw"))
                or _is_truthy_flag(permissions_payload.get("allowWithdraw"))
            ):
                core = {
                    "safe_for_live": False,
                    "withdraw_enabled": True,
                    "scope_verifiable": False,
                    "verification_mode": "broker_oauth_session",
                    "reason": f"{norm_venue.upper()} 载荷包含提款权限标志，强制阻断实盘",
                    "permissions": dict(permissions_payload),
                }
            else:
                core = {
                    "safe_for_live": True,
                    "withdraw_enabled": False,
                    "scope_verifiable": False,
                    "verification_mode": "broker_oauth_session",
                    "reason": (
                        f"{norm_venue.upper()} 采用券商 OAuth/会话鉴权，无远程提款权限自省接口"
                        "（scope_verifiable=False）；本地载荷未见危险标志，实盘由安全金库与资金上限门禁保护"
                    ),
                    "permissions": (
                        dict(permissions_payload) if isinstance(permissions_payload, dict) else {}
                    ),
                }
    elif is_tradfi_broker:
        core = {
            "safe_for_live": True,
            "withdraw_enabled": False,
            "scope_verifiable": False,
            "verification_mode": "broker_oauth_session",
            "reason": (
                f"{norm_venue.upper()} 采用券商 OAuth/本地网关会话鉴权，券商 API 不支持远程查询提款权限范围"
                "（scope_verifiable=False）；实盘准入依赖安全金库解封与资金上限门禁"
            ),
            "permissions": {
                "scope_verifiable": False,
                "verification_mode": "broker_oauth_session",
            },
        }
    else:
        has_mock_transport = transport is not None
        eff_key = str(api_key or "").strip() or ("mock-key" if has_mock_transport else "")
        eff_secret = str(api_secret or "").strip() or ("mock-secret" if has_mock_transport else "")
        eff_passphrase = str(passphrase or "").strip() or (
            "mock-passphrase" if has_mock_transport else ""
        )

        if not (eff_key and eff_secret) or (norm_venue == "okx" and not eff_passphrase):
            core = {
                "safe_for_live": False,
                "withdraw_enabled": False,
                "reason": f"{norm_venue.upper()} 缺少完整 API 凭据，无法执行实盘权限审计",
                "permissions": {},
            }
        else:
            tx = transport or make_json_transport(venue_label=f"{norm_venue.upper()} Scope Audit")
            if norm_venue == "binance":
                core = _fetch_binance_permissions(
                    api_key=eff_key,
                    api_secret=eff_secret,
                    base_url=base_url,
                    transport=tx,
                    timeout=float(timeout),
                )
            elif norm_venue == "bybit":
                core = _fetch_bybit_permissions(
                    api_key=eff_key,
                    api_secret=eff_secret,
                    base_url=base_url,
                    transport=tx,
                    timeout=float(timeout),
                )
            elif norm_venue == "okx":
                core = _fetch_okx_permissions(
                    api_key=eff_key,
                    api_secret=eff_secret,
                    passphrase=eff_passphrase,
                    base_url=base_url,
                    transport=tx,
                    timeout=float(timeout),
                )
            else:
                # Bitget / Gate.io / KuCoin / Hyperliquid 等无统一远程提币权限自省端点：
                # 无法远程核验提币权限 => 不得标记为 safe_for_live（默认阻断实盘解锁，避免"审计通过"的假象）
                core = {
                    "safe_for_live": False,
                    "withdraw_enabled": False,
                    "scope_verifiable": False,
                    "verification_mode": "manual_key_scope_required",
                    "reason": (
                        f"{norm_venue.upper()} 暂不支持远程核验提币权限（scope_verifiable=False），"
                        "无法确认未开启提币/划转权限，实盘解锁默认阻断；请在交易所后台使用仅交易权限的独立密钥，认证后等待支持人工确认流程的版本"
                    ),
                    "permissions": {"scope_verifiable": False},
                }

    result = {
        "safe_for_live": bool(core["safe_for_live"]),
        "withdraw_enabled": bool(core["withdraw_enabled"]),
        "scope_verifiable": bool(core.get("scope_verifiable", not is_tradfi_broker)),
        "verification_mode": str(
            core.get(
                "verification_mode",
                "broker_oauth_session" if is_tradfi_broker else "exchange_api_restrictions",
            )
        ),
        "venue": norm_venue,
        "reason": str(core["reason"]),
        "permissions": core.get("permissions", {}),
        "checked_at_utc": checked_at,
    }
    severity = "CRITICAL" if result["withdraw_enabled"] else ("INFO" if result["safe_for_live"] else "WARNING")
    _record_scope_audit(audit_chain, "API_SCOPE_AUDIT", severity, result)
    return result


class OrderVelocityBreaker:
    """实盘运行期失控刷单熔断器与肥手指价格偏离度断路器。"""

    def __init__(
        self,
        *,
        venue: str = "default",
        max_orders_per_minute: int = 8,
        window_seconds: float = 60.0,
        max_deviation_pct: float = 3.0,
        kill_switch_path: Path | str | None = None,
        auto_kill_switch: bool = True,
        audit_chain: TamperEvidentAuditChain | None = None,
    ) -> None:
        self.venue = str(venue or "default").strip().lower() or "default"
        self.max_orders_per_minute = max(1, int(max_orders_per_minute))
        self.window_seconds = max(1.0, float(window_seconds))
        self.max_deviation_pct = max(0.01, float(max_deviation_pct))
        self.kill_switch_path = Path(kill_switch_path) if kill_switch_path is not None else KILL_SWITCH_PATH
        self.auto_kill_switch = bool(auto_kill_switch)
        self.audit_chain = audit_chain
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = {}

    def _trigger_kill_switch(self, reason: str) -> None:
        if not self.auto_kill_switch:
            return
        self.kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
        stamp = ensure_utc(datetime.now(timezone.utc)).isoformat()
        self.kill_switch_path.write_text(f"{stamp} {reason}\n", encoding="utf-8")

    def recent_count(self, venue: str | None = None, *, now: float | None = None) -> int:
        channel = str(venue or self.venue).strip().lower() or self.venue
        ts = time.time() if now is None else float(now)
        with self._lock:
            q = self._windows.get(channel)
            if not q:
                return 0
            while q and (ts - q[0]) >= self.window_seconds:
                q.popleft()
            return len(q)

    def reset(self, venue: str | None = None) -> None:
        with self._lock:
            if venue is None:
                self._windows.clear()
            else:
                channel = str(venue).strip().lower() or self.venue
                self._windows.pop(channel, None)

    def check_and_record_order(
        self,
        symbol: str,
        limit_price: float,
        ref_mid_price: float,
        *,
        now: float | None = None,
        venue: str | None = None,
    ) -> tuple[bool, str]:
        """校验肥手指价格偏离度与 60 秒滑动窗口下单频率，超限即阻断或拉闸 KILL_SWITCH。"""
        clean_sym = str(symbol or "").strip().upper()
        px = float(limit_price)
        ref = float(ref_mid_price)
        channel = str(venue or self.venue).strip().lower() or self.venue
        ts = time.time() if now is None else float(now)

        if not math.isfinite(px) or px <= 0.0:
            return False, "INVALID_LIMIT_PRICE"
        if not math.isfinite(ref) or ref <= 0.0:
            return False, "INVALID_REF_MID_PRICE"

        deviation_pct = abs(px - ref) / ref * 100.0
        if deviation_pct > self.max_deviation_pct:
            reason = (
                f"FAT_FINGER_ALERT: {clean_sym} 委托价 {px:.6g} 偏离参考中间价 {ref:.6g} "
                f"达 {deviation_pct:.2f}%（上限 {self.max_deviation_pct:.2f}%）"
            )
            _record_scope_audit(
                self.audit_chain,
                "FAT_FINGER_BLOCKED",
                "WARNING",
                {
                    "venue": channel,
                    "symbol": clean_sym,
                    "limit_price": px,
                    "ref_mid_price": ref,
                    "deviation_pct": round(deviation_pct, 4),
                    "max_deviation_pct": self.max_deviation_pct,
                },
            )
            return False, reason

        with self._lock:
            q = self._windows.setdefault(channel, deque())
            while q and (ts - q[0]) >= self.window_seconds:
                q.popleft()
            if len(q) >= self.max_orders_per_minute:
                self._trigger_kill_switch(
                    f"RUNAWAY_ORDER_LOOP ({channel} 60s 内实盘委托超过 {self.max_orders_per_minute} 笔)"
                )
                _record_scope_audit(
                    self.audit_chain,
                    "RUNAWAY_ORDER_LOOP",
                    "CRITICAL",
                    {
                        "venue": channel,
                        "symbol": clean_sym,
                        "orders_in_window": len(q),
                        "max_orders_per_minute": self.max_orders_per_minute,
                        "kill_switch_path": str(self.kill_switch_path),
                    },
                )
                return False, "RUNAWAY_ORDER_LOOP"
            q.append(ts)
            return True, "OK"
