"""防篡改区块链式安全审计黑匣子（SHA-256 前后哈希咬合 + Keyed HMAC-SHA256 认证 + 并发文件锁 + 全链路脱敏）。"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from perp_alpha.vendor_prism.engine.journal import _sanitize_obj, sanitize_text
from perp_alpha.vendor_prism.io_utils import FileLock, ensure_utc, sanitize_json_payload
from perp_alpha.vendor_prism.paths import RUNTIME
from perp_alpha.vendor_prism.secrets_store import resolve_audit_hmac_key

GENESIS_PREV_HASH = "0" * 64
AUDIT_SCHEMA_VERSION = 2
DEFAULT_AUDIT_CHAIN_PATH = RUNTIME / "security_audit_chain.jsonl"


def _canonical_details_json(details: dict[str, Any]) -> str:
    safe_payload = sanitize_json_payload(details)
    return json.dumps(
        safe_payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _compute_entry_hash(
    seq: int,
    ts_utc: str,
    event: str,
    severity: str,
    prev_hash: str,
    canonical_details_json: str,
) -> str:
    preimage = f"{seq}|{ts_utc}|{event}|{severity}|{prev_hash}|{canonical_details_json}"
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def _canonical_entry_payload(
    seq: int,
    ts_utc: str,
    event: str,
    severity: str,
    prev_hash: str,
    canonical_details_json: str,
    entry_hash: str,
) -> bytes:
    return (
        f"v2|{seq}|{ts_utc}|{event}|{severity}|{prev_hash}|"
        f"{canonical_details_json}|{entry_hash}"
    ).encode("utf-8")


def _compute_entry_hmac(
    audit_key: bytes,
    seq: int,
    ts_utc: str,
    event: str,
    severity: str,
    prev_hash: str,
    canonical_details_json: str,
    entry_hash: str,
) -> str:
    canonical_payload = _canonical_entry_payload(
        seq,
        ts_utc,
        event,
        severity,
        prev_hash,
        canonical_details_json,
        entry_hash,
    )
    return hmac.new(audit_key, canonical_payload, hashlib.sha256).hexdigest()


def _normalize_details(details: Any) -> dict[str, Any]:
    if details is None:
        raw: dict[str, Any] = {}
    elif isinstance(details, dict):
        raw = details
    else:
        raw = {"value": details}
    sanitized = _sanitize_obj(raw)
    if not isinstance(sanitized, dict):
        sanitized = {"value": sanitized}
    cleaned = sanitize_json_payload(sanitized)
    return cleaned if isinstance(cleaned, dict) else {"value": cleaned}


class TamperEvidentAuditChain:
    """前后哈希咬合 + Keyed HMAC-SHA256 防伪造的 JSONL 安全审计账本。"""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        lock_path: Path | str | None = None,
        hmac_key: bytes | str | None = None,
    ) -> None:
        self.path = Path(path) if path is not None else DEFAULT_AUDIT_CHAIN_PATH
        self.lock_path = (
            Path(lock_path)
            if lock_path is not None
            else self.path.with_name(f"{self.path.name}.lock")
        )
        self.watermark_path = self.path.with_name(f".{self.path.name}.watermark.json")
        if hmac_key is None:
            self._explicit_hmac_key: bytes | None = None
        elif isinstance(hmac_key, bytes):
            self._explicit_hmac_key = hmac_key
        else:
            self._explicit_hmac_key = str(hmac_key).encode("utf-8")

    def _resolve_audit_key(self) -> bytes:
        if self._explicit_hmac_key is not None:
            return hmac.new(
                self._explicit_hmac_key,
                b"PQ_AUDIT_CHAIN_HMAC_V2",
                hashlib.sha256,
            ).digest()
        return resolve_audit_hmac_key()

    def _compute_watermark_hmac(self, audit_key: bytes, seq: int, head_hash: str) -> str:
        pre = f"wm|v{AUDIT_SCHEMA_VERSION}|{seq}|{head_hash}".encode("utf-8")
        return hmac.new(audit_key, pre, hashlib.sha256).hexdigest()

    def _write_watermark_unlocked(self, audit_key: bytes, seq: int, head_hash: str) -> None:
        doc = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "seq": int(seq),
            "head_hash": str(head_hash),
            "watermark_hmac": self._compute_watermark_hmac(audit_key, int(seq), str(head_hash)),
        }
        tmp = self.watermark_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, self.watermark_path)

    def _read_watermark_unlocked(self) -> dict[str, Any] | None:
        if not self.watermark_path.is_file():
            return None
        try:
            raw = json.loads(self.watermark_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {"_corrupt": True}
        except (OSError, json.JSONDecodeError):
            return {"_corrupt": True}

    def _read_tail_state_unlocked(self) -> tuple[int, str]:
        if not self.path.is_file():
            return 0, GENESIS_PREV_HASH
        raw_text = self.path.read_text(encoding="utf-8")
        lines = [ln for ln in raw_text.splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS_PREV_HASH
        try:
            last_obj = json.loads(lines[-1])
        except json.JSONDecodeError as err:
            raise ValueError(f"审计链末尾 JSON 损坏，拒绝继续追加: {err}") from err
        if not isinstance(last_obj, dict):
            raise ValueError("审计链末尾记录格式无效，拒绝继续追加")
        last_seq = last_obj.get("seq")
        last_hash = last_obj.get("entry_hash")
        if isinstance(last_seq, bool) or not isinstance(last_seq, int) or last_seq < 1:
            raise ValueError("审计链末尾 seq 无效，拒绝继续追加")
        if not isinstance(last_hash, str) or len(last_hash) != 64:
            raise ValueError("审计链末尾 entry_hash 无效，拒绝继续追加")
        return last_seq, last_hash

    def append(
        self,
        event: str,
        severity_or_details: str | dict[str, Any] | None = "INFO",
        details: dict[str, Any] | None = None,
        *,
        severity: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """原子追加一条脱敏且哈希咬合的审计记录。"""
        if details is None and isinstance(severity_or_details, dict):
            resolved_details = severity_or_details
            resolved_severity = severity if severity is not None else "INFO"
        else:
            resolved_details = details
            if severity is not None:
                resolved_severity = severity
            elif isinstance(severity_or_details, str) and severity_or_details.strip():
                resolved_severity = severity_or_details
            else:
                resolved_severity = "INFO"

        clean_event = sanitize_text(str(event or "").replace("|", "_").replace("\n", " ").replace("\r", " ").strip()) or "UNKNOWN_EVENT"
        clean_severity = sanitize_text(str(resolved_severity or "INFO").replace("|", "_").replace("\n", " ").replace("\r", " ").strip().upper()) or "INFO"
        sanitized_details = _normalize_details(resolved_details)
        canonical_json = _canonical_details_json(sanitized_details)
        ts_utc = ensure_utc(now or datetime.now(timezone.utc)).isoformat()

        audit_key = self._resolve_audit_key()
        with FileLock(self.lock_path):
            self.path.parent.mkdir(parents=True, exist_ok=True)
            last_seq, prev_hash = self._read_tail_state_unlocked()
            seq = last_seq + 1
            entry_hash = _compute_entry_hash(
                seq,
                ts_utc,
                clean_event,
                clean_severity,
                prev_hash,
                canonical_json,
            )
            entry_hmac = _compute_entry_hmac(
                audit_key,
                seq,
                ts_utc,
                clean_event,
                clean_severity,
                prev_hash,
                canonical_json,
                entry_hash,
            )
            entry = {
                "schema_version": AUDIT_SCHEMA_VERSION,
                "seq": seq,
                "ts_utc": ts_utc,
                "event": clean_event,
                "severity": clean_severity,
                "details": sanitized_details,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "entry_hmac": entry_hmac,
            }
            line = json.dumps(entry, ensure_ascii=False, allow_nan=False) + "\n"
            with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            self._write_watermark_unlocked(audit_key, seq, entry_hash)
            return entry

    def record(
        self,
        event: str,
        severity_or_details: str | dict[str, Any] | None = "INFO",
        details: dict[str, Any] | None = None,
        *,
        severity: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """append 的语义别名，便于与 Journal.record 调用习惯保持一致。"""
        return self.append(
            event,
            severity_or_details,
            details,
            severity=severity,
            now=now,
        )

    def verify_chain(self) -> dict[str, Any]:
        """逐行重算校验 seq 连续性、prev_hash 衔接、entry_hash 一致性、v2 Keyed HMAC 与防截断水线。"""
        with FileLock(self.lock_path):
            watermark = self._read_watermark_unlocked()
            file_exists = self.path.is_file()
            raw_lines = self.path.read_text(encoding="utf-8").splitlines() if file_exists else []

        audit_key = self._resolve_audit_key()

        wm_seq = 0
        wm_head = ""
        wm_tampered = False
        wm_error = ""
        if watermark is not None:
            if watermark.get("_corrupt"):
                wm_tampered = True
                wm_error = "审计链防截断水线文件损坏（疑似篡改）"
            else:
                wm_seq = int(watermark.get("seq") or 0)
                wm_head = str(watermark.get("head_hash") or "")
                wm_hmac = str(watermark.get("watermark_hmac") or "")
                expected_wm_hmac = self._compute_watermark_hmac(audit_key, wm_seq, wm_head)
                if wm_seq < 1 or not wm_head or not hmac.compare_digest(wm_hmac, expected_wm_hmac):
                    wm_tampered = True
                    wm_error = "审计链防截断水线 HMAC 校验失败（疑似删行、清空或密钥不匹配）"

        if not file_exists:
            if wm_tampered or wm_seq > 0:
                return {
                    "valid": False,
                    "entries_checked": 0,
                    "head_hash": GENESIS_PREV_HASH,
                    "tampered_seq": 1,
                    "error": wm_error or f"审计链文件已被删除或清空（水线记录至少存在 {wm_seq} 条记录）",
                }
            return {
                "valid": True,
                "entries_checked": 0,
                "head_hash": GENESIS_PREV_HASH,
                "tampered_seq": None,
                "error": "",
            }
        expected_seq = 1
        expected_prev = GENESIS_PREV_HASH
        head_hash = GENESIS_PREV_HASH
        entries_checked = 0
        seen_v2 = False

        for idx, line in enumerate(raw_lines, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as err:
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": expected_seq,
                    "error": f"第 {idx} 行 JSON 解析失败: {err}",
                }
            if not isinstance(entry, dict):
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": expected_seq,
                    "error": f"第 {idx} 行记录非 JSON 对象",
                }

            seq = entry.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq != expected_seq:
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": expected_seq,
                    "error": f"序号不连续或疑似删行: 期望 seq={expected_seq}，实际 {seq!r}",
                }

            ts_utc = entry.get("ts_utc")
            event = entry.get("event")
            severity = entry.get("severity")
            details = entry.get("details")
            prev_hash = entry.get("prev_hash")
            entry_hash = entry.get("entry_hash")

            if (
                not isinstance(ts_utc, str)
                or not isinstance(event, str)
                or not isinstance(severity, str)
                or not isinstance(details, dict)
                or not isinstance(prev_hash, str)
                or not isinstance(entry_hash, str)
            ):
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": seq,
                    "error": f"seq={seq} 缺少必要字段或字段类型无效",
                }

            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": seq,
                    "error": f"seq={seq} prev_hash 衔接断裂",
                }

            try:
                canonical_json = _canonical_details_json(details)
            except (TypeError, ValueError) as err:
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": seq,
                    "error": f"seq={seq} details 序列化失败: {err}",
                }

            recomputed = _compute_entry_hash(
                seq,
                ts_utc,
                event,
                severity,
                prev_hash,
                canonical_json,
            )
            if entry_hash != recomputed:
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": seq,
                    "error": f"seq={seq} entry_hash 校验失败（内容疑似被篡改）",
                }

            schema_version = entry.get("schema_version", 1)
            claims_v2 = (
                isinstance(schema_version, int)
                and not isinstance(schema_version, bool)
                and schema_version >= 2
            )
            has_hmac_field = "entry_hmac" in entry
            raw_hmac = entry.get("entry_hmac")

            if claims_v2 or has_hmac_field or seen_v2:
                if not isinstance(raw_hmac, str) or len(raw_hmac) != 64:
                    return {
                        "valid": False,
                        "entries_checked": entries_checked,
                        "head_hash": head_hash,
                        "tampered_seq": seq,
                        "error": f"seq={seq} 声明为 v2 或位于 HMAC 保护链段但缺少有效的 entry_hmac",
                    }
                expected_hmac = _compute_entry_hmac(
                    audit_key,
                    seq,
                    ts_utc,
                    event,
                    severity,
                    prev_hash,
                    canonical_json,
                    recomputed,
                )
                if not hmac.compare_digest(raw_hmac, expected_hmac):
                    return {
                        "valid": False,
                        "entries_checked": entries_checked,
                        "head_hash": head_hash,
                        "tampered_seq": seq,
                        "error": f"seq={seq} entry_hmac 密钥签名校验失败（疑似篡改后重算哈希链或密钥不匹配）",
                    }
                seen_v2 = True

            head_hash = recomputed
            expected_prev = recomputed
            expected_seq += 1
            entries_checked += 1

        if wm_tampered:
            return {
                "valid": False,
                "entries_checked": entries_checked,
                "head_hash": head_hash,
                "tampered_seq": max(1, wm_seq or entries_checked),
                "error": wm_error,
            }

        if wm_seq > 0:
            if entries_checked == 0:
                return {
                    "valid": False,
                    "entries_checked": 0,
                    "head_hash": GENESIS_PREV_HASH,
                    "tampered_seq": 1,
                    "error": f"审计链文件已被清空（水线记录至少存在 {wm_seq} 条记录）",
                }
            if not seen_v2:
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": 1,
                    "error": "检测到 v2 HMAC 审计链被降级重写为无签名 v1 记录",
                }
            if entries_checked < wm_seq or (entries_checked == wm_seq and head_hash != wm_head):
                return {
                    "valid": False,
                    "entries_checked": entries_checked,
                    "head_hash": head_hash,
                    "tampered_seq": entries_checked + 1 if entries_checked < wm_seq else entries_checked,
                    "error": f"审计链尾部疑似被删行或截断（当前 {entries_checked} 条 < 水线 {wm_seq} 条或头哈希不匹配）",
                }

        return {
            "valid": True,
            "entries_checked": entries_checked,
            "head_hash": head_hash,
            "tampered_seq": None,
            "error": "",
        }

    def recent_entries(self, limit: int = 30) -> list[dict[str, Any]]:
        """返回最近 limit 条审计记录（按时间正序）。"""
        if limit <= 0:
            return []
        with FileLock(self.lock_path):
            if not self.path.is_file():
                return []
            raw_lines = self.path.read_text(encoding="utf-8").splitlines()

        entries: list[dict[str, Any]] = []
        for line in raw_lines:
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                entries.append(parsed)
        return entries[-limit:]
