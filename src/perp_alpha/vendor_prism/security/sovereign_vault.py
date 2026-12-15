"""零信任三槽密钥封装与内存态加密实盘金库 (SovereignVault)。

架构与安全保证：
- KDF：scrypt (N=16384, r=8, p=1) 派生 256-bit 密钥材料。
- AEAD：NIST 标准 AES-256-GCM (96-bit CSPRNG nonce + 128-bit tag, PQV2)，只读向后兼容旧版 v1。
- 三槽独立封装 DEK：主交易密码槽、安全问答槽（NFKC 规范化）、离线高熵恢复密钥槽 (PQSK-...)。
- 外层主机硬件锁：复用 perp_alpha.vendor_prism.secrets_store 的 Windows DPAPI (AQS1) / POSIX AES-256-GCM (PQS2)。
- 内存原地清零：seal_and_zeroize 将 bytearray 逐字节覆写为 0；TTL 过期自动清零；ttl<=0 仅驻留内存不落盘。
- 防暴破与重放：TOTP 防重放集合 + 持久化失败计数阶梯锁定 (3->15s, 4->60s, 5->900s, >=6->3600s 严格锁定且不破坏密文)。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Sequence

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from perp_alpha.vendor_prism.io_utils import FileLock
from perp_alpha.vendor_prism.secrets_store import (
    LEGACY_POSIX_PREFIX,
    POSIX_PREFIX,
    STORE_PREFIX,
    SecretStoreError,
    _atomic_write_bytes,
    _dpapi,
    _is_windows,
    _posix_open,
    _posix_seal,
    _resolve_posix_master_key,
    app_data_dir,
    mask_secret,
)
from perp_alpha.vendor_prism.security.totp_qr import verify_totp

if TYPE_CHECKING:
    from perp_alpha.vendor_prism.security.audit_chain import TamperEvidentAuditChain

VAULT_SCHEMA_VERSION = 2
VAULT_MAGIC = "PQV2"
MAX_SESSION_TTL_SECONDS = 86_400
MAX_EXTENDED_SESSION_TTL_SECONDS = 30 * 86_400
BRUTE_FORCE_HARD_LOCKOUT_SECONDS = 3_600.0

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 32 * 1024 * 1024
_SALT_LEN = 32
_GCM_NONCE_LEN = 12
_GCM_TAG_LEN = 16
_LEGACY_NONCE_LEN = 16
_LEGACY_TAG_LEN = 32
_DEK_LEN = 32

# 去除易混淆字符 I/O/0/1 的 32 字符字母表 (5-bit/字符，无取模偏差)
_PQKEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_PQKEY_PATTERN = re.compile(r"PQSK(?:-[A-Z0-9]{4}){8}", re.IGNORECASE)
_WIPE_CONFIRM_PHRASES = frozenset(
    {
        "销毁实盘金库并重置",
        "銷毀實盤金庫並重置",
        "WIPE VAULT",
    }
)


EMERGENCY_MAX_RECOVERY_ATTEMPTS = 5


class VaultError(RuntimeError):
    """实盘安全金库基础异常。"""


class VaultSecurityError(VaultError):
    """认证失败、格式校验失败、篡改检测或安全熔断异常。"""

    def __init__(self, message: str, detail: str = "", *, code: str = "") -> None:
        if detail:
            full_msg = f"{message}: {detail}"
            resolved_code = code or str(message)
        else:
            full_msg = str(message)
            resolved_code = code
        super().__init__(full_msg)
        self.code: str = resolved_code


class VaultAutoShreddedError(VaultSecurityError):
    """保留历史异常类型以兼容外部导入（已废弃自动删库自毁行为，改为非破坏性 3600s 防爆破锁定）。"""

    def __init__(
        self,
        message: str,
        *,
        shredded_keys: Sequence[str] = (),
        attempts: int = 0,
    ) -> None:
        super().__init__(message)
        self.shredded_keys: list[str] = [str(k) for k in shredded_keys]
        self.attempts: int = int(attempts)


class VaultSealedError(VaultError):
    """金库处于封存态或会话已过期时拒绝访问实盘凭据。"""


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise VaultSecurityError("金库密文编码格式无效") from exc


def _derive_scrypt_keys(secret_bytes: bytes, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.scrypt(
        secret_bytes,
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=64,
    )
    return dk[:32], dk[32:]


def _derive_dek_aes_key(dek: bytes) -> bytes:
    return hashlib.blake2b(dek, person=b"PQ_VAULT_GCM_KEY", digest_size=32).digest()


def _derive_dek_subkeys(dek: bytes) -> tuple[bytes, bytes]:
    """仅用于旧版 v1 金库密文向后兼容只读解密。"""
    enc_key = hashlib.blake2b(dek, person=b"PQ_VAULT_ENC", digest_size=32).digest()
    mac_key = hashlib.blake2b(dek, person=b"PQ_VAULT_MAC", digest_size=32).digest()
    return enc_key, mac_key


def _blake2b_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """仅用于旧版 v1 金库密文向后兼容只读解密。"""
    if length <= 0:
        return b""
    blocks: list[bytes] = []
    generated = 0
    counter = 0
    while generated < length:
        block = hashlib.blake2b(
            nonce + counter.to_bytes(8, "big"),
            key=enc_key,
            digest_size=64,
        ).digest()
        blocks.append(block)
        generated += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _aead_seal_gcm(
    plaintext: bytes,
    aes_key: bytes,
    *,
    aad: bytes = b"",
) -> dict[str, str]:
    if len(aes_key) != 32:
        raise VaultSecurityError("AES-256-GCM 密钥长度必须为 32 字节")
    nonce = os.urandom(_GCM_NONCE_LEN)
    ct_and_tag = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    ciphertext, tag = ct_and_tag[:-_GCM_TAG_LEN], ct_and_tag[-_GCM_TAG_LEN:]
    return {
        "v": VAULT_MAGIC,
        "alg": "AES-256-GCM",
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
        "tag": _b64e(tag),
    }


def _aead_open_gcm(
    envelope: dict[str, Any],
    aes_key: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    if not isinstance(envelope, dict):
        raise VaultSecurityError("加密信封结构无效")
    if len(aes_key) != 32:
        raise VaultSecurityError("AES-256-GCM 密钥长度必须为 32 字节")
    nonce = _b64d(str(envelope.get("nonce", "")))
    ciphertext = _b64d(str(envelope.get("ciphertext", "")))
    tag = _b64d(str(envelope.get("tag", "")))
    if len(nonce) != _GCM_NONCE_LEN or len(tag) != _GCM_TAG_LEN:
        raise VaultSecurityError("加密信封参数长度异常")
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext + tag, aad)
    except Exception as exc:  # noqa: BLE001
        raise VaultSecurityError("金库密文校验或凭据认证失败") from exc


def _aead_open_legacy_v1(
    envelope: dict[str, Any],
    enc_key: bytes,
    mac_key: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    """只读解密旧版 v1 (BLAKE2b-512 CTR + HMAC-SHA256) 信封。"""
    if not isinstance(envelope, dict):
        raise VaultSecurityError("加密信封结构无效")
    nonce = _b64d(str(envelope.get("nonce", "")))
    ciphertext = _b64d(str(envelope.get("ciphertext", "")))
    tag = _b64d(str(envelope.get("tag", "")))
    if len(nonce) != _LEGACY_NONCE_LEN or len(tag) != _LEGACY_TAG_LEN:
        raise VaultSecurityError("加密信封参数长度异常")
    expected_tag = hmac.new(mac_key, aad + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise VaultSecurityError("金库密文校验或凭据认证失败")
    stream = _blake2b_keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def _seal_slot(dek: bytes, secret_bytes: bytes, *, slot_name: str) -> dict[str, str]:
    salt = os.urandom(_SALT_LEN)
    aes_key, _ = _derive_scrypt_keys(secret_bytes, salt)
    env = _aead_seal_gcm(dek, aes_key, aad=slot_name.encode("utf-8"))
    env["salt"] = _b64e(salt)
    return env


def _open_slot(slot_data: dict[str, Any], secret_bytes: bytes, *, slot_name: str) -> bytes:
    if not isinstance(slot_data, dict):
        raise VaultSecurityError(f"密钥槽 {slot_name} 结构损坏")
    salt = _b64d(str(slot_data.get("salt", "")))
    if len(salt) != _SALT_LEN:
        raise VaultSecurityError(f"密钥槽 {slot_name} salt 长度异常")
    enc_key, mac_key = _derive_scrypt_keys(secret_bytes, salt)
    aad_bytes = slot_name.encode("utf-8")
    if slot_data.get("v") == VAULT_MAGIC or slot_data.get("alg") == "AES-256-GCM":
        dek = _aead_open_gcm(slot_data, enc_key, aad=aad_bytes)
    else:
        dek = _aead_open_legacy_v1(slot_data, enc_key, mac_key, aad=aad_bytes)
    if len(dek) != _DEK_LEN:
        raise VaultSecurityError(f"密钥槽 {slot_name} 解封 DEK 长度异常")
    return dek


def _normalize_qa_answer(answer: str) -> str:
    norm = unicodedata.normalize("NFKC", str(answer or ""))
    return re.sub(r"\s+", " ", norm.strip().lower())


def _encode_qa_secret(answers: Sequence[str]) -> bytes:
    normalized = [_normalize_qa_answer(a) for a in answers]
    if any(not a for a in normalized):
        raise VaultSecurityError("安全问题答案不能为空")
    return json.dumps(normalized, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _validate_master_password(password: str) -> bytes:
    pwd = str(password or "")
    if len(pwd) < 10:
        raise VaultSecurityError("主交易密码长度至少需要 10 个字符")
    has_alpha = any(ch.isalpha() for ch in pwd)
    has_digit = any(ch.isdigit() for ch in pwd)
    if not (has_alpha and has_digit):
        raise VaultSecurityError("主交易密码必须同时包含字母和数字")
    return pwd.encode("utf-8")


def generate_recovery_key() -> str:
    """生成 160-bit 熵（32 字符无歧义 Base32）的可备份恢复密钥 (PQSK-XXXX-...-XXXX)。"""
    raw = secrets.token_bytes(32)
    chars = [_PQKEY_ALPHABET[b & 31] for b in raw]
    groups = ["".join(chars[i : i + 4]) for i in range(0, 32, 4)]
    return "PQSK-" + "-".join(groups)


def parse_pqkey_content(raw_text: str) -> str:
    """从粘贴字符串或 JSON/文本头尾 .pqkey 文件内容中提取并规范化 PQSK 恢复密钥。"""
    text = str(raw_text or "").strip()
    if not text:
        raise VaultSecurityError("恢复密钥内容不能为空")

    # 若是 JSON 备份，优先尝试解析 JSON 字段以支持嵌套文本提取
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for key in ("recovery_key", "pqkey", "key", "secret"):
                    val = obj.get(key)
                    if isinstance(val, str):
                        m = _PQKEY_PATTERN.search(val.strip())
                        if m:
                            return m.group(0).upper()
        except json.JSONDecodeError:
            pass

    match = _PQKEY_PATTERN.search(text)
    if not match:
        raise VaultSecurityError("无法解析有效的 PQSK 恢复密钥格式")
    return match.group(0).upper()


def _recovery_key_hint(recovery_key: str) -> str:
    return hashlib.sha256(recovery_key.encode("utf-8")).hexdigest()[:8]


class SovereignVault:
    """零信任三槽密钥封装与内存态加密金库。"""

    def __init__(
        self,
        vault_path: Path | str | None = None,
        *,
        on_emergency_lock: Callable[[dict[str, Any]], None] | None = None,
        audit_chain: "TamperEvidentAuditChain | None" = None,
    ) -> None:
        self.vault_path: Path = (
            Path(vault_path) if vault_path is not None else app_data_dir() / "sovereign-vault.pqv"
        )
        self.session_path: Path = self.vault_path.with_suffix(".session")
        self._on_emergency_lock = on_emergency_lock
        self._audit_chain = audit_chain
        self._lock = threading.RLock()
        self._dek_buf: bytearray | None = None
        self._session_aes_key: bytearray | None = None
        self._session_token: str | None = None
        self._unsealed_until: float = 0.0
        self._ttl_seconds: int = MAX_SESSION_TTL_SECONDS
        self._never_expire: bool = False
        self._memory_only: bool = False
        self._enrolled_at: float = 0.0
        self._replay_cache: set[tuple[int, str]] = set()

    # ------------------------------------------------------------------
    # 磁盘外层主机硬件锁读写
    # ------------------------------------------------------------------

    def _read_vault_unlocked(self) -> dict[str, Any]:
        if not self.vault_path.exists():
            raise VaultSecurityError("实盘安全金库尚未初始化")
        try:
            blob = self.vault_path.read_bytes()
        except OSError as exc:
            raise VaultSecurityError("无法读取实盘安全金库文件") from exc

        try:
            if blob.startswith(STORE_PREFIX):
                raw = _dpapi(blob[len(STORE_PREFIX) :], protect=False)
            elif blob.startswith((POSIX_PREFIX, LEGACY_POSIX_PREFIX)):
                raw = _posix_open(blob, _resolve_posix_master_key(self.vault_path))
            else:
                raise VaultSecurityError("实盘安全金库文件格式无效")
            payload = json.loads(raw.decode("utf-8"))
        except SecretStoreError as exc:
            raise VaultSecurityError(f"实盘金库硬件锁解封失败: {exc}") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultSecurityError("实盘金库文件已损坏") from exc

        if not isinstance(payload, dict) or "slots" not in payload:
            raise VaultSecurityError("实盘金库数据结构无效")
        return payload

    def _write_vault_unlocked(self, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            if _is_windows():
                encrypted = STORE_PREFIX + _dpapi(raw, protect=True)
                _atomic_write_bytes(self.vault_path, encrypted)
            else:
                key_material = _resolve_posix_master_key(self.vault_path)
                encrypted = _posix_seal(raw, key_material)
                _atomic_write_bytes(self.vault_path, encrypted)
                try:
                    os.chmod(self.vault_path, 0o600)
                except OSError:
                    pass
        except SecretStoreError as exc:
            raise VaultSecurityError(f"写入实盘安全金库失败: {exc}") from exc

    # ------------------------------------------------------------------
    # 本机双层加密短期解封会话票据（AES-256-GCM + OS 硬件锁；严禁无限期落盘，上限 24h）
    # ------------------------------------------------------------------

    @staticmethod
    def _derive_session_aes_key(payload: dict[str, Any]) -> bytes:
        from perp_alpha.vendor_prism.secrets_store import resolve_audit_hmac_key

        host_secret = resolve_audit_hmac_key()
        seed = (
            f"{payload.get('totp_secret_b32', '')}|"
            f"{float(payload.get('enrolled_at', 0.0)):.6f}|"
            f"{payload.get('recovery_key_hint', '')}"
        ).encode("utf-8")
        return hashlib.blake2b(seed, key=host_secret[:64], person=b"PQ_SESSION_GCM_3", digest_size=32).digest()

    def _shred_session_file_unlocked(self) -> None:
        if self.session_path.exists():
            try:
                size = max(self.session_path.stat().st_size, 512)
                with self.session_path.open("r+b") as fh:
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                pass
            self.session_path.unlink(missing_ok=True)

    def _write_session_file_unlocked(
        self,
        *,
        dek: bytes,
        session_aes_key: bytes,
        session_token: str,
        unsealed_until: float,
        ttl_seconds: int,
        enrolled_at: float,
        never_expire: bool = False,
        persist_permanent: bool = False,
        max_ttl_seconds: int = MAX_SESSION_TTL_SECONDS,
    ) -> None:
        # 未显式启用本机硬件锁永久会话时，ttl<=0 或 never_expire 严禁将 DEK 持久化至磁盘
        is_perm_disk = bool(persist_permanent)
        if not is_perm_disk and (never_expire or int(ttl_seconds) <= 0):
            self._shred_session_file_unlocked()
            return
        if len(dek) != _DEK_LEN or len(session_aes_key) != 32 or not session_token:
            return

        if is_perm_disk:
            capped_ttl = 0
            capped_until = 0.0
            extended_flag = False
        else:
            eff_cap = max(MAX_SESSION_TTL_SECONDS, min(int(max_ttl_seconds), MAX_EXTENDED_SESSION_TTL_SECONDS))
            capped_ttl = min(int(ttl_seconds), eff_cap)
            capped_until = float(unsealed_until)
            extended_flag = capped_ttl > MAX_SESSION_TTL_SECONDS

        inner_doc = {
            "dek": _b64e(dek),
            "session_token": str(session_token),
            "unsealed_until": capped_until,
            "ttl_seconds": capped_ttl,
            "never_expire": is_perm_disk,
            "persist_permanent": is_perm_disk,
            "extended_ttl": extended_flag,
            "enrolled_at": float(enrolled_at),
        }
        inner_raw = json.dumps(inner_doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        cipher_env = _aead_seal_gcm(
            inner_raw,
            session_aes_key,
            aad=b"pq_session_ticket_v2",
        )
        outer_doc = {
            "v": VAULT_SCHEMA_VERSION,
            "magic": VAULT_MAGIC,
            "alg": "AES-256-GCM",
            "cipher": cipher_env,
            "unsealed_until": capped_until,
            "ttl_seconds": capped_ttl,
            "never_expire": is_perm_disk,
            "persist_permanent": is_perm_disk,
            "extended_ttl": extended_flag,
            "enrolled_at": float(enrolled_at),
        }
        raw = json.dumps(outer_doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        try:
            if _is_windows():
                encrypted = STORE_PREFIX + _dpapi(raw, protect=True)
                _atomic_write_bytes(self.session_path, encrypted)
            else:
                key_material = _resolve_posix_master_key(self.vault_path)
                encrypted = _posix_seal(raw, key_material)
                _atomic_write_bytes(self.session_path, encrypted)
                try:
                    os.chmod(self.session_path, 0o600)
                except OSError:
                    pass
        except Exception:  # noqa: BLE001
            # 会话持久化失败不影响内存解封主流程
            pass

    def _try_restore_session_unlocked(self, payload: dict[str, Any], cur: float) -> bool:
        """若本机存在有效、未过期（<=24h）且经 AES-256-GCM + 硬件锁双层加密的会话票据，则恢复至内存。"""
        if bool(payload.get("emergency_locked", False)):
            self._shred_session_file_unlocked()
            return False
        if not self.session_path.exists():
            return False
        try:
            blob = self.session_path.read_bytes()
            if blob.startswith(STORE_PREFIX):
                raw = _dpapi(blob[len(STORE_PREFIX) :], protect=False)
            elif blob.startswith((POSIX_PREFIX, LEGACY_POSIX_PREFIX)):
                raw = _posix_open(blob, _resolve_posix_master_key(self.vault_path))
            else:
                self._shred_session_file_unlocked()
                return False
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict):
                self._shred_session_file_unlocked()
                return False

            # 拒绝旧版明文内层票据或未显式签认的伪造无限期票据
            outer_perm = bool(doc.get("persist_permanent", False)) and bool(doc.get("never_expire", False))
            if (
                doc.get("v") != VAULT_SCHEMA_VERSION
                or doc.get("magic") != VAULT_MAGIC
                or not isinstance(doc.get("cipher"), dict)
                or (bool(doc.get("never_expire", False)) and not outer_perm)
            ):
                self._shred_session_file_unlocked()
                return False

            until = float(doc.get("unsealed_until", 0.0))
            raw_ttl = int(doc.get("ttl_seconds", 0))
            outer_ext = bool(doc.get("extended_ttl", False))
            max_allowed = MAX_EXTENDED_SESSION_TTL_SECONDS if outer_ext else MAX_SESSION_TTL_SECONDS
            if not outer_perm:
                if (
                    raw_ttl <= 0
                    or raw_ttl > max_allowed
                    or until <= 0.0
                    or cur > until
                    or (until - cur) > (max_allowed + 5.0)
                ):
                    self._shred_session_file_unlocked()
                    return False

            expected_enrolled = float(payload.get("enrolled_at", 0.0))
            sess_enrolled = float(doc.get("enrolled_at", 0.0))
            if abs(expected_enrolled - sess_enrolled) > 1e-3:
                self._shred_session_file_unlocked()
                return False

            session_aes_key = self._derive_session_aes_key(payload)
            inner_raw = _aead_open_gcm(
                doc["cipher"],
                session_aes_key,
                aad=b"pq_session_ticket_v2",
            )
            inner_doc = json.loads(inner_raw.decode("utf-8"))
            if not isinstance(inner_doc, dict):
                self._shred_session_file_unlocked()
                return False

            inner_until = float(inner_doc.get("unsealed_until", 0.0))
            inner_ttl = int(inner_doc.get("ttl_seconds", 0))
            inner_enrolled = float(inner_doc.get("enrolled_at", 0.0))
            inner_perm = bool(inner_doc.get("persist_permanent", False)) and bool(inner_doc.get("never_expire", False))
            inner_ext = bool(inner_doc.get("extended_ttl", False))
            if (
                inner_perm != outer_perm
                or inner_ext != outer_ext
                or abs(inner_until - until) > 1e-3
                or inner_ttl != raw_ttl
                or abs(inner_enrolled - expected_enrolled) > 1e-3
            ):
                self._shred_session_file_unlocked()
                return False

            dek = _b64d(str(inner_doc.get("dek", "")))
            tok = str(inner_doc.get("session_token") or "").strip()
            if len(dek) != _DEK_LEN or not tok:
                self._shred_session_file_unlocked()
                return False
            with self._lock:
                self._zeroize_memory()
                self._dek_buf = bytearray(dek)
                self._session_aes_key = bytearray(session_aes_key)
                self._session_token = tok
                if outer_perm:
                    self._unsealed_until = 0.0
                    self._ttl_seconds = 0
                    self._never_expire = True
                    self._memory_only = False
                else:
                    self._unsealed_until = until
                    self._ttl_seconds = min(max_allowed, max(60, raw_ttl))
                    self._never_expire = False
                    self._memory_only = False
                self._enrolled_at = expected_enrolled
            return True
        except Exception:  # noqa: BLE001
            self._shred_session_file_unlocked()
            return False

    def _maybe_slide_renew_unlocked(self, cur: float, *, allow_slide: bool) -> None:
        """活跃滑动续期：持续使用看板且剩余租期低于 50% 时自动顺延（单次上限 24h）。"""
        if not allow_slide:
            return
        with self._lock:
            if (
                self._dek_buf is None
                or len(self._dek_buf) != _DEK_LEN
                or self._session_aes_key is None
                or len(self._session_aes_key) != 32
                or not self._session_token
                or self._never_expire
                or cur > self._unsealed_until
            ):
                return
            ttl_s = min(
                MAX_EXTENDED_SESSION_TTL_SECONDS,
                max(60, int(self._ttl_seconds or MAX_SESSION_TTL_SECONDS)),
            )
            remain = self._unsealed_until - cur
            if remain < ttl_s * 0.5:
                self._unsealed_until = cur + ttl_s
                self._write_session_file_unlocked(
                    dek=bytes(self._dek_buf),
                    session_aes_key=bytes(self._session_aes_key),
                    session_token=self._session_token,
                    unsealed_until=self._unsealed_until,
                    ttl_seconds=ttl_s,
                    enrolled_at=self._enrolled_at,
                    max_ttl_seconds=MAX_EXTENDED_SESSION_TTL_SECONDS if ttl_s > MAX_SESSION_TTL_SECONDS else MAX_SESSION_TTL_SECONDS,
                )

    # ------------------------------------------------------------------
    # 状态查询与内存生命周期控制
    # ------------------------------------------------------------------

    def is_enrolled(self) -> bool:
        return self.vault_path.exists()

    def _zeroize_memory(self) -> None:
        with self._lock:
            if self._dek_buf is not None:
                for i in range(len(self._dek_buf)):
                    self._dek_buf[i] = 0
                self._dek_buf = None
            if self._session_aes_key is not None:
                for i in range(len(self._session_aes_key)):
                    self._session_aes_key[i] = 0
                self._session_aes_key = None
            self._session_token = None
            self._unsealed_until = 0.0
            self._never_expire = False
            self._memory_only = False

    def _check_unsealed(self, *, now: float | None = None) -> bytes:
        cur = time.time() if now is None else float(now)
        allow_slide = now is None
        with self._lock:
            has_mem = (
                self._dek_buf is not None
                and len(self._dek_buf) == _DEK_LEN
                and bool(self._session_token)
            )
            if has_mem:
                if (not self._never_expire) and cur > self._unsealed_until:
                    self._zeroize_memory()
                    try:
                        with FileLock(self.vault_path.with_suffix(".lock")):
                            self._shred_session_file_unlocked()
                    except Exception:  # noqa: BLE001
                        self._shred_session_file_unlocked()
                    raise VaultSealedError("实盘安全金库处于加密封存态，无法读取实盘 API 凭据")
                if (
                    (not self._never_expire)
                    and allow_slide
                    and (self._unsealed_until - cur) < max(60, self._ttl_seconds) * 0.5
                ):
                    try:
                        with FileLock(self.vault_path.with_suffix(".lock")):
                            self._maybe_slide_renew_unlocked(cur, allow_slide=True)
                    except Exception:  # noqa: BLE001
                        pass
                return bytes(self._dek_buf)

        # 内存尚未解封：尝试从本机加密会话票据无缝恢复（例如看板重启或跨进程）
        if self.vault_path.exists() and self.session_path.exists():
            with FileLock(self.vault_path.with_suffix(".lock")):
                payload = self._read_vault_unlocked()
                if self._try_restore_session_unlocked(payload, cur):
                    self._maybe_slide_renew_unlocked(cur, allow_slide=allow_slide)
                    with self._lock:
                        if self._dek_buf is not None and len(self._dek_buf) == _DEK_LEN:
                            return bytes(self._dek_buf)
        raise VaultSealedError("实盘安全金库处于加密封存态，无法读取实盘 API 凭据")

    def status(self, *, now: float | None = None) -> dict[str, Any]:
        cur = time.time() if now is None else float(now)
        allow_slide = now is None
        if not self.vault_path.exists():
            return {
                "enrolled": False,
                "sealed": True,
                "emergency_locked": False,
                "emergency_failed_attempts": 0,
                "emergency_max_attempts": EMERGENCY_MAX_RECOVERY_ATTEMPTS,
                "failed_attempts": 0,
                "lockout_until": 0.0,
                "unsealed_until": 0.0,
                "ttl_seconds": int(self._ttl_seconds),
                "auto_renew": True,
                "recovery_key_hint": "",
                "security_questions": [],
                "masked_keys": {},
            }
        with FileLock(self.vault_path.with_suffix(".lock")):
            payload = self._read_vault_unlocked()
            if bool(payload.get("emergency_locked", False)):
                self._zeroize_memory()
                self._shred_session_file_unlocked()
            else:
                with self._lock:
                    mem_empty = (
                        self._dek_buf is None
                        or len(self._dek_buf) != _DEK_LEN
                        or not self._session_token
                    )
                    mem_expired = (
                        (not mem_empty)
                        and (not self._never_expire)
                        and (cur > self._unsealed_until)
                    )
                if mem_expired:
                    self._zeroize_memory()
                    self._shred_session_file_unlocked()
                elif mem_empty and self.session_path.exists():
                    self._try_restore_session_unlocked(payload, cur)
                self._maybe_slide_renew_unlocked(cur, allow_slide=allow_slide)

        with self._lock:
            sealed = (
                self._dek_buf is None
                or len(self._dek_buf) != _DEK_LEN
                or not self._session_token
                or ((not self._never_expire) and cur > self._unsealed_until)
            )
            never_exp_val = False if sealed else bool(self._never_expire)
            mem_only_val = False if sealed else bool(self._never_expire and self._memory_only)
            persist_perm_val = False if sealed else bool(self._never_expire and not self._memory_only)
            unsealed_until_val = 0.0 if (sealed or never_exp_val) else self._unsealed_until
            ttl_val = 0 if never_exp_val else int(self._ttl_seconds)

        return {
            "enrolled": True,
            "sealed": sealed,
            "version": int(payload.get("version", 1)),
            "vault_magic": str(payload.get("vault_magic", "PQV1")),
            "emergency_locked": bool(payload.get("emergency_locked", False)),
            "emergency_reason": str(payload.get("emergency_reason", "")),
            "emergency_failed_attempts": int(payload.get("emergency_failed_attempts", 0)),
            "emergency_max_attempts": EMERGENCY_MAX_RECOVERY_ATTEMPTS,
            "failed_attempts": int(payload.get("failed_attempts", 0)),
            "lockout_until": float(payload.get("lockout_until", 0.0)),
            "unsealed_until": unsealed_until_val,
            "ttl_seconds": ttl_val,
            "never_expire": never_exp_val,
            "persist_permanent": persist_perm_val,
            "memory_only": mem_only_val,
            "auto_renew": not never_exp_val,
            "recovery_key_hint": str(payload.get("recovery_key_hint", "")),
            "security_questions": list(payload.get("security_questions", [])),
            "masked_keys": dict(payload.get("masked_index", {})),
        }

    # ------------------------------------------------------------------
    # 四要素初始化、三槽解封、Step-Up MFA、封存清零与销毁重置
    # ------------------------------------------------------------------

    def enroll(
        self,
        *,
        master_password: str,
        security_qa: Sequence[tuple[str, str]],
        totp_secret_b32: str,
        totp_code: str,
        recovery_key: str,
        initial_live_secrets: dict[str, str] | None = None,
        ttl_seconds: int = MAX_SESSION_TTL_SECONDS,
        persist_permanent: bool = False,
        allow_extended_ttl: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """初始化三槽封装零信任金库 (PQV2 / AES-256-GCM) 并完成首次解封。"""
        if self.vault_path.exists():
            raise VaultSecurityError("实盘安全金库已初始化，请先解锁或执行销毁重置")
        raw_ttl = int(ttl_seconds)
        is_perm_disk = bool(persist_permanent)
        memory_only = (not is_perm_disk) and (raw_ttl <= 0)
        eff_cap = MAX_EXTENDED_SESSION_TTL_SECONDS if allow_extended_ttl else MAX_SESSION_TTL_SECONDS
        mem_ttl = 0 if (is_perm_disk or memory_only) else raw_ttl
        disk_ttl = 0 if (is_perm_disk or memory_only) else min(raw_ttl, eff_cap)

        cur = time.time() if now is None else float(now)
        pwd_bytes = _validate_master_password(master_password)

        if not security_qa or len(security_qa) < 2:
            raise VaultSecurityError("安全问答至少需要设置 2 道题")
        questions: list[str] = []
        answers: list[str] = []
        for q, a in security_qa:
            q_clean = str(q or "").strip()
            if not q_clean:
                raise VaultSecurityError("安全问题题目不能为空")
            questions.append(q_clean)
            answers.append(str(a or ""))
        qa_bytes = _encode_qa_secret(answers)

        norm_rk = parse_pqkey_content(recovery_key)
        rk_bytes = norm_rk.encode("utf-8")

        ok_mfa, _ = verify_totp(totp_secret_b32, totp_code, timestamp=cur)
        if not ok_mfa:
            raise VaultSecurityError("初始化 TOTP 动态验证码校验失败")

        clean_secrets: dict[str, str] = {}
        masked_index: dict[str, str] = {}
        for k, v in (initial_live_secrets or {}).items():
            k_clean = str(k or "").strip()
            v_clean = str(v or "").strip()
            if not k_clean or not v_clean:
                raise VaultSecurityError("初始实盘凭据键值均不能为空")
            clean_secrets[k_clean] = v_clean
            masked_index[k_clean] = mask_secret(v_clean)

        dek = secrets.token_bytes(_DEK_LEN)
        session_aes_key = b""
        try:
            slot_password = _seal_slot(dek, pwd_bytes, slot_name="slot_password")
            slot_questions = _seal_slot(dek, qa_bytes, slot_name="slot_questions")
            slot_recovery = _seal_slot(dek, rk_bytes, slot_name="slot_recovery_key")

            dek_aes_key = _derive_dek_aes_key(dek)
            secrets_raw = json.dumps(
                clean_secrets, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            live_secrets_cipher = _aead_seal_gcm(
                secrets_raw, dek_aes_key, aad=b"live_secrets_v2"
            )

            payload: dict[str, Any] = {
                "version": VAULT_SCHEMA_VERSION,
                "vault_magic": VAULT_MAGIC,
                "enrolled_at": cur,
                "totp_secret_b32": str(totp_secret_b32).strip().upper(),
                "security_questions": questions,
                "recovery_key_hint": _recovery_key_hint(norm_rk),
                "slots": {
                    "password": slot_password,
                    "questions": slot_questions,
                    "recovery_key": slot_recovery,
                },
                "live_secrets_cipher": live_secrets_cipher,
                "masked_index": masked_index,
                "failed_attempts": 0,
                "emergency_failed_attempts": 0,
                "lockout_until": 0.0,
                "emergency_locked": False,
                "emergency_reason": "",
            }
            session_aes_key = self._derive_session_aes_key(payload)

            with FileLock(self.vault_path.with_suffix(".lock")):
                if self.vault_path.exists():
                    raise VaultSecurityError("实盘安全金库已初始化，请先解锁或执行销毁重置")
                self._write_vault_unlocked(payload)
                self._zeroize_memory()
                self._dek_buf = bytearray(dek)
                self._session_aes_key = bytearray(session_aes_key)
                self._session_token = secrets.token_urlsafe(32)
                self._never_expire = is_perm_disk or memory_only
                self._memory_only = memory_only
                self._unsealed_until = 0.0 if (is_perm_disk or memory_only) else (cur + disk_ttl)
                self._ttl_seconds = 0 if (is_perm_disk or memory_only) else disk_ttl
                self._enrolled_at = float(payload["enrolled_at"])
                self._replay_cache.clear()
                if memory_only:
                    self._shred_session_file_unlocked()
                else:
                    self._write_session_file_unlocked(
                        dek=dek,
                        session_aes_key=session_aes_key,
                        session_token=self._session_token,
                        unsealed_until=0.0 if is_perm_disk else (cur + disk_ttl),
                        ttl_seconds=disk_ttl,
                        enrolled_at=self._enrolled_at,
                        never_expire=is_perm_disk,
                        persist_permanent=is_perm_disk,
                        max_ttl_seconds=eff_cap,
                    )
        finally:
            dek = b""
            session_aes_key = b""

        return {
            "ok": True,
            "session_token": self._session_token,
            "ttl_seconds": mem_ttl,
            "disk_ttl_seconds": disk_ttl,
            "never_expire": is_perm_disk or memory_only,
            "persist_permanent": is_perm_disk,
            "memory_only": memory_only,
            "recovery_key_hint": payload["recovery_key_hint"],
            "masked_keys": dict(masked_index),
        }

    def _shred_vault_file_unlocked(self) -> None:
        """仅在用户显式执行 factory_wipe_and_reset 时销毁磁盘 vault.pqv 与 .session 密文。"""
        self._zeroize_memory()
        self._replay_cache.clear()
        self._shred_session_file_unlocked()
        if self.vault_path.exists():
            try:
                size = max(self.vault_path.stat().st_size, 4096)
                with self.vault_path.open("r+b") as fh:
                    fh.write(os.urandom(size))
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError:
                pass
            self.vault_path.unlink(missing_ok=True)

    def _emit_security_audit(self, event: str, severity: str, details: dict[str, Any]) -> None:
        if self._audit_chain is not None:
            try:
                self._audit_chain.append(event, severity, details)
            except Exception:  # noqa: BLE001
                pass

    def _record_auth_failure(
        self,
        payload: dict[str, Any],
        cur: float,
        reason_msg: str,
        *,
        is_emergency_recovery: bool = False,
    ) -> None:
        in_emergency = bool(is_emergency_recovery or payload.get("emergency_locked", False))
        failed = int(payload.get("failed_attempts", 0)) + 1
        payload["failed_attempts"] = failed

        if in_emergency:
            em_failed = int(payload.get("emergency_failed_attempts", 0)) + 1
            payload["emergency_failed_attempts"] = em_failed
        else:
            em_failed = int(payload.get("emergency_failed_attempts", 0))

        # >=6 次认证失败（或急停恢复连续失败 >5 次）：严禁删除 .pqv 文件，改为非破坏性 3600s 严格锁定
        if failed >= 6 or em_failed > EMERGENCY_MAX_RECOVERY_ATTEMPTS:
            payload["lockout_until"] = cur + BRUTE_FORCE_HARD_LOCKOUT_SECONDS
            payload["emergency_locked"] = True
            payload["brute_force_locked"] = True
            payload["emergency_reason"] = "VAULT_BRUTE_FORCE_LOCKED"
            payload["last_security_event"] = "VAULT_BRUTE_FORCE_LOCKED"
            self._write_vault_unlocked(payload)
            self._zeroize_memory()
            self._shred_session_file_unlocked()

            evt_details = {
                "event": "VAULT_BRUTE_FORCE_LOCKED",
                "severity": "CRITICAL",
                "reason": "VAULT_BRUTE_FORCE_LOCKED",
                "failed_attempts": failed,
                "emergency_failed_attempts": em_failed,
                "lockout_until": payload["lockout_until"],
                "vault_preserved": True,
            }
            self._emit_security_audit("VAULT_BRUTE_FORCE_LOCKED", "CRITICAL", evt_details)
            if self._on_emergency_lock is not None:
                self._on_emergency_lock(evt_details)
            raise VaultSecurityError(
                "VAULT_BRUTE_FORCE_LOCKED",
                (
                    f"{reason_msg}（连续认证失败已达 {max(failed, em_failed)} 次，"
                    "已触发 3600 秒严格防爆破锁定；实盘金库密文完好保留，"
                    "冷却结束后必须使用离线恢复密钥配合 TOTP 动态验证码解锁）"
                ),
            )

        if in_emergency:
            payload["emergency_locked"] = True
            self._write_vault_unlocked(payload)
            self._zeroize_memory()
            self._shred_session_file_unlocked()
            remaining = max(0, EMERGENCY_MAX_RECOVERY_ATTEMPTS - em_failed)
            warn_suffix = (
                f"（急停恢复第 {em_failed}/{EMERGENCY_MAX_RECOVERY_ATTEMPTS} 次失败，"
                f"剩余 {remaining} 次尝试后将进入 3600 秒严格防爆破锁定）"
            )
            raise VaultSecurityError(f"{reason_msg}{warn_suffix}")

        trigger_emergency = False
        if failed == 3:
            payload["lockout_until"] = cur + 15.0
        elif failed == 4:
            payload["lockout_until"] = cur + 60.0
        elif failed >= 5:
            payload["lockout_until"] = cur + 900.0
            payload["emergency_locked"] = True
            payload["emergency_reason"] = "brute_force_lockout"
            payload["emergency_failed_attempts"] = 0
            trigger_emergency = True

        self._write_vault_unlocked(payload)

        if trigger_emergency:
            self._zeroize_memory()
            self._shred_session_file_unlocked()
            if self._on_emergency_lock is not None:
                self._on_emergency_lock(
                    {
                        "reason": "brute_force_lockout",
                        "failed_attempts": failed,
                        "lockout_until": payload["lockout_until"],
                    }
                )
        raise VaultSecurityError(reason_msg)

    def unseal(
        self,
        *,
        totp_code: str,
        auth_method: str,
        master_password: str = "",
        security_answers: Sequence[str] | None = None,
        recovery_key: str = "",
        ttl_seconds: int = MAX_SESSION_TTL_SECONDS,
        persist_permanent: bool = False,
        allow_extended_ttl: bool = False,
        now: float | None = None,
        is_emergency_recovery: bool = False,
    ) -> dict[str, Any]:
        """双因子解封金库：TOTP (防重放) + 三槽之一。
        - persist_permanent=True：用户显式启用本机硬件锁永久解封（跨重启永不回锁，直到手动封存或 KILL）；
        - persist_permanent=False 且 ttl_seconds<=0：仅内存态解封（绝不写入 .session 文件）。
        """
        raw_ttl = int(ttl_seconds)
        is_perm_disk = bool(persist_permanent)
        memory_only = (not is_perm_disk) and (raw_ttl <= 0)
        eff_cap = MAX_EXTENDED_SESSION_TTL_SECONDS if allow_extended_ttl else MAX_SESSION_TTL_SECONDS
        mem_ttl = 0 if (is_perm_disk or memory_only) else raw_ttl
        disk_ttl = 0 if (is_perm_disk or memory_only) else min(raw_ttl, eff_cap)
        cur = time.time() if now is None else float(now)

        with self._lock, FileLock(self.vault_path.with_suffix(".lock")):
            payload = self._read_vault_unlocked()
            lockout_until = float(payload.get("lockout_until", 0.0))
            if cur < lockout_until:
                remain = max(1, int(lockout_until - cur))
                raise VaultSecurityError(f"安全金库处于冷却锁定中，请 {remain} 秒后再试")

            currently_emergency_locked = bool(payload.get("emergency_locked", False))
            brute_force_locked = bool(payload.get("brute_force_locked", False)) or (
                str(payload.get("emergency_reason", "")) == "VAULT_BRUTE_FORCE_LOCKED"
            )
            in_emergency = bool(is_emergency_recovery or currently_emergency_locked)
            method = str(auth_method or "").strip().lower()

            # 处于 >=6 次暴力破解锁定态 (VAULT_BRUTE_FORCE_LOCKED) 时，强制仅允许离线恢复密钥 + TOTP 解锁
            if brute_force_locked and method != "recovery_key":
                self._record_auth_failure(
                    payload,
                    cur,
                    "安全金库处于防爆破锁定状态，必须使用离线恢复密钥 (recovery_key) 配合 TOTP 动态验证码解锁",
                    is_emergency_recovery=True,
                )

            totp_secret = str(payload.get("totp_secret_b32", ""))
            clean_totp = "".join(ch for ch in str(totp_code or "") if not ch.isspace())
            ok_mfa, matched_step = verify_totp(
                totp_secret,
                clean_totp,
                timestamp=cur,
                replay_cache=self._replay_cache,
            )
            used_steps = [int(x) for x in (payload.get("used_totp_steps") or []) if isinstance(x, int)]
            if not ok_mfa or matched_step is None or matched_step in used_steps:
                self._record_auth_failure(
                    payload,
                    cur,
                    "TOTP 动态验证码无效或已被重放",
                    is_emergency_recovery=in_emergency,
                )
            # 一旦 TOTP 步进匹配成功立即标记已消费并落盘（防旁路窥探者在密码输错后重放同一 TOTP 碰撞密码，且跨重启生效）
            used_steps.append(int(matched_step))
            payload["used_totp_steps"] = used_steps[-16:]

            slots = payload.get("slots", {})
            try:
                if method == "password":
                    if not master_password:
                        raise VaultSecurityError("主交易密码不能为空")
                    dek = _open_slot(
                        slots["password"],
                        master_password.encode("utf-8"),
                        slot_name="slot_password",
                    )
                elif method == "questions":
                    expected_count = len(payload.get("security_questions", []))
                    if not security_answers or len(security_answers) != expected_count:
                        raise VaultSecurityError("安全问题答案数量不匹配")
                    qa_bytes = _encode_qa_secret(security_answers)
                    dek = _open_slot(
                        slots["questions"],
                        qa_bytes,
                        slot_name="slot_questions",
                    )
                elif method == "recovery_key":
                    norm_rk = parse_pqkey_content(recovery_key)
                    dek = _open_slot(
                        slots["recovery_key"],
                        norm_rk.encode("utf-8"),
                        slot_name="slot_recovery_key",
                    )
                else:
                    raise VaultSecurityError(f"不支持的认证槽位类型: {auth_method}")
            except KeyError as exc:
                self._record_auth_failure(
                    payload,
                    cur,
                    f"密钥槽缺失: {exc}",
                    is_emergency_recovery=in_emergency,
                )
            except VaultSecurityError as exc:
                self._record_auth_failure(
                    payload,
                    cur,
                    str(exc),
                    is_emergency_recovery=in_emergency,
                )

            # 双因子全部校验成功：清零失败计数并持久化状态
            payload["failed_attempts"] = 0
            payload["emergency_failed_attempts"] = 0
            payload["lockout_until"] = 0.0
            payload["emergency_locked"] = False
            payload["brute_force_locked"] = False
            payload["emergency_reason"] = ""
            self._write_vault_unlocked(payload)

            session_aes_key = self._derive_session_aes_key(payload)
            self._zeroize_memory()
            self._dek_buf = bytearray(dek)
            self._session_aes_key = bytearray(session_aes_key)
            self._session_token = secrets.token_urlsafe(32)
            self._never_expire = is_perm_disk or memory_only
            self._memory_only = memory_only
            self._unsealed_until = 0.0 if (is_perm_disk or memory_only) else (cur + disk_ttl)
            self._ttl_seconds = 0 if (is_perm_disk or memory_only) else disk_ttl
            self._enrolled_at = float(payload.get("enrolled_at", 0.0))
            if memory_only:
                self._shred_session_file_unlocked()
            else:
                self._write_session_file_unlocked(
                    dek=dek,
                    session_aes_key=session_aes_key,
                    session_token=self._session_token,
                    unsealed_until=0.0 if is_perm_disk else (cur + disk_ttl),
                    ttl_seconds=disk_ttl,
                    enrolled_at=self._enrolled_at,
                    never_expire=is_perm_disk,
                    persist_permanent=is_perm_disk,
                    max_ttl_seconds=eff_cap,
                )
            dek = b""
            session_aes_key = b""

            return {
                "ok": True,
                "session_token": self._session_token,
                "ttl_seconds": mem_ttl,
                "disk_ttl_seconds": disk_ttl,
                "never_expire": is_perm_disk or memory_only,
                "persist_permanent": is_perm_disk,
                "memory_only": memory_only,
            }

    def switch_session_policy(
        self,
        *,
        persist_permanent: bool = False,
        ttl_seconds: int = MAX_SESSION_TTL_SECONDS,
        allow_extended_ttl: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        """在当前已解封态下原地切换会话租期策略（支持一键切换为本机硬件锁永久不回锁）。"""
        cur = time.time() if now is None else float(now)
        dek = self._check_unsealed(now=cur)
        raw_ttl = int(ttl_seconds)
        is_perm_disk = bool(persist_permanent)
        memory_only = (not is_perm_disk) and (raw_ttl <= 0)
        eff_cap = MAX_EXTENDED_SESSION_TTL_SECONDS if allow_extended_ttl else MAX_SESSION_TTL_SECONDS
        disk_ttl = 0 if (is_perm_disk or memory_only) else max(3600, min(raw_ttl, eff_cap))

        with self._lock, FileLock(self.vault_path.with_suffix(".lock")):
            payload = self._read_vault_unlocked()
            session_aes_key = self._derive_session_aes_key(payload)
            self._session_aes_key = bytearray(session_aes_key)
            if not self._session_token:
                self._session_token = secrets.token_urlsafe(32)
            self._enrolled_at = float(payload.get("enrolled_at", self._enrolled_at or 0.0))
            self._never_expire = is_perm_disk or memory_only
            self._memory_only = memory_only
            self._unsealed_until = 0.0 if (is_perm_disk or memory_only) else (cur + disk_ttl)
            self._ttl_seconds = 0 if (is_perm_disk or memory_only) else disk_ttl
            if memory_only:
                self._shred_session_file_unlocked()
            else:
                self._write_session_file_unlocked(
                    dek=dek,
                    session_aes_key=session_aes_key,
                    session_token=self._session_token,
                    unsealed_until=self._unsealed_until,
                    ttl_seconds=disk_ttl,
                    enrolled_at=self._enrolled_at,
                    never_expire=is_perm_disk,
                    persist_permanent=is_perm_disk,
                    max_ttl_seconds=eff_cap,
                )
        return {
            "ok": True,
            "ttl_seconds": self._ttl_seconds,
            "never_expire": self._never_expire,
            "persist_permanent": is_perm_disk,
            "memory_only": memory_only,
        }

    def verify_step_up_mfa(
        self,
        totp_code: str,
        *,
        now: float | None = None,
    ) -> bool:
        """在已解封态下执行实盘启用前的二次新鲜 TOTP 步进校验。"""
        cur = time.time() if now is None else float(now)
        self._check_unsealed(now=cur)

        with self._lock, FileLock(self.vault_path.with_suffix(".lock")):
            payload = self._read_vault_unlocked()
            lockout_until = float(payload.get("lockout_until", 0.0))
            if cur < lockout_until:
                remain = max(1, int(lockout_until - cur))
                raise VaultSecurityError(f"安全金库处于冷却锁定中，请 {remain} 秒后再试")

            totp_secret = str(payload.get("totp_secret_b32", ""))
            ok_mfa, matched_step = verify_totp(
                totp_secret,
                totp_code,
                timestamp=cur,
                replay_cache=self._replay_cache,
            )
            used_steps = [int(x) for x in (payload.get("used_totp_steps") or []) if isinstance(x, int)]
            if not ok_mfa or matched_step is None or matched_step in used_steps:
                self._record_auth_failure(payload, cur, "Step-Up TOTP 动态验证码无效或已被重放")

            used_steps.append(int(matched_step))
            payload["used_totp_steps"] = used_steps[-16:]
            payload["failed_attempts"] = 0
            payload["lockout_until"] = 0.0
            self._write_vault_unlocked(payload)
        return True

    def verify_totp_for_admin_reset(
        self,
        totp_code: str,
        *,
        now: float | None = None,
    ) -> bool:
        """校验已绑定的 Authenticator 6 位动态验证码以授权重置本地管理员登录密码（支持金库封存态）。"""
        cur = time.time() if now is None else float(now)
        with self._lock, FileLock(self.vault_path.with_suffix(".lock")):
            if not self.vault_path.is_file():
                raise VaultSecurityError("尚未初始化四要素安全金库与身份验证器（Authenticator），无法通过验证器重置密码")
            payload = self._read_vault_unlocked()
            if not payload.get("enrolled") or not payload.get("totp_secret_b32"):
                raise VaultSecurityError("尚未绑定 Authenticator 身份验证器，仅可通过恢复出厂设置重置系统")
            lockout_until = float(payload.get("lockout_until", 0.0))
            if cur < lockout_until:
                remain = max(1, int(lockout_until - cur))
                raise VaultSecurityError(f"身份验证器处于安全冷却锁定中，请 {remain} 秒后再试")

            totp_secret = str(payload.get("totp_secret_b32", ""))
            ok_mfa, matched_step = verify_totp(
                totp_secret,
                str(totp_code or "").strip(),
                timestamp=cur,
                replay_cache=self._replay_cache,
            )
            used_steps = [int(x) for x in (payload.get("used_totp_steps") or []) if isinstance(x, int)]
            if not ok_mfa or matched_step is None or matched_step in used_steps:
                self._record_auth_failure(payload, cur, "Authenticator 6 位动态验证码无效或已被使用")

            used_steps.append(int(matched_step))
            payload["used_totp_steps"] = used_steps[-16:]
            payload["failed_attempts"] = 0
            payload["lockout_until"] = 0.0
            self._write_vault_unlocked(payload)
        return True

    def seal_and_zeroize(
        self,
        *,
        emergency: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """原地逐字节清零内存 DEK、物理粉碎本机会话票据并封存金库；若 emergency=True 则持久化急停锁定标志。"""
        self._zeroize_memory()

        payload: dict[str, Any] | None = None
        if self.vault_path.exists() or self.session_path.exists():
            with FileLock(self.vault_path.with_suffix(".lock")):
                self._shred_session_file_unlocked()
                if emergency and self.vault_path.exists():
                    payload = self._read_vault_unlocked()
                    payload["emergency_locked"] = True
                    payload["emergency_reason"] = str(reason or "emergency_seal")
                    payload["emergency_failed_attempts"] = 0
                    payload["lockout_until"] = 0.0
                    self._write_vault_unlocked(payload)
        if emergency and payload is not None and self._on_emergency_lock is not None:
            self._on_emergency_lock(
                {
                    "reason": str(reason or "emergency_seal"),
                    "failed_attempts": int(payload.get("failed_attempts", 0)),
                    "lockout_until": float(payload.get("lockout_until", 0.0)),
                }
            )

        return {
            "ok": True,
            "sealed": True,
            "emergency": bool(emergency),
            "reason": str(reason or ""),
        }

    # ------------------------------------------------------------------
    # 实盘 API 凭据加密读写与脱敏索引
    # ------------------------------------------------------------------

    def _decrypt_secrets_map(self, payload: dict[str, Any], dek: bytes) -> dict[str, str]:
        cipher_env = payload.get("live_secrets_cipher")
        if not isinstance(cipher_env, dict):
            raise VaultSecurityError("实盘凭据密文结构无效")
        if cipher_env.get("v") == VAULT_MAGIC or cipher_env.get("alg") == "AES-256-GCM":
            raw = _aead_open_gcm(
                cipher_env,
                _derive_dek_aes_key(dek),
                aad=b"live_secrets_v2",
            )
        else:
            enc_key, mac_key = _derive_dek_subkeys(dek)
            raw = _aead_open_legacy_v1(
                cipher_env,
                enc_key,
                mac_key,
                aad=b"live_secrets_v1",
            )
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultSecurityError("实盘凭据密文内容损坏") from exc
        if not isinstance(data, dict):
            raise VaultSecurityError("实盘凭据密文结构无效")
        return {str(k): str(v) for k, v in data.items()}

    def _encrypt_secrets_map(
        self,
        payload: dict[str, Any],
        secrets_map: dict[str, str],
        dek: bytes,
    ) -> None:
        raw = json.dumps(secrets_map, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        payload["version"] = VAULT_SCHEMA_VERSION
        payload["vault_magic"] = VAULT_MAGIC
        payload["live_secrets_cipher"] = _aead_seal_gcm(
            raw, _derive_dek_aes_key(dek), aad=b"live_secrets_v2"
        )
        payload["masked_index"] = {k: mask_secret(v) for k, v in secrets_map.items()}

    def set_live_secret(
        self,
        name: str,
        value: str,
        *,
        now: float | None = None,
    ) -> None:
        key_name = str(name or "").strip()
        key_val = str(value or "").strip()
        if not key_name or not key_val:
            raise ValueError("实盘凭据名称和值均不能为空")
        dek = self._check_unsealed(now=now)
        try:
            with FileLock(self.vault_path.with_suffix(".lock")):
                payload = self._read_vault_unlocked()
                secrets_map = self._decrypt_secrets_map(payload, dek)
                secrets_map[key_name] = key_val
                self._encrypt_secrets_map(payload, secrets_map, dek)
                self._write_vault_unlocked(payload)
        finally:
            dek = b""

    def get_live_secret(
        self,
        name: str,
        *,
        now: float | None = None,
    ) -> str:
        key_name = str(name or "").strip()
        dek = self._check_unsealed(now=now)
        try:
            with FileLock(self.vault_path.with_suffix(".lock")):
                payload = self._read_vault_unlocked()
                secrets_map = self._decrypt_secrets_map(payload, dek)
                return secrets_map.get(key_name, "")
        finally:
            dek = b""

    def delete_live_secret(
        self,
        name: str,
        *,
        now: float | None = None,
    ) -> bool:
        key_name = str(name or "").strip()
        dek = self._check_unsealed(now=now)
        try:
            with FileLock(self.vault_path.with_suffix(".lock")):
                payload = self._read_vault_unlocked()
                secrets_map = self._decrypt_secrets_map(payload, dek)
                if key_name not in secrets_map:
                    return False
                secrets_map.pop(key_name, None)
                self._encrypt_secrets_map(payload, secrets_map, dek)
                self._write_vault_unlocked(payload)
                return True
        finally:
            dek = b""

    def list_masked_keys(self) -> dict[str, str]:
        if not self.vault_path.exists():
            return {}
        with FileLock(self.vault_path.with_suffix(".lock")):
            payload = self._read_vault_unlocked()
        idx = payload.get("masked_index", {})
        if not isinstance(idx, dict):
            return {}
        return {str(k): str(v) for k, v in idx.items()}

    # ------------------------------------------------------------------
    # 彻底销毁并重置金库（支持强制身份校验防未授权本地 DoS 清空）
    # ------------------------------------------------------------------

    def verify_wipe_credentials(
        self,
        *,
        recovery_key: str = "",
        master_password: str = "",
        totp_code: str = "",
        now: float | None = None,
    ) -> bool:
        """校验销毁重置凭据：有效的 256-bit 恢复密钥（解封 recovery_key 槽），或非急停锁定下的有效主密码 + TOTP。"""
        if not self.is_enrolled():
            return False
        cur = time.time() if now is None else float(now)

        with self._lock, FileLock(self.vault_path.with_suffix(".lock")):
            try:
                payload = self._read_vault_unlocked()
            except VaultError:
                return False

            slots = payload.get("slots", {})
            rk_input = str(recovery_key or "").strip()
            if rk_input:
                try:
                    norm_rk = parse_pqkey_content(rk_input)
                    dek = _open_slot(
                        slots["recovery_key"],
                        norm_rk.encode("utf-8"),
                        slot_name="slot_recovery_key",
                    )
                    valid_rk = len(dek) == _DEK_LEN
                    dek = b""
                    if valid_rk:
                        return True
                except (KeyError, VaultError):
                    pass
                try:
                    self._record_auth_failure(
                        payload,
                        cur,
                        "销毁金库恢复密钥校验失败",
                        is_emergency_recovery=True,
                    )
                except VaultError:
                    pass
                return False

            if bool(payload.get("emergency_locked", False)):
                return False
            if cur < float(payload.get("lockout_until", 0.0)):
                return False

            pwd_input = str(master_password or "")
            clean_totp = "".join(ch for ch in str(totp_code or "") if not ch.isspace())
            if not pwd_input or not clean_totp:
                return False

            totp_secret = str(payload.get("totp_secret_b32", ""))
            used_steps = [
                int(x) for x in (payload.get("used_totp_steps") or []) if isinstance(x, int)
            ]
            temp_replay = set(self._replay_cache)
            ok_mfa, matched_step = verify_totp(
                totp_secret,
                clean_totp,
                timestamp=cur,
                replay_cache=temp_replay,
            )
            if not ok_mfa or matched_step is None or matched_step in used_steps:
                try:
                    self._record_auth_failure(payload, cur, "销毁金库 TOTP 动态验证码校验失败")
                except VaultError:
                    pass
                return False

            try:
                dek = _open_slot(
                    slots["password"],
                    pwd_input.encode("utf-8"),
                    slot_name="slot_password",
                )
                valid_pwd = len(dek) == _DEK_LEN
                dek = b""
                if valid_pwd:
                    return True
            except (KeyError, VaultError):
                pass

            try:
                used_steps.append(int(matched_step))
                payload["used_totp_steps"] = used_steps[-16:]
                self._record_auth_failure(payload, cur, "销毁金库主交易密码校验失败")
            except VaultError:
                pass
            return False

    def factory_wipe_and_reset(
        self,
        *,
        confirm_phrase: str,
        require_auth: bool = False,
        recovery_key: str = "",
        master_password: str = "",
        totp_code: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        """校验确认短语（及可选强制身份认证）后清零内存、随机覆写并销毁磁盘 vault.pqv。"""
        cleaned = str(confirm_phrase or "").strip()
        if cleaned not in _WIPE_CONFIRM_PHRASES and cleaned.upper() != "WIPE VAULT":
            raise VaultSecurityError("销毁确认短语不匹配，拒绝执行金库重置")

        if require_auth and self.is_enrolled():
            if not self.verify_wipe_credentials(
                recovery_key=recovery_key,
                master_password=master_password,
                totp_code=totp_code,
                now=now,
            ):
                raise VaultSecurityError(
                    "VAULT_WIPE_AUTH_REQUIRED",
                    "销毁重置已初始化的实盘安全金库需要提供有效离线恢复密钥，或主交易密码配合 TOTP 验证码",
                )

        self._zeroize_memory()
        self._replay_cache.clear()

        lock_path = self.vault_path.with_suffix(".lock")
        with FileLock(lock_path):
            self._shred_vault_file_unlocked()
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass

        return {"ok": True, "wiped": True}


__all__ = [
    "BRUTE_FORCE_HARD_LOCKOUT_SECONDS",
    "EMERGENCY_MAX_RECOVERY_ATTEMPTS",
    "MAX_SESSION_TTL_SECONDS",
    "SovereignVault",
    "VAULT_MAGIC",
    "VAULT_SCHEMA_VERSION",
    "VaultAutoShreddedError",
    "VaultError",
    "VaultSealedError",
    "VaultSecurityError",
    "generate_recovery_key",
    "parse_pqkey_content",
]
