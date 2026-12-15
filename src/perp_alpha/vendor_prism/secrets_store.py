"""统一跨平台加密凭据管理（Windows DPAPI + Linux/macOS/Docker 标准库 AEAD 信封）。

所有敏感凭据（DeepSeek API Key、SEC User-Agent、嘉信凭据）只保存在用户本地安全目录
（支持 `PRISMQUANT_SECRETS_DIR` 自定义），绝不以明文形式存放在项目代码目录中。
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from perp_alpha.vendor_prism.io_utils import FileLock

if TYPE_CHECKING:
    from perp_alpha.vendor_prism.security.sovereign_vault import SovereignVault

STORE_PREFIX = b"AQS1"
LEGACY_POSIX_PREFIX = b"PQS1"
POSIX_PREFIX = b"PQS2"
_POSIX_SALT_LEN = 16
_POSIX_GCM_NONCE_LEN = 12
_POSIX_GCM_TAG_LEN = 16
_LEGACY_POSIX_NONCE_LEN = 16
_LEGACY_POSIX_TAG_LEN = 32
_PBKDF2_ITERATIONS = 600_000
_LEGACY_PBKDF2_ITERATIONS = 120_000
_MIN_PBKDF2_ITERATIONS = 100_000
_MAX_PBKDF2_ITERATIONS = 10_000_000
_LEGACY_MASTER_KEY_FILE = ".prismquant_master.key"
_MASTER_KEY_FILE = "master.key"

_AUDIT_KEY_LOCK = threading.RLock()
_AUDIT_KEY_CACHE: dict[tuple[str, str], bytes] = {}
_POSIX_KDF_LOCK = threading.RLock()
_POSIX_KDF_CACHE: dict[tuple[bytes, bytes, int], bytes] = {}
_POSIX_KDF_CACHE_MAX = 64

LIVE_TRADING_SECRET_KEYS = frozenset(
    {
        "binance_api_key",
        "binance_api_secret",
        "bybit_api_key",
        "bybit_api_secret",
        "okx_api_key",
        "okx_api_secret",
        "okx_api_passphrase",
        "bitget_api_key",
        "bitget_api_secret",
        "bitget_api_passphrase",
        "gateio_api_key",
        "gateio_api_secret",
        "kucoin_api_key",
        "kucoin_api_secret",
        "kucoin_api_passphrase",
        "hyperliquid_wallet_address",
        "hyperliquid_private_key",
        "alpaca_api_key",
        "alpaca_api_secret",
        "tradier_access_token",
        "tradier_account_id",
        "schwab_client_id",
        "schwab_client_secret",
        "ibkr_account_id",
        "polymarket_private_key",
    }
)

_VAULT_CACHE_LOCK = threading.RLock()
_VAULT_CACHE: dict[Path, Any] = {}


class SecretStoreError(RuntimeError):
    """凭据读写或加解密失败。"""


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _is_windows() -> bool:
    return os.name == "nt"


def app_data_dir() -> Path:
    custom = os.environ.get("PRISMQUANT_SECRETS_DIR", "").strip()
    if custom:
        return Path(custom).expanduser()
    if _is_windows():
        root = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        legacy_dir = Path(root) / "AIQuant"
        if legacy_dir.exists():
            return legacy_dir
        return Path(root) / "PrismQuant"
    return Path.home() / ".config" / "prismquant"


def default_secrets_path() -> Path:
    return app_data_dir() / "app-secrets.dpapi"


def _resolve_target(path: Path | None) -> Path:
    if path is None:
        return default_secrets_path()
    return path if isinstance(path, Path) else Path(path)


def default_vault_path(secrets_path: Path | None = None) -> Path:
    """返回与目标凭据库同目录下的零信任实盘金库路径 (sovereign-vault.pqv)。"""
    target = _resolve_target(secrets_path)
    return target.parent / "sovereign-vault.pqv"


def get_vault_for_path(
    vault_path: Path | str,
    *,
    on_emergency_lock: Any = None,
) -> "SovereignVault":
    """按规范化金库路径获取单例缓存的 SovereignVault 实例。"""
    from perp_alpha.vendor_prism.security.sovereign_vault import SovereignVault

    vpath = Path(vault_path)
    try:
        cache_key = vpath.resolve()
    except OSError:
        cache_key = vpath
    with _VAULT_CACHE_LOCK:
        vault = _VAULT_CACHE.get(cache_key)
        if vault is None:
            vault = SovereignVault(cache_key, on_emergency_lock=on_emergency_lock)
            _VAULT_CACHE[cache_key] = vault
        elif on_emergency_lock is not None:
            vault._on_emergency_lock = on_emergency_lock
        return vault


def get_vault_for_secrets_path(
    secrets_path: Path | None = None,
    *,
    on_emergency_lock: Any = None,
) -> "SovereignVault":
    """获取与指定凭据库目录绑定的 SovereignVault 单例缓存实例。"""
    return get_vault_for_path(
        default_vault_path(secrets_path),
        on_emergency_lock=on_emergency_lock,
    )


def extract_live_secrets_for_vault(path: Path | None = None) -> dict[str, str]:
    """提取旧 DPAPI 凭据库中已配置的实盘交易密钥，用于金库初始化自动迁移。"""
    try:
        values = _read_all(path)
    except SecretStoreError:
        return {}
    out: dict[str, str] = {}
    for key in sorted(LIVE_TRADING_SECRET_KEYS):
        val = str(values.get(key, "") or "").strip()
        if val:
            out[key] = val
    return out


def purge_live_secrets_from_legacy_store(path: Path | None = None) -> list[str]:
    """从旧 DPAPI 凭据库外层字典中移除已迁入金库的实盘交易密钥（保留非交易密钥）。"""
    target = _resolve_target(path)
    if not target.exists():
        return []
    removed: list[str] = []
    with FileLock(target.with_suffix(".lock")):
        try:
            values = _read_all_unlocked(target)
        except SecretStoreError:
            return []
        for key in sorted(LIVE_TRADING_SECRET_KEYS):
            if key in values:
                values.pop(key, None)
                removed.append(key)
        if removed:
            _write_all_unlocked(values, target)
    return removed


def _dpapi(data: bytes, protect: bool = False) -> bytes:
    if not _is_windows():
        raise SecretStoreError("DPAPI 加密存储仅支持 Windows 系统")
    source_buf = ctypes.create_string_buffer(data)
    source = _DataBlob(len(data), ctypes.cast(source_buf, ctypes.POINTER(ctypes.c_ubyte)))
    output = _DataBlob()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    func = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if protect:
        func.argtypes = [
            ctypes.POINTER(_DataBlob), wintypes.LPCWSTR, ctypes.POINTER(_DataBlob),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
        ]
    else:
        func.argtypes = [
            ctypes.POINTER(_DataBlob), ctypes.c_void_p,
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(_DataBlob),
        ]
    func.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if protect:
        ok = func(ctypes.byref(source), None, None, None, None, flags, ctypes.byref(output))
    else:
        ok = func(ctypes.byref(source), None, None, None, None, flags, ctypes.byref(output))
    if not ok:
        raise SecretStoreError(f"Windows DPAPI 操作失败，错误码 {ctypes.get_last_error()}")
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))


def _atomic_write_bytes(target: Path, encrypted: bytes, *, retries: int = 5, retry_delay_s: float = 0.015) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix="aqs-", suffix=".tmp", delete=False) as fh:
            temporary = Path(fh.name)
            fh.write(encrypted)
            fh.flush()
            os.fsync(fh.fileno())

        last_err: OSError | None = None
        for attempt in range(max(1, retries)):
            try:
                os.replace(temporary, target)
                temporary = None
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
    except OSError:
        raise SecretStoreError("无法安全写入加密凭据文件") from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def clear_posix_kdf_cache() -> None:
    """清空进程内 POSIX PBKDF2 派生密钥缓存。"""
    with _POSIX_KDF_LOCK:
        _POSIX_KDF_CACHE.clear()


def _derive_posix_aes_key(
    key_material: bytes,
    salt: bytes,
    iterations: int = _PBKDF2_ITERATIONS,
) -> bytes:
    iters = int(iterations)
    cache_key = (hashlib.sha256(key_material).digest(), bytes(salt), iters)
    with _POSIX_KDF_LOCK:
        cached = _POSIX_KDF_CACHE.get(cache_key)
        if cached is not None:
            return cached
    derived = hashlib.pbkdf2_hmac("sha256", key_material, salt, iters, dklen=32)
    with _POSIX_KDF_LOCK:
        if len(_POSIX_KDF_CACHE) >= _POSIX_KDF_CACHE_MAX:
            _POSIX_KDF_CACHE.pop(next(iter(_POSIX_KDF_CACHE)))
        _POSIX_KDF_CACHE[cache_key] = derived
    return derived


def _derive_posix_keys(
    key_material: bytes,
    salt: bytes,
    iterations: int = _LEGACY_PBKDF2_ITERATIONS,
) -> tuple[bytes, bytes]:
    """仅用于旧版 PQS1 信封向后兼容只读解密。"""
    dk = hashlib.pbkdf2_hmac("sha256", key_material, salt, int(iterations), dklen=64)
    return dk[:32], dk[32:]


def _posix_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """仅用于旧版 PQS1 信封向后兼容只读解密。"""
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


def _posix_seal(
    data: bytes,
    key_material: bytes,
    *,
    iterations: int = _PBKDF2_ITERATIONS,
) -> bytes:
    """使用 NIST AES-256-GCM + PBKDF2-HMAC-SHA256 (默认 600,000 次迭代) 封装 PQS2 信封。"""
    if not key_material:
        raise SecretStoreError("POSIX 主密钥不能为空")
    iters = int(iterations)
    if iters < _MIN_PBKDF2_ITERATIONS or iters > _MAX_PBKDF2_ITERATIONS:
        raise SecretStoreError("POSIX KDF 迭代次数超出安全允许范围")
    salt = os.urandom(_POSIX_SALT_LEN)
    nonce = os.urandom(_POSIX_GCM_NONCE_LEN)
    aes_key = _derive_posix_aes_key(key_material, salt, iters)
    header = POSIX_PREFIX + iters.to_bytes(4, "big") + salt + nonce
    ct_with_tag = AESGCM(aes_key).encrypt(nonce, data, header)
    return header + ct_with_tag


def _posix_open_legacy_v1(blob: bytes, key_material: bytes) -> bytes:
    min_len = (
        len(LEGACY_POSIX_PREFIX)
        + _POSIX_SALT_LEN
        + _LEGACY_POSIX_NONCE_LEN
        + _LEGACY_POSIX_TAG_LEN
    )
    if not blob.startswith(LEGACY_POSIX_PREFIX) or len(blob) < min_len:
        raise SecretStoreError("加密凭据文件格式无效")
    offset = len(LEGACY_POSIX_PREFIX)
    salt = blob[offset : offset + _POSIX_SALT_LEN]
    nonce = blob[offset + _POSIX_SALT_LEN : offset + _POSIX_SALT_LEN + _LEGACY_POSIX_NONCE_LEN]
    ciphertext = blob[
        offset + _POSIX_SALT_LEN + _LEGACY_POSIX_NONCE_LEN : -_LEGACY_POSIX_TAG_LEN
    ]
    tag = blob[-_LEGACY_POSIX_TAG_LEN:]
    enc_key, mac_key = _derive_posix_keys(key_material, salt, _LEGACY_PBKDF2_ITERATIONS)
    expected_tag = hmac.new(mac_key, blob[:-_LEGACY_POSIX_TAG_LEN], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise SecretStoreError("加密凭据完整性校验失败")
    stream = _posix_keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def _posix_open(blob: bytes, key_material: bytes) -> bytes:
    if not key_material:
        raise SecretStoreError("POSIX 主密钥不能为空")
    if blob.startswith(POSIX_PREFIX):
        header_len = len(POSIX_PREFIX) + 4 + _POSIX_SALT_LEN + _POSIX_GCM_NONCE_LEN
        min_len = header_len + _POSIX_GCM_TAG_LEN
        if len(blob) < min_len:
            raise SecretStoreError("加密凭据文件格式无效")
        iters = int.from_bytes(blob[4:8], "big")
        if iters < _MIN_PBKDF2_ITERATIONS or iters > _MAX_PBKDF2_ITERATIONS:
            raise SecretStoreError("加密凭据 KDF 参数无效")
        salt = blob[8 : 8 + _POSIX_SALT_LEN]
        nonce = blob[8 + _POSIX_SALT_LEN : header_len]
        header = blob[:header_len]
        ct_with_tag = blob[header_len:]
        aes_key = _derive_posix_aes_key(key_material, salt, iters)
        try:
            return AESGCM(aes_key).decrypt(nonce, ct_with_tag, header)
        except Exception:  # noqa: BLE001
            raise SecretStoreError("加密凭据完整性校验失败") from None
    if blob.startswith(LEGACY_POSIX_PREFIX):
        return _posix_open_legacy_v1(blob, key_material)
    raise SecretStoreError("加密凭据文件格式无效")


def _default_posix_master_key_path() -> Path:
    return Path.home() / ".config" / "prismquant" / _MASTER_KEY_FILE


def _read_existing_master_key_file(key_file: Path) -> bytes:
    with FileLock(key_file.with_suffix(".lock")):
        try:
            raw_key = key_file.read_text(encoding="utf-8").strip()
        except OSError:
            raise SecretStoreError("无法读取 POSIX 主密钥文件") from None
        if not raw_key:
            raise SecretStoreError("POSIX 主密钥文件为空")
        return raw_key.encode("utf-8")


def _read_or_create_master_key_file(key_file: Path) -> bytes:
    key_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(key_file.parent, 0o700)
    except OSError:
        pass
    with FileLock(key_file.with_suffix(".lock")):
        if key_file.exists():
            try:
                raw_key = key_file.read_text(encoding="utf-8").strip()
            except OSError:
                raise SecretStoreError("无法读取 POSIX 主密钥文件") from None
            if not raw_key:
                raise SecretStoreError("POSIX 主密钥文件为空")
            return raw_key.encode("utf-8")
        generated = secrets.token_hex(32)
        _atomic_write_bytes(key_file, generated.encode("utf-8"))
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return generated.encode("utf-8")


def _resolve_posix_master_key(target: Path) -> bytes:
    env_key = os.environ.get("PRISMQUANT_MASTER_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    env_key_file = os.environ.get("PRISMQUANT_MASTER_KEY_FILE", "").strip()
    if env_key_file:
        return _read_or_create_master_key_file(Path(env_key_file).expanduser())

    legacy_key_file = target.parent / _LEGACY_MASTER_KEY_FILE
    if legacy_key_file.is_file():
        return _read_existing_master_key_file(legacy_key_file)

    primary_key_file = _default_posix_master_key_path()
    try:
        return _read_or_create_master_key_file(primary_key_file)
    except (OSError, SecretStoreError):
        uid_tag = str(os.getuid()) if hasattr(os, "getuid") else "local"
        sandbox_key_file = (
            Path(tempfile.gettempdir()) / f"prismquant-keystore-{uid_tag}" / _MASTER_KEY_FILE
        )
        try:
            return _read_or_create_master_key_file(sandbox_key_file)
        except (OSError, SecretStoreError):
            return _read_or_create_master_key_file(legacy_key_file)


def resolve_audit_hmac_key() -> bytes:
    """派生用于安全审计链的 256-bit HMAC 密钥（优先 PRISMQUANT_MASTER_KEY，否则使用主机用户加密密钥）。"""
    env_key = os.environ.get("PRISMQUANT_MASTER_KEY", "").strip()
    if env_key:
        return hmac.new(
            env_key.encode("utf-8"),
            b"PQ_AUDIT_CHAIN_HMAC_V2",
            hashlib.sha256,
        ).digest()

    env_key_file = os.environ.get("PRISMQUANT_MASTER_KEY_FILE", "").strip()
    if env_key_file:
        raw_km = _read_or_create_master_key_file(Path(env_key_file).expanduser())
        return hmac.new(raw_km, b"PQ_AUDIT_CHAIN_HMAC_V2", hashlib.sha256).digest()

    data_dir = app_data_dir()
    cache_key = ("nt" if _is_windows() else "posix", str(data_dir))
    with _AUDIT_KEY_LOCK:
        cached = _AUDIT_KEY_CACHE.get(cache_key)
        if cached is not None:
            return cached

        raw_km: bytes
        if _is_windows():
            dpapi_key_file = data_dir / "audit-hmac.dpapi"
            try:
                dpapi_key_file.parent.mkdir(parents=True, exist_ok=True)
                with FileLock(dpapi_key_file.with_suffix(".lock")):
                    if dpapi_key_file.is_file():
                        blob = dpapi_key_file.read_bytes()
                        if blob.startswith(STORE_PREFIX):
                            raw_km = _dpapi(blob[len(STORE_PREFIX) :], protect=False)
                        else:
                            raw_km = secrets.token_bytes(32)
                            _atomic_write_bytes(
                                dpapi_key_file,
                                STORE_PREFIX + _dpapi(raw_km, protect=True),
                            )
                    else:
                        raw_km = secrets.token_bytes(32)
                        _atomic_write_bytes(
                            dpapi_key_file,
                            STORE_PREFIX + _dpapi(raw_km, protect=True),
                        )
            except (OSError, SecretStoreError):
                raw_km = _resolve_posix_master_key(data_dir / "app-secrets.dpapi")
        else:
            raw_km = _resolve_posix_master_key(data_dir / "app-secrets.dpapi")

        derived = hmac.new(raw_km, b"PQ_AUDIT_CHAIN_HMAC_V2", hashlib.sha256).digest()
        _AUDIT_KEY_CACHE[cache_key] = derived
        return derived


def _read_all_unlocked(target: Path) -> dict[str, str]:
    if not target.exists():
        return {}
    try:
        blob = target.read_bytes()
    except OSError:
        raise SecretStoreError("无法读取加密凭据文件") from None
    if blob.startswith(STORE_PREFIX):
        raw = _dpapi(blob[len(STORE_PREFIX):], protect=False)
    elif blob.startswith((POSIX_PREFIX, LEGACY_POSIX_PREFIX)):
        raw = _posix_open(blob, _resolve_posix_master_key(target))
    else:
        raise SecretStoreError("加密凭据文件格式无效")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SecretStoreError("加密凭据内容损坏") from None
    if not isinstance(payload, dict):
        raise SecretStoreError("加密凭据格式无效")
    return {str(k): str(v) for k, v in payload.items() if isinstance(v, str)}


def _write_all_unlocked(values: dict[str, str], target: Path) -> None:
    raw = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if _is_windows():
        encrypted = STORE_PREFIX + _dpapi(raw, protect=True)
        _atomic_write_bytes(target, encrypted)
    else:
        key_material = _resolve_posix_master_key(target)
        encrypted = _posix_seal(raw, key_material)
        _atomic_write_bytes(target, encrypted)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass


def _read_all(path: Path | None = None) -> dict[str, str]:
    target = _resolve_target(path)
    if not target.exists():
        return {}
    with FileLock(target.with_suffix(".lock")):
        return _read_all_unlocked(target)


def _write_all(values: dict[str, str], path: Path | None = None) -> None:
    target = _resolve_target(path)
    with FileLock(target.with_suffix(".lock")):
        _write_all_unlocked(values, target)


def get_secret(name: str, *, env_var: str | None = None, path: Path | None = None) -> str:
    """按优先级读取密钥：实盘金库（已注册时硬隔离） > 本机加密存储 > 环境变量。"""
    if name in LIVE_TRADING_SECRET_KEYS:
        vault = get_vault_for_secrets_path(path)
        if vault.is_enrolled():
            from perp_alpha.vendor_prism.security.sovereign_vault import VaultError, VaultSealedError

            try:
                return vault.get_live_secret(name).strip()
            except (VaultSealedError, VaultError):
                # 金库已注册时绝不允许通过旧文件或环境变量绕过读取实盘密钥
                return ""
    try:
        values = _read_all(path)
        stored = values.get(name, "").strip()
        if stored:
            return stored
    except SecretStoreError:
        pass
    if env_var:
        return os.environ.get(env_var, "").strip()
    return ""


def set_secret(name: str, value: str, *, path: Path | None = None) -> None:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise SecretStoreError(f"凭据 {name} 不能为空")
    if name in LIVE_TRADING_SECRET_KEYS:
        vault = get_vault_for_secrets_path(path)
        if vault.is_enrolled():
            from perp_alpha.vendor_prism.security.sovereign_vault import VaultError, VaultSealedError

            try:
                vault.set_live_secret(name, cleaned)
                return
            except VaultSealedError:
                raise SecretStoreError(
                    "实盘安全金库已封存，请先验证 MFA 解封金库后再修改实盘 API 密钥"
                ) from None
            except VaultError as err:
                raise SecretStoreError(str(err)) from err
    target = _resolve_target(path)
    with FileLock(target.with_suffix(".lock")):
        values = _read_all_unlocked(target)
        values[name] = cleaned
        _write_all_unlocked(values, target)


def delete_secret(name: str, *, path: Path | None = None) -> bool:
    if name in LIVE_TRADING_SECRET_KEYS:
        vault = get_vault_for_secrets_path(path)
        if vault.is_enrolled():
            from perp_alpha.vendor_prism.security.sovereign_vault import VaultError, VaultSealedError

            try:
                deleted_vault = vault.delete_live_secret(name)
            except VaultSealedError:
                raise SecretStoreError(
                    "实盘安全金库已封存，请先验证 MFA 解封金库后再修改实盘 API 密钥"
                ) from None
            except VaultError as err:
                raise SecretStoreError(str(err)) from err

            removed_legacy = False
            target = _resolve_target(path)
            if target.exists():
                with FileLock(target.with_suffix(".lock")):
                    try:
                        values = _read_all_unlocked(target)
                        if name in values:
                            values.pop(name, None)
                            _write_all_unlocked(values, target)
                            removed_legacy = True
                    except SecretStoreError:
                        pass
            return bool(deleted_vault or removed_legacy)

    target = _resolve_target(path)
    if not target.exists():
        return False
    with FileLock(target.with_suffix(".lock")):
        values = _read_all_unlocked(target)
        if name not in values:
            return False
        values.pop(name, None)
        _write_all_unlocked(values, target)
        return True


def has_secret(name: str, *, env_var: str | None = None, path: Path | None = None) -> bool:
    return bool(get_secret(name, env_var=env_var, path=path))


def mask_secret(val: str) -> str:
    """对敏感字符串脱敏展示，绝不泄露完整明文。"""
    cleaned = str(val or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) >= 6:
        return "****" + cleaned[-4:]
    return "****"


def get_secret_masked(
    name: str,
    *,
    env_var: str | None = None,
    path: Path | None = None,
) -> dict:
    """返回脱敏后的凭据状态字典，绝不暴露明文。"""
    if name in LIVE_TRADING_SECRET_KEYS:
        vault = get_vault_for_secrets_path(path)
        if vault.is_enrolled():
            st = vault.status()
            is_sealed = bool(st.get("sealed", True))
            masked_val = str((st.get("masked_keys") or {}).get(name, "") or "").strip()
            if masked_val:
                return {
                    "configured": True,
                    "masked": masked_val,
                    "source": "vault_sealed" if is_sealed else "dpapi",
                    "sealed": is_sealed,
                }
            return {
                "configured": False,
                "masked": "",
                "source": "none",
                "sealed": is_sealed,
            }
    try:
        values = _read_all(path)
        stored = values.get(name, "").strip()
        if stored:
            return {
                "configured": True,
                "masked": mask_secret(stored),
                "source": "dpapi",
            }
    except SecretStoreError:
        pass
    if env_var:
        env_val = os.environ.get(env_var, "").strip()
        if env_val:
            return {
                "configured": True,
                "masked": mask_secret(env_val),
                "source": "env",
            }
    return {
        "configured": False,
        "masked": "",
        "source": "none",
    }


def migrate_plaintext_file(
    plaintext_path: Path,
    secret_name: str,
    *,
    store_path: Path | None = None,
    delete_plaintext: bool = True,
) -> bool:
    """将工作区明文密钥文件迁移至 DPAPI 加密存储，校验哈希一致后再删除明文。"""
    if not plaintext_path.is_file():
        return False
    raw_value = plaintext_path.read_text(encoding="utf-8").strip()
    if not raw_value:
        return False
    expected_hash = hashlib.sha256(raw_value.encode("utf-8")).hexdigest()
    set_secret(secret_name, raw_value, path=store_path)
    verified = get_secret(secret_name, path=store_path)
    if hashlib.sha256(verified.encode("utf-8")).hexdigest() != expected_hash:
        raise SecretStoreError("迁移校验失败，已保留原文件")
    if delete_plaintext:
        plaintext_path.unlink()
    return True
