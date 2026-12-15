#!/usr/bin/env python3
"""Exact surgical migration tool: extracts ONLY battle-tested live-trading modules
from PrismQuant into PerpAlpha and decouples them 100% from `quant_system` & `sklearn`.

Usage:
    python3 scripts/migrate_from_prismquant.py --dry-run
    python3 scripts/migrate_from_prismquant.py --apply
"""

from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path

PRISM_ROOT = Path(__file__).resolve().parents[2] / "PrismQuant" / "quant_system"
TARGET_ROOT = Path(__file__).resolve().parents[1] / "src" / "perp_alpha" / "vendor_prism"

# Exact whitelist of production-worthy modules + minimal leaf primitives (18 files out of 215!)
MIGRATION_MANIFEST: list[tuple[str, str, str]] = [
    ("io_utils.py", "io_utils.py", "FileLock, atomic JSON & UTC helpers"),
    ("broker/base.py", "broker/base.py", "BrokerError, Quote, Position, OpenOrder dataclasses"),
    ("data/bars.py", "data/bars.py", "Canonical Bar dataclass"),
    ("secrets_store.py", "secrets_store.py", "Cross-platform DPAPI / POSIX AES-256-GCM secret store"),
    ("security/sovereign_vault.py", "security/sovereign_vault.py", "Zero-trust AES-256-GCM + scrypt + TOTP key vault"),
    ("security/api_scope_auditor.py", "security/api_scope_auditor.py", "Binance/Bybit/OKX withdrawal-permission blocker"),
    ("security/audit_chain.py", "security/audit_chain.py", "Tamper-evident HMAC-SHA256 audit log"),
    ("security/totp_qr.py", "security/totp_qr.py", "Offline RFC 6238 TOTP verifier"),
    ("venues/base.py", "venues/base.py", "Transport & server-time offset cache primitives"),
    ("venues/crypto_protocol.py", "venues/crypto_protocol.py", "Binance/Bybit V5/OKX V5 canonical signers & failover"),
    ("venues/perps/base.py", "venues/perps/base.py", "Unified perp adapter base class & orderbook imbalance"),
    ("venues/perps/binance_perp.py", "venues/perps/binance_perp.py", "Binance USD-M Perp adapter"),
    ("venues/perps/bybit_perp.py", "venues/perps/bybit_perp.py", "Bybit V5 Linear Perp adapter"),
    ("venues/perps/okx_perp.py", "venues/perps/okx_perp.py", "OKX V5 USDT-SWAP adapter"),
    ("prism_core/realtime/ws_stream.py", "prism_core/realtime/ws_stream.py", "Pure-stdlib RFC 6455 TLS WebSocket"),
    ("prism_core/realtime/ws_private_exec.py", "prism_core/realtime/ws_private_exec.py", "Private execution WS event parser"),
    ("prism_core/realtime/binance_user_stream.py", "prism_core/realtime/binance_user_stream.py", "Binance private User-Data WebSocket"),
    ("prism_core/alpha_x/paper_drift_audit.py", "ops/paper_drift_audit.py", "Live-vs-backtest slippage & cost drift auditor"),
]

_IMPORT_RE = re.compile(r"\bquant_system\b")


def _write_shims(target_root: Path) -> None:
    """Create minimal zero-bloat shims so vendor_prism runs with ZERO external quant_system."""
    pkg_dirs = [
        target_root,
        target_root / "broker",
        target_root / "data",
        target_root / "engine",
        target_root / "ops",
        target_root / "prism_core",
        target_root / "prism_core" / "realtime",
        target_root / "research_os",
        target_root / "research_os" / "edfs",
        target_root / "security",
        target_root / "venues",
        target_root / "venues" / "perps",
    ]
    for d in pkg_dirs:
        d.mkdir(parents=True, exist_ok=True)
        init_f = d / "__init__.py"
        if not init_f.exists():
            init_f.write_text('"""Decoupled vendor_prism subpackage (no eager imports)."""\n', encoding="utf-8")

    # 1) paths.py shim pointing to perp_alpha/.runtime
    (target_root / "paths.py").write_text(
        '''"""Minimal runtime paths shim for PerpAlpha."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNTIME = ROOT / ".runtime"
LOGS_DIR = RUNTIME / "logs"
KILL_SWITCH_PATH = RUNTIME / "KILL_SWITCH"
ALPHA_X_PAPER_DRIFT_PATH = RUNTIME / "paper_drift_audit.json"

def crypto_alpha_state_path(venue: str = "binance") -> Path:
    return RUNTIME / "crypto" / venue.strip().lower() / "alpha_state.json"
''',
        encoding="utf-8",
    )

    # 2) engine/journal.py minimal sanitizer shim
    (target_root / "engine" / "journal.py").write_text(
        '''"""Minimal secret-redaction helpers for audit_chain and venues/base."""
from __future__ import annotations
import re
from typing import Any

_SECRET_RE = re.compile(
    r'(?i)(api[_-]?key|api[_-]?secret|passphrase|authorization|bearer|token|secret)\\s*[:=]\\s*[^\\s,;"]+'
)

def sanitize_text(text: Any, max_len: int = 2000) -> str:
    raw = str(text or "")
    redacted = _SECRET_RE.sub(r"\\1=***REDACTED***", raw)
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
''',
        encoding="utf-8",
    )

    # 3) Lightweight re-export shims for crypto clients used by api_scope_auditor & bybit_perp
    (target_root / "venues" / "binance_client.py").write_text(
        "from perp_alpha.vendor_prism.venues.crypto_protocol import (\n"
        "    DEFAULT_BINANCE_BASE_URL,\n"
        "    sign_binance_hmac_sha256 as binance_hmac_sha256,\n"
        ")\n",
        encoding="utf-8",
    )
    (target_root / "venues" / "bybit_client.py").write_text(
        "from perp_alpha.vendor_prism.venues.crypto_protocol import (\n"
        "    DEFAULT_BYBIT_BASE_URL,\n"
        "    sign_bybit_v5_hmac_sha256 as bybit_v5_hmac_sha256,\n"
        ")\n\n"
        "def load_bybit_oauth_credentials(*_args, **_kwargs):\n"
        "    return None\n",
        encoding="utf-8",
    )
    (target_root / "venues" / "okx_client.py").write_text(
        "from perp_alpha.vendor_prism.venues.crypto_protocol import (\n"
        "    DEFAULT_OKX_BASE_URL,\n"
        "    format_okx_iso_timestamp as format_okx_timestamp,\n"
        "    sign_okx_v5_base64 as okx_sign_base64,\n"
        ")\n",
        encoding="utf-8",
    )

    # 4) Minimal host_sentinel & edfs models shims
    (target_root / "security" / "host_sentinel.py").write_text(
        '''"""Minimal TLS context helper shim."""
from __future__ import annotations
import ssl

class HostSecuritySentinel:
    @staticmethod
    def build_tls_context() -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    @staticmethod
    def create_hardened_ssl_context(*, verify_cert: bool = True) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not verify_cert:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx
''',
        encoding="utf-8",
    )
    (target_root / "research_os" / "edfs" / "models.py").write_text(
        '''"""Minimal TriggerEvent shim for paper_drift_audit."""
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
''',
        encoding="utf-8",
    )
    (target_root / "runtime_config.py").write_text(
        '''"""Minimal venue metadata shim for api_scope_auditor."""
VENUE_PRESETS = {
    "binance": {"domain": "crypto", "label": "Binance"},
    "bybit": {"domain": "crypto", "label": "Bybit"},
    "okx": {"domain": "crypto", "label": "OKX"},
}

def is_tradfi_venue(venue: str) -> bool:
    return False

def load_runtime_config(*_args, **_kwargs):
    return None
''',
        encoding="utf-8",
    )
    (target_root / "calendar.py").write_text(
        '''"""Minimal timezone shim for broker/base.py and data/bars.py."""
from datetime import datetime
from zoneinfo import ZoneInfo

ET = ZoneInfo("America/New_York")

def is_regular_session(_dt: datetime | None = None) -> bool:
    return True
''',
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Surgically migrate & decouple modules from PrismQuant.")
    parser.add_argument("--prism-root", type=Path, default=PRISM_ROOT)
    parser.add_argument("--apply", action="store_true", help="Copy files & rewrite imports into vendor_prism/")
    args = parser.parse_args()

    print(f"Source PrismQuant: {args.prism_root}")
    print(f"Target Directory : {TARGET_ROOT}")
    print(f"Mode             : {'APPLY' if args.apply else 'DRY-RUN'}\n")

    missing = 0
    total_bytes = 0
    for src_rel, dst_rel, desc in MIGRATION_MANIFEST:
        src = args.prism_root / src_rel
        dst = TARGET_ROOT / dst_rel
        exists = src.is_file()
        size = src.stat().st_size if exists else 0
        total_bytes += size
        status = "OK" if exists else "MISSING"
        if not exists:
            missing += 1
        print(f"  [{status:7s}] {src_rel:<44s} ({size/1024:5.1f} KB) -> {desc}")
        if args.apply and exists:
            dst.parent.mkdir(parents=True, exist_ok=True)
            raw_text = src.read_text(encoding="utf-8")
            rewritten = _IMPORT_RE.sub("perp_alpha.vendor_prism", raw_text)
            dst.write_text(rewritten, encoding="utf-8")

    if args.apply:
        _write_shims(TARGET_ROOT)
        # Clean up legacy unprefixed realtime path if left over from earlier run
        old_rt = TARGET_ROOT / "realtime"
        if old_rt.exists():
            shutil.rmtree(old_rt)

    print(f"\nSelected {len(MIGRATION_MANIFEST)} golden files (~{total_bytes/1024:.1f} KB total, vs 160k LOC in PrismQuant).")
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
