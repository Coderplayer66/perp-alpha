#!/usr/bin/env python3
"""Encrypted 3-Venue Key Vault Initializer & Live Preflight Auditor (Binance / Bybit / OKX).

Features:
- Stores Binance / Bybit / OKX API credentials inside `SovereignVault` (AES-256-GCM + scrypt),
  NEVER writing plaintext API secrets to `.env` or repo files.
- Runs `audit_exchange_api_permissions()` against all 3 venues to hard-block any key
  that has withdrawal or transfer permissions enabled.
- Supports `--check-only` to run non-interactive preflight connectivity + latency checks.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.vendor_prism.security.api_scope_auditor import audit_exchange_api_permissions
from perp_alpha.vendor_prism.security.sovereign_vault import SovereignVault


def probe_three_venues_latency(timeout: float = 6.0) -> dict[str, dict[str, Any]]:
    """Probe public time endpoints on Binance FAPI, Bybit V5, and OKX V5."""
    targets = {
        "binance": "https://fapi.binance.com/fapi/v1/time",
        "bybit": "https://api.bybit.com/v5/market/time",
        "okx": "https://www.okx.com/api/v5/public/time",
    }
    out: dict[str, dict[str, Any]] = {}
    with httpx.Client(timeout=timeout) as client:
        for name, url in targets.items():
            t0 = time.perf_counter()
            try:
                r = client.get(url)
                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                out[name] = {"ok": r.status_code == 200, "http_status": r.status_code, "latency_ms": ms}
            except Exception as exc:
                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                out[name] = {"ok": False, "http_status": 0, "latency_ms": ms, "error": str(exc)}
    return out


def audit_all_three_keys(
    *,
    creds: dict[str, dict[str, str]],
    audit_fn=audit_exchange_api_permissions,
) -> dict[str, Any]:
    """Verify ZERO withdrawal permissions across Binance / Bybit / OKX."""
    results: dict[str, Any] = {}
    all_safe = True
    for venue in ("binance", "bybit", "okx"):
        c = creds.get(venue) or {}
        if not c.get("api_key") or not c.get("api_secret"):
            results[venue] = {"ok": False, "reason": "NOT_CONFIGURED"}
            all_safe = False
            continue
        res = audit_fn(
            venue=venue,
            api_key=c["api_key"],
            api_secret=c["api_secret"],
            passphrase=c.get("passphrase", ""),
        )
        ok = bool(getattr(res, "ok", False)) and not bool(getattr(res, "withdrawal_enabled", True))
        results[venue] = {
            "ok": ok,
            "withdrawal_enabled": bool(getattr(res, "withdrawal_enabled", False)),
            "reason": str(getattr(res, "reason", "")),
        }
        if not ok:
            all_safe = False
    return {"all_safe": all_safe, "venues": results}


def interactive_init_vault(vault_path: Path) -> int:
    print(f"Initializing / updating encrypted SovereignVault at: {vault_path}")
    vault_path.parent.mkdir(parents=True, exist_ok=True)
    vault = SovereignVault(vault_path=vault_path)

    if not vault.is_initialized():
        pw = getpass.getpass("Set Master Vault Password (>= 12 chars): ")
        pw2 = getpass.getpass("Confirm Master Vault Password: ")
        if pw != pw2 or len(pw) < 12:
            print("ERROR: Passwords do not match or length < 12.", file=sys.stderr)
            return 2
        q_ans = getpass.getpass("Set Recovery Security Answer (remember offline): ")
        init_res = vault.initialize(
            master_password=pw,
            security_question="PerpAlpha Recovery Phrase",
            security_answer=q_ans or "perp-alpha-recovery",
        )
        print("\n=== SAVE THIS OFFLINE RECOVERY KEY (SHOWN ONCE) ===")
        print(f"Recovery Key: {init_res.get('recovery_key')}")
        print("===================================================\n")
    else:
        pw = getpass.getpass("Enter Master Vault Password to unseal: ")
        vault.unseal(master_password=pw)

    creds: dict[str, dict[str, str]] = {}
    for venue in ("binance", "bybit", "okx"):
        print(f"\n--- {venue.upper()} API Key (Trade ONLY, NO Withdrawal!) ---")
        ak = input(f"  {venue} api_key (blank to skip): ").strip()
        if not ak:
            continue
        sk = getpass.getpass(f"  {venue} api_secret: ").strip()
        pp = getpass.getpass(f"  {venue} passphrase (OKX only): ").strip() if venue == "okx" else ""
        creds[venue] = {"api_key": ak, "api_secret": sk, "passphrase": pp}

    if not creds:
        print("No credentials entered; exiting.")
        return 0

    print("\nAuditing withdrawal permissions across configured venues...")
    audit = audit_all_three_keys(creds=creds)
    print(json.dumps(audit, indent=2, ensure_ascii=False))
    if not audit["all_safe"]:
        print("BLOCKED: Refusing to save credentials until withdrawal permission is disabled on ALL venues!", file=sys.stderr)
        return 1

    for venue, c in creds.items():
        vault.set_secret(f"{venue}_api_key", c["api_key"])
        vault.set_secret(f"{venue}_api_secret", c["api_secret"])
        if c.get("passphrase"):
            vault.set_secret(f"{venue}_passphrase", c["passphrase"])

    print("\n✅ All 3 venue keys passed withdrawal-scope audit and are encrypted in SovereignVault!")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PerpAlpha SovereignVault & 3-Venue Preflight Auditor")
    parser.add_argument("--vault-path", type=Path, default=Path(__file__).resolve().parents[1] / ".runtime" / "sovereign-vault.pqv")
    parser.add_argument("--check-only", action="store_true", help="Only probe 3-venue HTTP reachability & latency")
    args = parser.parse_args()

    if args.check_only:
        res = probe_three_venues_latency()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if all(v["ok"] for v in res.values()) else 1

    return interactive_init_vault(args.vault_path)


if __name__ == "__main__":
    raise SystemExit(main())
