"""Minimal venue metadata shim for api_scope_auditor."""
VENUE_PRESETS = {
    "binance": {"domain": "crypto", "label": "Binance"},
    "bybit": {"domain": "crypto", "label": "Bybit"},
    "okx": {"domain": "crypto", "label": "OKX"},
}

def is_tradfi_venue(venue: str) -> bool:
    return False

def load_runtime_config(*_args, **_kwargs):
    return None
