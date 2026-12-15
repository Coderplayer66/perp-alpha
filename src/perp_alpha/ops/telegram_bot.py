"""Zero-dependency Telegram alert & remote emergency controller (/status, /kill, /flatten)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

import httpx


class TelegramController:
    """Fail-closed Telegram Bot: strictly ignores any chat_id outside `allowed_chat_ids`."""

    def __init__(
        self,
        *,
        bot_token: str,
        allowed_chat_ids: set[int] | list[int],
        kill_switch_path: Path,
        status_provider: Callable[[], dict[str, Any]] | None = None,
        flatten_handler: Callable[[], dict[str, Any]] | None = None,
        timeout: float = 8.0,
    ) -> None:
        self.bot_token = str(bot_token or "").strip()
        self.allowed_chat_ids = {int(cid) for cid in allowed_chat_ids}
        self.kill_switch_path = Path(kill_switch_path)
        self.status_provider = status_provider
        self.flatten_handler = flatten_handler
        self.timeout = float(timeout)

    def send_alert(self, text: str, *, chat_id: int | None = None) -> bool:
        if not self.bot_token:
            return False
        targets = [int(chat_id)] if chat_id is not None else sorted(self.allowed_chat_ids)
        ok_all = True
        for cid in targets:
            try:
                resp = httpx.post(
                    f"https://api.telegram.org/bot{self.bot_token}/sendMessage",
                    json={"chat_id": cid, "text": text[:3900]},
                    timeout=self.timeout,
                )
                if resp.status_code != 200:
                    ok_all = False
            except Exception:
                ok_all = False
        return ok_all

    def handle_command(self, *, chat_id: int, text: str) -> dict[str, Any]:
        """Process an incoming Telegram command with strict chat_id authorization."""
        if int(chat_id) not in self.allowed_chat_ids:
            return {"ok": False, "reason": "UNAUTHORIZED_CHAT_ID"}

        cmd = str(text or "").strip().split()[0].lower() if str(text or "").strip() else ""
        if cmd == "/status":
            snap = self.status_provider() if self.status_provider else {}
            return {"ok": True, "command": "/status", "kill_switch": self.kill_switch_path.exists(), "status": snap}

        if cmd == "/kill":
            self.kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
            self.kill_switch_path.write_text("ENGAGED_VIA_TELEGRAM\n", encoding="utf-8")
            return {"ok": True, "command": "/kill", "kill_switch": True, "message": "KILL_SWITCH engaged; new opens blocked."}

        if cmd == "/flatten":
            self.kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
            self.kill_switch_path.write_text("FLATTEN_VIA_TELEGRAM\n", encoding="utf-8")
            res = self.flatten_handler() if self.flatten_handler else {"flattened": False, "note": "no flatten handler wired"}
            return {"ok": True, "command": "/flatten", "kill_switch": True, "result": res}

        return {"ok": False, "reason": f"UNKNOWN_COMMAND:{cmd}"}
