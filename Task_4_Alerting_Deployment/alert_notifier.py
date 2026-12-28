"""Module de notification temps réel avec anti-spam (cooldown par IP)."""

import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from db_manager import record_notification


class AlertNotifier:
    """Envoie (ou simule) des alertes avec un délai minimal entre 2 envois par IP."""

    def __init__(
        self,
        db_path: Path,
        cooldown_seconds: int = 60,
        webhook_url: str = "",
        dry_run: bool = True,
    ) -> None:
        self.db_path = db_path
        self.cooldown_seconds = cooldown_seconds
        self.webhook_url = webhook_url.strip()
        self.dry_run = dry_run
        self._last_sent: dict[str, float] = {}

    def can_notify(self, src_ip: str) -> bool:
        last = self._last_sent.get(src_ip)
        if last is None:
            return True
        return (time.monotonic() - last) >= self.cooldown_seconds

    def notify(
        self,
        src_ip: str,
        attack: str,
        source: str = "IA / Suricata",
        severity: int = 2,
    ) -> bool:
        """Envoie une notification si le cooldown le permet. Retourne True si envoyée."""
        if not src_ip:
            return False

        now_iso = datetime.now(timezone.utc).isoformat()
        if not self.can_notify(src_ip):
            record_notification(
                self.db_path,
                now_iso,
                src_ip,
                "cooldown",
                f"Notification ignorée (anti-spam {self.cooldown_seconds}s) : {attack}",
                "skipped_cooldown",
            )
            return False

        message = f"[{source}] Gravité {severity} — IP suspecte : {src_ip} | {attack}"
        channel = "webhook" if (self.webhook_url and not self.dry_run) else "console"
        status = "simulated"

        if self.dry_run or not self.webhook_url:
            print(f"[NOTIFICATION SIMULATION] {message}")
        else:
            payload = json.dumps({"content": message, "text": message}).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    status = "sent" if 200 <= resp.status < 300 else f"http_{resp.status}"
            except urllib.error.URLError as exc:
                status = f"error:{exc.reason}"

        self._last_sent[src_ip] = time.monotonic()
        record_notification(self.db_path, now_iso, src_ip, channel, message, status)
        return True
