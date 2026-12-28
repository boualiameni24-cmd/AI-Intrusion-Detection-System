"""Planificateur d'auto-déblocage IPS après expiration de la durée de blocage."""

import ipaddress
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from db_manager import insert_blocked_action


class AutoUnblockScheduler:
    """Programme automatiquement un UNBLOCK après delay_seconds pour une IP."""

    def __init__(
        self,
        db_path: Path,
        protected_ips: frozenset[str] = frozenset({"127.0.0.1", "192.168.111.1"}),
        default_duration: int = 300,
        dry_run: bool = True,
        on_unblock: Callable[[str], None] | None = None,
    ) -> None:
        self.db_path = db_path
        self.protected_ips = protected_ips
        self.default_duration = default_duration
        self.dry_run = dry_run
        self.on_unblock = on_unblock
        self._timers: dict[str, threading.Timer] = {}
        self._lock = threading.Lock()

    def is_allowed_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.version != 4:
            return False
        if str(addr) in self.protected_ips:
            return False
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
            return False
        return True

    def schedule_block(
        self,
        ip: str,
        duration_seconds: float | None = None,
        reason: str = "Alerte Probing détectée",
    ) -> bool:
        """Journalise un BLOCK et programme l'UNBLOCK automatique."""
        if not self.is_allowed_ip(ip):
            return False

        delay = self.default_duration if duration_seconds is None else duration_seconds
        mode = "simulation" if self.dry_run else "reel"
        now_iso = datetime.now(timezone.utc).isoformat()

        insert_blocked_action(
            self.db_path,
            timestamp=now_iso,
            ip=ip,
            action="BLOCK",
            duration_seconds=int(round(delay)),
            mode=mode,
            reason=reason,
        )

        with self._lock:
            existing = self._timers.pop(ip, None)
            if existing is not None:
                existing.cancel()

            timer = threading.Timer(delay, self._execute_unblock, args=(ip, delay))
            timer.daemon = True
            self._timers[ip] = timer
            timer.start()

        return True

    def _execute_unblock(self, ip: str, delay: float) -> None:
        mode = "simulation" if self.dry_run else "reel"
        now_iso = datetime.now(timezone.utc).isoformat()
        insert_blocked_action(
            self.db_path,
            timestamp=now_iso,
            ip=ip,
            action="UNBLOCK",
            duration_seconds=int(round(delay)),
            mode=mode,
            reason="Expiration automatique du blocage",
        )
        if self.on_unblock is not None:
            self.on_unblock(ip)
        else:
            prefix = "[SIMULATION]" if self.dry_run else "[AUTO-UNBLOCK]"
            print(f"{prefix} L'adresse IP {ip} a été débloquée automatiquement.")

        with self._lock:
            self._timers.pop(ip, None)

    def pending_ips(self) -> list[str]:
        with self._lock:
            return sorted(self._timers.keys())

    def cancel_all(self) -> None:
        with self._lock:
            for timer in self._timers.values():
                timer.cancel()
            self._timers.clear()
