"""Stockage centralisé SQLite pour les alertes Suricata, IA et actions IPS."""

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any


from contextlib import contextmanager
from typing import Iterator

@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    """Crée les tables SQLite si elles n'existent pas encore."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                protocol TEXT,
                attack TEXT NOT NULL,
                severity INTEGER DEFAULT 2,
                confidence REAL,
                dedup_key TEXT UNIQUE
            );

            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                action TEXT NOT NULL,
                duration_seconds INTEGER,
                mode TEXT NOT NULL,
                reason TEXT,
                dedup_key TEXT UNIQUE
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                channel TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source);
            """
        )


def _make_key(*parts: Any) -> str:
    raw = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def insert_alert(
    db_path: Path,
    timestamp: str,
    source: str,
    src_ip: str | None,
    dst_ip: str | None,
    protocol: str | None,
    attack: str,
    severity: int = 2,
    confidence: float | None = None,
) -> bool:
    """Insère une alerte en évitant les doublons. Retourne True si insérée."""
    init_db(db_path)
    dedup_key = _make_key(timestamp, source, src_ip, dst_ip, protocol, attack)
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO alerts
            (timestamp, source, src_ip, dst_ip, protocol, attack, severity, confidence, dedup_key)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, source, src_ip, dst_ip, protocol, attack, severity, confidence, dedup_key),
        )
        return cur.rowcount > 0


def insert_blocked_action(
    db_path: Path,
    timestamp: str,
    ip: str,
    action: str,
    duration_seconds: int = 300,
    mode: str = "simulation",
    reason: str = "",
) -> bool:
    """Journalise une action BLOCK / UNBLOCK sans doublon."""
    init_db(db_path)
    dedup_key = _make_key(timestamp, ip, action, mode)
    with _connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO blocked_ips
            (timestamp, ip, action, duration_seconds, mode, reason, dedup_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, ip, action, duration_seconds, mode, reason, dedup_key),
        )
        return cur.rowcount > 0


def record_notification(
    db_path: Path,
    timestamp: str,
    src_ip: str,
    channel: str,
    message: str,
    status: str,
) -> None:
    """Enregistre une notification envoyée ou simulée."""
    init_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO notifications (timestamp, src_ip, channel, message, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (timestamp, src_ip, channel, message, status),
        )


def _read_jsonl(file_path: Path | None) -> list[dict[str, Any]]:
    if not file_path or not file_path.exists():
        return []
    records: list[dict[str, Any]] = []
    with file_path.open("r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def import_json_files(
    db_path: Path,
    eve_file: Path | None = None,
    ai_file: Path | None = None,
    blocked_file: Path | None = None,
) -> dict[str, int]:
    """Importe les logs JSONL produits par la Tâche 3 dans SQLite."""
    init_db(db_path)
    counts = {"suricata_added": 0, "ai_added": 0, "blocked_added": 0}

    for event in _read_jsonl(eve_file):
        if event.get("event_type") != "alert":
            continue
        alert = event.get("alert", {})
        inserted = insert_alert(
            db_path=db_path,
            timestamp=event.get("timestamp", ""),
            source="Suricata",
            src_ip=event.get("src_ip"),
            dst_ip=event.get("dest_ip"),
            protocol=event.get("proto"),
            attack=alert.get("signature", "Alerte Suricata"),
            severity=int(alert.get("severity", 2) or 2),
        )
        if inserted:
            counts["suricata_added"] += 1

    for event in _read_jsonl(ai_file):
        inserted = insert_alert(
            db_path=db_path,
            timestamp=event.get("timestamp", ""),
            source="Intelligence artificielle",
            src_ip=event.get("source_ip"),
            dst_ip=event.get("destination_ip"),
            protocol=event.get("protocol"),
            attack="Trafic suspect détecté par Random Forest",
            severity=int(event.get("severity", 2) or 2),
            confidence=event.get("confidence"),
        )
        if inserted:
            counts["ai_added"] += 1

    for entry in _read_jsonl(blocked_file):
        inserted = insert_blocked_action(
            db_path=db_path,
            timestamp=entry.get("timestamp", ""),
            ip=entry.get("ip", ""),
            action=entry.get("action", "BLOCK"),
            duration_seconds=int(entry.get("duration_seconds", 300) or 300),
            mode=entry.get("mode", "simulation"),
            reason=entry.get("reason", "Alerte IDS / IA"),
        )
        if inserted:
            counts["blocked_added"] += 1

    return counts


def get_summary(db_path: Path) -> dict[str, Any]:
    """Retourne les KPIs globaux et les statistiques par source/IP."""
    init_db(db_path)
    with _connect(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        unique_ips = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM alerts WHERE src_ip IS NOT NULL"
        ).fetchone()[0]
        by_source = {
            row["source"]: row["cnt"]
            for row in conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM alerts GROUP BY source"
            )
        }
        by_severity = {
            str(row["severity"]): row["cnt"]
            for row in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity ORDER BY severity"
            )
        }
        top_ips = [
            {"src_ip": row["src_ip"], "count": row["cnt"]}
            for row in conn.execute(
                """
                SELECT src_ip, COUNT(*) AS cnt
                FROM alerts
                WHERE src_ip IS NOT NULL
                GROUP BY src_ip
                ORDER BY cnt DESC
                LIMIT 10
                """
            )
        ]
        blocked_count = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
        notif_count = conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0]

    return {
        "total_alerts": total,
        "suricata_alerts": by_source.get("Suricata", 0),
        "ai_alerts": by_source.get("Intelligence artificielle", 0),
        "unique_src_ips": unique_ips,
        "by_severity": by_severity,
        "top_src_ips": top_ips,
        "blocked_actions": blocked_count,
        "notifications_logged": notif_count,
    }


def list_alerts(db_path: Path, limit: int | None = None) -> list[dict[str, Any]]:
    init_db(db_path)
    query = "SELECT timestamp, source, src_ip, dst_ip, protocol, attack, severity, confidence FROM alerts ORDER BY timestamp DESC"
    params: tuple[Any, ...] = ()
    if limit is not None:
        query += " LIMIT ?"
        params = (limit,)
    with _connect(db_path) as conn:
        return [dict(row) for row in conn.execute(query, params).fetchall()]


def list_blocked_ips(db_path: Path) -> list[dict[str, Any]]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT timestamp, ip, action, duration_seconds, mode, reason FROM blocked_ips ORDER BY timestamp DESC"
        ).fetchall()
        return [dict(row) for row in rows]


def list_notifications(db_path: Path) -> list[dict[str, Any]]:
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT timestamp, src_ip, channel, message, status FROM notifications ORDER BY timestamp DESC"
        ).fetchall()
        return [dict(row) for row in rows]
