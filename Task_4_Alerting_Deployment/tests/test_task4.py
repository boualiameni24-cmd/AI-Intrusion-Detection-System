"""Tests automatisés de la Tâche 4 (compatibles unittest et pytest)."""

import csv
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

TASK4_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = TASK4_DIR.parent
sys.path.insert(0, str(TASK4_DIR))

from alert_notifier import AlertNotifier
from auto_unblock import AutoUnblockScheduler
from config import load_config
from db_manager import (
    get_summary,
    import_json_files,
    init_db,
    insert_alert,
    list_alerts,
    list_blocked_ips,
    list_notifications,
)
from report_generator import export_csv, export_html


class TestTask4(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "test_ids.db"
        init_db(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_config_loads_env_file(self) -> None:
        env_file = self.tmp_dir / ".env"
        env_file.write_text(
            "DRY_RUN=true\nBLOCK_DURATION=300\nALERT_COOLDOWN=60\n"
            "PROTECTED_IPS=127.0.0.1,192.168.50.20\n",
            encoding="utf-8",
        )
        cfg = load_config(env_path=env_file)
        self.assertTrue(cfg.dry_run)
        self.assertEqual(cfg.block_duration, 300)
        self.assertIn("192.168.50.20", cfg.protected_ips)
        self.assertTrue(cfg.model_file.exists())

    def test_02_sqlite_insert_and_deduplication(self) -> None:
        ok1 = insert_alert(
            self.db_path, "2026-12-28T10:00:00Z", "Suricata",
            "192.168.50.10", "192.168.50.20", "TCP", "TCP SYN Scan", severity=2
        )
        ok2 = insert_alert(
            self.db_path, "2026-12-28T10:00:00Z", "Suricata",
            "192.168.50.10", "192.168.50.20", "TCP", "TCP SYN Scan", severity=2
        )
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        summary = get_summary(self.db_path)
        self.assertEqual(summary["total_alerts"], 1)

    def test_03_import_json_logs(self) -> None:
        eve = self.tmp_dir / "eve.json"
        ai = self.tmp_dir / "ai_alerts.json"
        blk = self.tmp_dir / "blocked_ips.json"

        eve.write_text(
            json.dumps({
                "timestamp": "2026-12-28T10:01:00Z",
                "event_type": "alert",
                "src_ip": "192.168.50.10",
                "dest_ip": "192.168.50.20",
                "proto": "TCP",
                "alert": {"signature": "LOCAL Possible TCP SYN Port Scan", "severity": 2},
            }) + "\n",
            encoding="utf-8",
        )
        ai.write_text(
            json.dumps({
                "timestamp": "2026-12-28T10:01:02Z",
                "source_ip": "192.168.50.10",
                "destination_ip": "192.168.50.1",
                "protocol": "ARP",
                "severity": 2,
            }) + "\n",
            encoding="utf-8",
        )
        blk.write_text(
            json.dumps({
                "timestamp": "2026-12-28T10:01:03Z",
                "ip": "192.168.50.10",
                "action": "BLOCK",
                "duration_seconds": 300,
                "mode": "simulation",
            }) + "\n",
            encoding="utf-8",
        )

        counts = import_json_files(self.db_path, eve_file=eve, ai_file=ai, blocked_file=blk)
        self.assertEqual(counts, {"suricata_added": 1, "ai_added": 1, "blocked_added": 1})
        # Ré-import identique -> 0 doublon
        counts2 = import_json_files(self.db_path, eve_file=eve, ai_file=ai, blocked_file=blk)
        self.assertEqual(counts2, {"suricata_added": 0, "ai_added": 0, "blocked_added": 0})

    def test_04_notifier_cooldown_antispam(self) -> None:
        notifier = AlertNotifier(self.db_path, cooldown_seconds=60, dry_run=True)
        first = notifier.notify("192.168.50.10", "Scan TCP SYN", source="Suricata")
        second = notifier.notify("192.168.50.10", "Scan TCP SYN #2", source="Suricata")
        other_ip = notifier.notify("192.168.50.99", "Scan ARP", source="IA")

        self.assertTrue(first)
        self.assertFalse(second)
        self.assertTrue(other_ip)

        notifs = list_notifications(self.db_path)
        statuses = [n["status"] for n in notifs]
        self.assertEqual(statuses.count("simulated"), 2)
        self.assertEqual(statuses.count("skipped_cooldown"), 1)

    def test_05_auto_unblock_and_protected_ip(self) -> None:
        unblocked: list[str] = []
        scheduler = AutoUnblockScheduler(
            db_path=self.db_path,
            protected_ips=frozenset({"127.0.0.1", "192.168.50.20"}),
            dry_run=True,
            on_unblock=unblocked.append,
        )
        # IPs protégées ou invalides refusées
        self.assertFalse(scheduler.schedule_block("127.0.0.1", duration_seconds=0.1))
        self.assertFalse(scheduler.schedule_block("192.168.50.20", duration_seconds=0.1))
        self.assertFalse(scheduler.schedule_block("999.0.0.1", duration_seconds=0.1))

        # IP attaquante bloquée puis débloquée automatiquement
        self.assertTrue(scheduler.schedule_block("192.168.50.10", duration_seconds=0.15))
        time.sleep(0.35)
        self.assertEqual(unblocked, ["192.168.50.10"])

        actions = [row["action"] for row in list_blocked_ips(self.db_path)]
        self.assertIn("BLOCK", actions)
        self.assertIn("UNBLOCK", actions)
        scheduler.cancel_all()

    def test_06_generate_csv_and_html_reports(self) -> None:
        insert_alert(
            self.db_path, "2026-12-28T10:02:00Z", "Intelligence artificielle",
            "192.168.50.10", "192.168.50.1", "ARP", "Trafic suspect RF", severity=2
        )
        csv_file = export_csv(self.db_path, self.tmp_dir / "report.csv")
        html_file = export_html(
            self.db_path,
            self.tmp_dir / "report.html",
            protected_ips=frozenset({"192.168.50.20"}),
        )
        self.assertTrue(csv_file.exists())
        self.assertTrue(html_file.exists())
        with csv_file.open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 1)
        html_text = html_file.read_text(encoding="utf-8")
        self.assertIn("192.168.50.10", html_text)
        self.assertIn("Rapport d'Incident", html_text)

    def test_07_extended_rules_file_valid(self) -> None:
        rules_path = TASK4_DIR / "rules" / "extended.rules"
        self.assertTrue(rules_path.exists())
        alert_lines = [
            l for l in rules_path.read_text(encoding="utf-8").splitlines()
            if l.strip().startswith("alert ")
        ]
        self.assertEqual(len(alert_lines), 6)

    def test_08_ml_model_smoke_test(self) -> None:
        import joblib
        import pandas as pd

        model_path = PROJECT_ROOT / "Probing_Attack_Project" / "models" / "model.pkl"
        model = joblib.load(model_path)
        sample = pd.DataFrame([
            {
                "dst_port": 0, "packet_length": 98, "attempts_last_2s": 2,
                "unique_dst_ports_2s": 0, "unique_dst_ips_2s": 1,
                "protocol": "ICMP", "tcp_flags": "NONE", "connection_status": "ICMP_ECHO_REQ",
            },
            {
                "dst_port": 443, "packet_length": 60, "attempts_last_2s": 150,
                "unique_dst_ports_2s": 120, "unique_dst_ips_2s": 1,
                "protocol": "TCP", "tcp_flags": "S", "connection_status": "SYN_ATTEMPT",
            },
        ])
        preds = model.predict(sample).tolist()
        self.assertEqual(preds, [0, 1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
