"""Point d'entrée CLI de la Tâche 4 (import SQLite, alerting, auto-unblock, rapports)."""

import argparse
import sys
import time
from pathlib import Path

from alert_notifier import AlertNotifier
from auto_unblock import AutoUnblockScheduler
from config import load_config
from db_manager import get_summary, import_json_files, init_db, insert_alert


def run_pipeline(
    eve_file: Path | None = None,
    ai_file: Path | None = None,
    blocked_file: Path | None = None,
    demo: bool = False,
) -> dict:
    cfg = load_config()
    init_db(cfg.db_file)

    if demo and not ((eve_file and eve_file.exists()) or (ai_file and ai_file.exists())):
        # Génère un petit jeu d'exemple autonome si aucun log Task 3 n'est fourni
        insert_alert(
            cfg.db_file,
            "2026-12-28T10:00:01+00:00",
            "Suricata",
            "192.168.50.10",
            "192.168.50.20",
            "TCP",
            "LOCAL Possible TCP SYN Port Scan",
            severity=2,
        )
        insert_alert(
            cfg.db_file,
            "2026-12-28T10:00:02+00:00",
            "Intelligence artificielle",
            "192.168.50.10",
            "192.168.50.1",
            "ARP",
            "Trafic suspect détecté par Random Forest",
            severity=2,
            confidence=0.99,
        )
        imported = {"suricata_added": 1, "ai_added": 1, "blocked_added": 0}
    else:
        imported = import_json_files(
            cfg.db_file,
            eve_file=eve_file or cfg.eve_file,
            ai_file=ai_file or cfg.ai_alerts_file,
            blocked_file=blocked_file or cfg.blocked_log_file,
        )

    # Notification avec anti-spam (cooldown) sur les top IP détectées
    notifier = AlertNotifier(
        db_path=cfg.db_file,
        cooldown_seconds=cfg.alert_cooldown,
        webhook_url=cfg.webhook_url,
        dry_run=cfg.dry_run,
    )
    summary_before = get_summary(cfg.db_file)
    for item in summary_before["top_src_ips"]:
        ip = item["src_ip"]
        # Envoi simulé 1 fois + 2e appel immédiat pour illustrer le cooldown
        notifier.notify(ip, f"{item['count']} alerte(s) Probing détectée(s)", severity=2)
        if demo:
            notifier.notify(ip, "Test anti-spam immédiat", severity=2)

    # Simulation d'auto-déblocage rapide (0.15s en mode --demo pour montrer BLOCK + UNBLOCK)
    scheduler = AutoUnblockScheduler(
        db_path=cfg.db_file,
        protected_ips=cfg.protected_ips,
        default_duration=cfg.block_duration,
        dry_run=cfg.dry_run,
    )
    if demo:
        for item in summary_before["top_src_ips"]:
            ip = item["src_ip"]
            if scheduler.schedule_block(ip, duration_seconds=0.15, reason="Démo auto-déblocage Tâche 4"):
                print(f"[IPS] Blocage + auto-déblocage planifiés pour {ip}")
            else:
                print(f"[IPS] IP protégée ignorée (sécurité) : {ip}")
        time.sleep(0.35)
        scheduler.cancel_all()

    # Export des rapports CSV et HTML
    from report_generator import export_csv, export_html

    csv_path = export_csv(cfg.db_file, cfg.reports_dir / "incident_report.csv")
    html_path = export_html(
        cfg.db_file,
        cfg.reports_dir / "incident_report.html",
        protected_ips=cfg.protected_ips,
    )
    final_summary = get_summary(cfg.db_file)
    print("\n=== BILAN TÂCHE 4 ===")
    print(f"Importés      : {imported}")
    print(f"Total SQLite  : {final_summary['total_alerts']} alertes ({final_summary['suricata_alerts']} Suricata / {final_summary['ai_alerts']} IA)")
    print(f"Actions IPS   : {final_summary['blocked_actions']} | Notifications : {final_summary['notifications_logged']}")
    print(f"Rapport CSV   : {csv_path}")
    print(f"Rapport HTML  : {html_path}")
    return final_summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Orchestrateur Tâche 4 — Alerting, SQLite & Rapports")
    parser.add_argument("--eve", type=Path, default=None, help="Chemin vers eve.json (Suricata)")
    parser.add_argument("--ai", type=Path, default=None, help="Chemin vers ai_alerts.json (IA)")
    parser.add_argument("--blocked", type=Path, default=None, help="Chemin vers blocked_ips.json (IPS)")
    parser.add_argument("--demo", action="store_true", help="Active la démo cooldown + auto-déblocage rapide")
    args = parser.parse_args(argv)

    run_pipeline(eve_file=args.eve, ai_file=args.ai, blocked_file=args.blocked, demo=args.demo)
    return 0


if __name__ == "__main__":
    sys.exit(main())
