# Tâche 4 — Alerting, Stockage SQLite, Auto-déblocage IPS & Tests (Membre 4)

Ce module complète les tâches 1, 2 et 3 **sans modifier leur code existant**, et fonctionne entièrement hors-ligne (`dry_run=true`, sans compte externe ni droits administrateur).

## Structure du dossier `Task_4_Alerting_Deployment/`
- `config.py` : configuration centralisée multi-OS via `.env` (`.env.example` fourni).
- `db_manager.py` : base **SQLite** (`ids_events.db`) avec déduplication automatique (`alerts`, `blocked_ips`, `notifications`).
- `alert_notifier.py` : notifications temps réel (console en simulation, ou Webhook Discord/Slack/Teams) avec **anti-spam (cooldown par IP)**.
- `auto_unblock.py` : planificateur d'**auto-déblocage temporisé** (300 s par défaut) respectant les `PROTECTED_IPS`.
- `report_generator.py` : export des rapports d'incident en **CSV** et **HTML autonome** (imprimable en PDF).
- `run_task4.py` : orchestrateur CLI (`--demo`, `--eve`, `--ai`, `--blocked`).
- `rules/extended.rules` : 6 nouvelles règles Suricata (`sid:1000002` à `sid:1000007` : slow SYN, FIN, NULL, Xmas, UDP, ICMP sweep).
- `tests/test_task4.py` : suite de tests automatisés (`pytest` / `unittest`).
- `requirements.txt` : dépendances propres encodées en **UTF-8** (`scikit-learn==1.9.1`).

## Installation et utilisation

```bash
pip install -r requirements.txt

# 1) Lancer la démonstration complète (SQLite + cooldown + auto-déblocage + rapports CSV/HTML)
python run_task4.py --demo

# 2) Importer des logs réels produits par la Tâche 3
python run_task4.py --eve ../Task_3_IDS_Prevention_Dashboard/eve.json \
                    --ai ../Task_3_IDS_Prevention_Dashboard/ai_alerts.json \
                    --blocked ../Task_3_IDS_Prevention_Dashboard/blocked_ips.json

# 3) Lancer les tests automatisés
python -m unittest discover -s tests -v
```
