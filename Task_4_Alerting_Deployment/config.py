"""Configuration centralisée multi-OS pour la Tâche 4."""

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
TASK1_DIR = PROJECT_ROOT / "Probing_Attack_Project"
TASK3_DIR = PROJECT_ROOT / "Task_3_IDS_Prevention_Dashboard"


def _load_dotenv(env_path: Path) -> None:
    """Charge un fichier .env simple sans dépendance externe."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def _to_bool(value: str, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "oui", "on"}


@dataclass(frozen=True)
class Task4Config:
    dry_run: bool
    eve_file: Path
    ai_alerts_file: Path
    blocked_log_file: Path
    db_file: Path
    reports_dir: Path
    model_file: Path
    block_duration: int
    alert_cooldown: int
    min_proba_threshold: float
    protected_ips: frozenset[str]
    webhook_url: str


def load_config(env_path: Path | None = None) -> Task4Config:
    """Charge la configuration depuis les variables d'environnement et .env."""
    _load_dotenv(env_path or (BASE_DIR / ".env"))

    default_eve = (
        Path("C:/IDS-Project/logs/eve.json")
        if os.name == "nt"
        else TASK3_DIR / "eve.json"
    )
    eve_env = os.environ.get("EVE_FILE", "").strip()
    ai_env = os.environ.get("AI_ALERTS_FILE", "").strip()
    blocked_env = os.environ.get("BLOCKED_LOG_FILE", "").strip()
    db_env = os.environ.get("DB_FILE", "").strip()
    reports_env = os.environ.get("REPORTS_DIR", "").strip()

    db_path = Path(db_env) if db_env else BASE_DIR / "ids_events.db"
    if not db_path.is_absolute():
        db_path = BASE_DIR / db_path

    reports_path = Path(reports_env) if reports_env else BASE_DIR / "reports"
    if not reports_path.is_absolute():
        reports_path = BASE_DIR / reports_path

    protected_raw = os.environ.get(
        "PROTECTED_IPS", "127.0.0.1,192.168.111.1,192.168.50.20"
    )
    protected_ips = frozenset(
        ip.strip() for ip in protected_raw.split(",") if ip.strip()
    )

    return Task4Config(
        dry_run=_to_bool(os.environ.get("DRY_RUN", "true"), default=True),
        eve_file=Path(eve_env) if eve_env else default_eve,
        ai_alerts_file=Path(ai_env) if ai_env else TASK3_DIR / "ai_alerts.json",
        blocked_log_file=(
            Path(blocked_env) if blocked_env else TASK3_DIR / "blocked_ips.json"
        ),
        db_file=db_path,
        reports_dir=reports_path,
        model_file=TASK1_DIR / "models" / "model.pkl",
        block_duration=int(os.environ.get("BLOCK_DURATION", "300")),
        alert_cooldown=int(os.environ.get("ALERT_COOLDOWN", "60")),
        min_proba_threshold=float(os.environ.get("MIN_PROBA_THRESHOLD", "0.85")),
        protected_ips=protected_ips,
        webhook_url=os.environ.get("WEBHOOK_URL", "").strip(),
    )
