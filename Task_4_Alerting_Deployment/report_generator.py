"""Générateur de rapports d'incident CSV et HTML à partir de la base SQLite."""

import csv
import html
from datetime import datetime, timezone
from pathlib import Path

from db_manager import get_summary, list_alerts, list_blocked_ips, list_notifications


def export_csv(db_path: Path, output_csv: Path) -> Path:
    """Exporte toutes les alertes SQLite vers un fichier CSV."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    rows = list_alerts(db_path)
    fields = [
        "timestamp",
        "source",
        "src_ip",
        "dst_ip",
        "protocol",
        "attack",
        "severity",
        "confidence",
    ]
    with output_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return output_csv


def export_html(
    db_path: Path,
    output_html: Path,
    protected_ips: frozenset[str] = frozenset(),
    max_alerts: int = 25,
) -> Path:
    """Génère un rapport d'incident HTML autonome (prêt à imprimer en PDF)."""
    output_html.parent.mkdir(parents=True, exist_ok=True)
    summary = get_summary(db_path)
    alerts = list_alerts(db_path, limit=max_alerts)
    blocked = list_blocked_ips(db_path)
    notifs = list_notifications(db_path)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    top_ips_rows = "".join(
        f"<tr><td><code>{html.escape(str(item['src_ip']))}</code>"
        f"{' <span class=\"badge warn\">IP PROTÉGÉE / VICTIME</span>' if item['src_ip'] in protected_ips else ''}"
        f"</td><td>{item['count']}</td></tr>"
        for item in summary["top_src_ips"]
    ) or "<tr><td colspan='2'>Aucune IP suspecte</td></tr>"

    alerts_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(a['timestamp'])[:19])}</td>"
        f"<td><span class='badge {'ai' if a['source'] == 'Intelligence artificielle' else 'ids'}'>"
        f"{html.escape(str(a['source']))}</span></td>"
        f"<td><code>{html.escape(str(a['src_ip'] or '-'))}</code></td>"
        f"<td><code>{html.escape(str(a['dst_ip'] or '-'))}</code></td>"
        f"<td>{html.escape(str(a['protocol'] or '-'))}</td>"
        f"<td>{html.escape(str(a['attack']))}</td>"
        f"<td>{a['severity']}</td>"
        "</tr>"
        for a in alerts
    ) or "<tr><td colspan='7'>Aucune alerte enregistrée</td></tr>"

    blocked_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(b['timestamp'])[:19])}</td>"
        f"<td><code>{html.escape(str(b['ip']))}</code></td>"
        f"<td><span class='badge {'block' if b['action'] == 'BLOCK' else 'unblock'}'>{html.escape(b['action'])}</span></td>"
        f"<td>{b['duration_seconds']} s</td>"
        f"<td>{html.escape(str(b['mode']))}</td>"
        f"<td>{html.escape(str(b['reason'] or ''))}</td>"
        "</tr>"
        for b in blocked[:15]
    ) or "<tr><td colspan='6'>Aucune action IPS enregistrée</td></tr>"

    notif_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(n['timestamp'])[:19])}</td>"
        f"<td><code>{html.escape(str(n['src_ip']))}</code></td>"
        f"<td>{html.escape(str(n['channel']))}</td>"
        f"<td>{html.escape(str(n['status']))}</td>"
        f"<td>{html.escape(str(n['message']))}</td>"
        "</tr>"
        for n in notifs[:10]
    ) or "<tr><td colspan='5'>Aucune notification enregistrée</td></tr>"

    doc = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Rapport d'Incident IDS / IA — Tâche 4</title>
<style>
  body {{ margin:0; padding:28px 34px; background:#0b1120; color:#f1f5f9; font-family:'DejaVu Sans',system-ui,sans-serif; }}
  h1 {{ margin:0 0 6px; font-size:26px; color:#ffffff; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-bottom:22px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:22px; }}
  .kpi {{ background:#0f172a; border:1px solid #334155; border-radius:10px; padding:14px 16px; }}
  .kpi .v {{ font-size:26px; font-weight:bold; color:#38bdf8; }}
  .kpi.p .v {{ color:#a78bfa; }}
  .kpi.g .v {{ color:#34d399; }}
  .kpi.a .v {{ color:#fbbf24; }}
  .kpi .l {{ font-size:12px; color:#cbd5e1; margin-top:4px; }}
  .grid {{ display:grid; grid-template-columns:1fr 1.6fr; gap:16px; margin-bottom:18px; }}
  .card {{ background:#0f172a; border:1px solid #334155; border-radius:10px; padding:16px 18px; margin-bottom:16px; }}
  h2 {{ margin:0 0 10px; font-size:15px; color:#38bdf8; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; }}
  th {{ text-align:left; color:#94a3b8; border-bottom:1px solid #334155; padding:7px 8px; font-weight:600; }}
  td {{ border-bottom:1px solid #1e293b; padding:7px 8px; color:#e2e8f0; }}
  code {{ font-family:'DejaVu Sans Mono',monospace; font-size:11.5px; color:#7dd3fc; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:10.5px; font-weight:bold; }}
  .badge.ids {{ background:#1e3a8a; color:#bfdbfe; }}
  .badge.ai {{ background:#4c1d95; color:#ddd6fe; }}
  .badge.block {{ background:#7f1d1d; color:#fecaca; }}
  .badge.unblock {{ background:#064e3b; color:#a7f3d0; }}
  .badge.warn {{ background:#78350f; color:#fde68a; margin-left:6px; }}
</style>
</head>
<body>
  <h1>Rapport d'Incident — AI-Intrusion-Detection-System</h1>
  <div class="sub">Tâche 4 (Membre 4) · Base SQLite centralisée, Alerting anti-spam &amp; Auto-déblocage IPS · Généré le {generated_at}</div>

  <div class="kpis">
    <div class="kpi"><div class="v">{summary['total_alerts']}</div><div class="l">Alertes totales (SQLite)</div></div>
    <div class="kpi p"><div class="v">{summary['suricata_alerts']} / {summary['ai_alerts']}</div><div class="l">Suricata / IA (Random Forest)</div></div>
    <div class="kpi g"><div class="v">{summary['blocked_actions']}</div><div class="l">Actions IPS (BLOCK / UNBLOCK)</div></div>
    <div class="kpi a"><div class="v">{summary['notifications_logged']}</div><div class="l">Notifications traitées (cooldown)</div></div>
  </div>

  <div class="grid">
    <div class="card" style="margin-bottom:0">
      <h2>Top adresses IP sources suspectes</h2>
      <table>
        <thead><tr><th>IP source</th><th>Alertes</th></tr></thead>
        <tbody>{top_ips_rows}</tbody>
      </table>
    </div>
    <div class="card" style="margin-bottom:0">
      <h2>Actions IPS (Auto-déblocage temporisé)</h2>
      <table>
        <thead><tr><th>Date</th><th>IP</th><th>Action</th><th>Durée</th><th>Mode</th><th>Raison</th></tr></thead>
        <tbody>{blocked_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>Journal des notifications (anti-spam / cooldown)</h2>
    <table>
      <thead><tr><th>Date</th><th>IP source</th><th>Canal</th><th>Statut</th><th>Message</th></tr></thead>
      <tbody>{notif_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Dernières alertes enregistrées (extrait sur {summary['total_alerts']})</h2>
    <table>
      <thead><tr><th>Date</th><th>Moteur</th><th>IP source</th><th>IP dest.</th><th>Protocole</th><th>Signature / Attaque</th><th>Gravité</th></tr></thead>
      <tbody>{alerts_rows}</tbody>
    </table>
  </div>
</body>
</html>
"""
    output_html.write_text(doc, encoding="utf-8")
    return output_html
