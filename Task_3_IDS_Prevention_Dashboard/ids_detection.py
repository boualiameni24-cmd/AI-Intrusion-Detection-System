from prevention import block_ip
import json
from pathlib import Path

# Chemin du fichier de logs Suricata
EVE_FILE = Path("C:/IDS-Project/logs/eve.json")


def read_alerts():
    alerts = []

    if not EVE_FILE.exists():
        print("Erreur : fichier eve.json introuvable.")
        return alerts

    with EVE_FILE.open("r", encoding="utf-8-sig") as file:
        for line in file:
            try:
                event = json.loads(line)

                if event.get("event_type") == "alert":
                    alert_data = event.get("alert", {})

                    alerts.append({
                        "timestamp": event.get("timestamp"),
                        "source_ip": event.get("src_ip"),
                        "destination_ip": event.get("dest_ip"),
                        "protocol": event.get("proto"),
                        "alert": alert_data.get("signature"),
                        "severity": alert_data.get("severity")
                    })

            except json.JSONDecodeError:
                continue

    return alerts


if __name__ == "__main__":
    detected_alerts = read_alerts()

    print(f"Nombre d'alertes détectées : {len(detected_alerts)}")

    for alert in detected_alerts:
        print("\nAlerte détectée :")
        print(alert)

        suspicious_ip = alert["source_ip"]

        if suspicious_ip:
            block_ip(suspicious_ip, dry_run=True)
