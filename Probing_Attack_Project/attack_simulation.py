import os
import subprocess
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)
REPORT_FILE = os.path.join(REPORTS_DIR, "simulation_results.txt")

# Cibles autorisées uniquement dans notre laboratoire isolé
TARGET_NETWORK = "192.168.50.0/24"
TARGET_IP = "192.168.50.20"

# Scénarios de reconnaissance contrôlés
SCENARIOS = [
    ("Scénario 1 : Découverte des machines actives (Host Discovery)", ["nmap", "-sn", TARGET_NETWORK]),
    ("Scénario 2 : Scan de ports TCP (Port Scanning)", ["nmap", "-sT", TARGET_IP]),
    ("Scénario 3 : Identification des services et versions", ["nmap", "-sV", TARGET_IP]),
]


def main():
    report_lines = []
    header = f"=== Rapport de Simulation Probing Attack ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) ==="
    print(header)
    report_lines.append(header + "\n")

    for title, cmd in SCENARIOS:
        section = f"\n--- {title} ---\nCommande : {' '.join(cmd)}\n"
        print(section)
        report_lines.append(section)

        # Exécuter la commande Nmap et capturer le texte affiché
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(result.stdout)
        report_lines.append(result.stdout)

        if result.stderr:
            print("[Erreur]", result.stderr)
            report_lines.append("[Erreur]\n" + result.stderr + "\n")

    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.writelines(report_lines)

    print(f"[+] Rapport enregistré dans : {REPORT_FILE}")


if __name__ == "__main__":
    main()
