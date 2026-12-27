import ipaddress
import json
import platform
import subprocess
from datetime import datetime
from pathlib import Path

# Durée prévue du blocage (en secondes)
BLOCK_DURATION = 300

# Fichier de journalisation des actions de prévention
BLOCKED_LOG_FILE = Path(__file__).resolve().parent / "blocked_ips.json"

# Adresses IP qu'on ne doit jamais bloquer
PROTECTED_IPS = {
    "127.0.0.1",
    "192.168.111.1",
}


def validate_ip(ip):
    """Vérifier si une adresse IP peut être bloquée."""
    try:
        address = ipaddress.ip_address(ip)

        if address.version != 4:
            print("Seules les adresses IPv4 sont acceptées.")
            return False

        if str(address) in PROTECTED_IPS:
            print("Cette adresse IP est protégée.")
            return False

        if address.is_loopback or address.is_multicast or address.is_unspecified:
            print("Adresse IP non autorisée.")
            return False

        return True

    except ValueError:
        print("Adresse IP invalide.")
        return False


def _log_action(ip, action, dry_run):
    """Enregistrer l'action de prévention dans blocked_ips.json."""
    entry = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "ip": ip,
        "action": action,
        "duration_seconds": BLOCK_DURATION,
        "mode": "simulation" if dry_run else "reel",
    }
    with BLOCKED_LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")


def block_ip(ip, dry_run=True):
    """Simuler ou effectuer le blocage réel d'une adresse IP dans le labo."""
    if not validate_ip(ip):
        return False

    if dry_run:
        print(f"[SIMULATION] L'adresse IP {ip} serait bloquée.")
        print(f"Durée prévue : {BLOCK_DURATION} secondes.")
        _log_action(ip, "BLOCK", dry_run=True)
        return True

    system = platform.system()
    rule_name = f"AI_IDS_BLOCK_{ip}"

    if system == "Windows":
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
        ]
    elif system == "Linux":
        cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
    else:
        print(f"Système non supporté pour le blocage automatique : {system}")
        return False

    try:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        print(f"[BLOCAGE RÉEL] L'adresse IP {ip} a été bloquée sur le pare-feu ({system}).")
        print(f"Durée prévue : {BLOCK_DURATION} secondes.")
        _log_action(ip, "BLOCK", dry_run=False)
        return True
    except subprocess.CalledProcessError as exc:
        print(f"Erreur lors du blocage réel de {ip} (droits administrateur requis) : {exc.stderr.strip()}")
        return False


def unblock_ip(ip, dry_run=True):
    """Simuler ou lever le blocage d'une adresse IP."""
    if not validate_ip(ip):
        return False

    if dry_run:
        print(f"[SIMULATION] L'adresse IP {ip} serait débloquée.")
        _log_action(ip, "UNBLOCK", dry_run=True)
        return True

    system = platform.system()
    rule_name = f"AI_IDS_BLOCK_{ip}"

    if system == "Windows":
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={rule_name}",
        ]
    elif system == "Linux":
        cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
    else:
        print(f"Système non supporté : {system}")
        return False

    try:
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        print(f"[DÉBLOCAGE RÉEL] La règle de blocage pour {ip} a été supprimée ({system}).")
        _log_action(ip, "UNBLOCK", dry_run=False)
        return True
    except subprocess.CalledProcessError as exc:
        print(f"Erreur lors du déblocage de {ip} : {exc.stderr.strip()}")
        return False


if __name__ == "__main__":
    suspicious_ip = "192.168.111.129"
    block_ip(suspicious_ip, dry_run=True)
    unblock_ip(suspicious_ip, dry_run=True)