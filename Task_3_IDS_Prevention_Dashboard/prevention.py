
import ipaddress

# Durée prévue du blocage (en secondes)
BLOCK_DURATION = 300

# Adresses IP qu'on ne doit jamais bloquer
PROTECTED_IPS = {
    "127.0.0.1",
    "192.168.111.1"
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


def block_ip(ip, dry_run=True):
    """Simuler ou effectuer le blocage d'une adresse IP."""

    if not validate_ip(ip):
        return False

    if dry_run:
        print(f"[SIMULATION] L'adresse IP {ip} serait bloquée.")
        print(f"Durée prévue : {BLOCK_DURATION} secondes.")
        return True

    print("Le blocage réel sera ajouté dans une prochaine version.")
    return False


if __name__ == "__main__":
    suspicious_ip = "192.168.111.129"

    block_ip(suspicious_ip)
