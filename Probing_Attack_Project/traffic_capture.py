import os
import sys
from scapy.all import sniff, wrpcap
# 1. Vérifier que le script est exécuté avec les droits administrateur (root)
if os.geteuid() != 0:
    print("[!] Erreur : ce script doit être lancé en root (utilisez 'su -').")
    sys.exit(1)
# 2. Configuration de l'interface réseau et du fichier de sortie
INTERFACE = "enp0s8"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")
os.makedirs(CAPTURES_DIR, exist_ok=True)
# Nom du fichier .pcap (par défaut : probing_attack.pcap)
filename = sys.argv[1] if len(sys.argv) > 1 else "probing_attack.pcap"
output_path = os.path.join(CAPTURES_DIR, filename)
# Liste qui va stocker tous les paquets capturés
captured_packets = []
def handle_packet(packet):
    """Fonction appelée automatiquement pour chaque paquet reçu."""
    captured_packets.append(packet)
print(f"[*] Démarrage de la capture sur l'interface {INTERFACE}...")
print(f"[*] Fichier de sortie : {output_path}")
print("[*] Appuyez sur Ctrl+C pour arrêter et enregistrer.\n")
# 3. Lancer l'écoute réseau jusqu'à Ctrl+C
try:
    sniff(iface=INTERFACE, prn=handle_packet, store=False)
except KeyboardInterrupt:
    pass
# 4. Afficher le bilan et sauvegarder le fichier PCAP
print(f"\n[*] Capture terminée. Nombre de paquets capturés : {len(captured_packets)}")
if len(captured_packets) > 0:
    wrpcap(output_path, captured_packets)
    print(f"[+] Fichier enregistré avec succès : {output_path}")
else:
    print("[!] Aucun paquet capturé, aucun fichier créé.")
