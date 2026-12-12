
import json
from datetime import datetime
import joblib
import pandas as pd

from pathlib import Path
from collections import defaultdict, deque

from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP

from prevention import block_ip


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

MODEL_FILE = BASE_DIR / "models" / "model.pkl"
AI_FILE = BASE_DIR / "ai_alerts.json"

# Interface réseau VMware VMnet1
INTERFACE = r"\Device\NPF_{1CD6D9C2-8538-4AFF-AE1F-F0F72F8C0C62}"

# Chargement du modèle IA
model = joblib.load(MODEL_FILE)

# Historique des paquets
history_by_src = defaultdict(deque)

# IP déjà signalées pendant cette capture
alerted_ips = set()


# ==========================================
# ENREGISTREMENT DES ALERTES IA
# ==========================================

def save_ai_alert(src_ip, dst_ip, protocol, unique_ports):

    alert = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "protocol": protocol,
        "unique_ports": unique_ports,
        "severity": 2
    }

    with AI_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(alert) + "\n")

    print("[ENREGISTREMENT] Alerte IA sauvegardée.")


# ==========================================
# ANALYSE DES FLAGS TCP
# ==========================================

def get_tcp_status(flags):

    flags_str = str(flags)

    if flags_str == "S":
        return "SYN_ATTEMPT"

    elif flags_str == "SA":
        return "SYN_ACK_OPEN"

    elif "R" in flags_str:
        return "RST_CLOSED"

    elif "F" in flags_str:
        return "FIN_CLOSE"

    elif "A" in flags_str:
        return "TCP_ACK_DATA"

    return f"TCP_{flags_str}"


# ==========================================
# ANALYSE DES PAQUETS
# ==========================================

def analyze_packet(packet):

    if IP not in packet and ARP not in packet:
        return

    timestamp = float(packet.time)

    # Extraction des informations réseau
    if IP in packet:

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if TCP in packet:

            protocol = "TCP"
            tcp_flags = str(packet[TCP].flags)

            connection_status = get_tcp_status(
                packet[TCP].flags
            )

            dst_port = int(packet[TCP].dport)

        elif UDP in packet:

            protocol = "UDP"
            tcp_flags = "NONE"
            connection_status = "UDP_PACKET"

            dst_port = int(packet[UDP].dport)

        elif ICMP in packet:

            protocol = "ICMP"
            tcp_flags = "NONE"
            dst_port = 0

            if packet[ICMP].type == 8:
                connection_status = "ICMP_ECHO_REQ"

            elif packet[ICMP].type == 0:
                connection_status = "ICMP_ECHO_REPLY"

            else:
                connection_status = f"ICMP_TYPE_{packet[ICMP].type}"

        else:

            protocol = "IP_OTHER"
            tcp_flags = "NONE"
            connection_status = "OTHER"
            dst_port = 0

    else:

        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst

        protocol = "ARP"
        tcp_flags = "NONE"

        connection_status = (
            "ARP_REQUEST" if packet[ARP].op == 1
            else "ARP_REPLY"
        )

        dst_port = 0

    if not src_ip or src_ip == "0.0.0.0":
        return

    # ======================================
    # CALCUL DES CARACTERISTIQUES SUR 2 SEC
    # ======================================

    history = history_by_src[src_ip]

    history.append((timestamp, dst_ip, dst_port))

    while history and timestamp - history[0][0] > 2.0:
        history.popleft()

    attempts = len(history)

    unique_ports = len({
        item[2]
        for item in history
        if item[2] != 0
    })

    unique_ips = len({
        item[1]
        for item in history
    })

    # ======================================
    # PREPARATION DES 8 CARACTERISTIQUES
    # ======================================

    features = pd.DataFrame([{

        "dst_port": dst_port,

        "packet_length": len(packet),

        "attempts_last_2s": attempts,

        "unique_dst_ports_2s": unique_ports,

        "unique_dst_ips_2s": unique_ips,

        "protocol": protocol,

        "tcp_flags": tcp_flags,

        "connection_status": connection_status

    }])

    # ======================================
    # PREDICTION IA
    # ======================================

    prediction = int(model.predict(features)[0])

    if prediction == 1:

        if src_ip not in alerted_ips:

            alerted_ips.add(src_ip)

            print("\n[ALERTE IA] Trafic suspect détecté !")

            print("Source :", src_ip)
            print("Destination :", dst_ip)
            print("Protocole :", protocol)

            print(
                "Ports distincts sur 2 secondes :",
                unique_ports
            )

            # Sauvegarde pour le dashboard
            save_ai_alert(
                src_ip,
                dst_ip,
                protocol,
                unique_ports
            )

            # Prévention en mode simulation
            block_ip(src_ip, dry_run=True)

    else:

        print(f"[NORMAL] {src_ip} -> {dst_ip}")


# ==========================================
# DEMARRAGE DU SYSTEME IDS
# ==========================================

if __name__ == "__main__":

    print("====================================")
    print("   AI NETWORK INTRUSION DETECTION")
    print("====================================")

    print("Modèle Random Forest chargé.")

    print("Interface :", INTERFACE)

    print("Fichier des alertes IA :", AI_FILE)

    print("Capture en cours... Ctrl+C pour arrêter.")

    try:

        sniff(
            iface=INTERFACE,
            filter="tcp and dst host 192.168.111.131",
            prn=analyze_packet,
            store=False
        )

    except KeyboardInterrupt:

        print("\nCapture arrêtée.")
