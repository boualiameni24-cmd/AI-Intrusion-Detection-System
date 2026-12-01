import csv
import os
from collections import defaultdict, deque
from datetime import datetime
from scapy.all import ARP, ICMP, IP, TCP, UDP, rdpcap

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CAPTURES_DIR = os.path.join(BASE_DIR, "captures")
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
os.makedirs(DATASET_DIR, exist_ok=True)

OUTPUT_CSV = os.path.join(DATASET_DIR, "network_data.csv")

# Fichiers PCAP sources et leur étiquette associée
PCAP_SOURCES = [
    ("probing_attack.pcap", "probing"),
    ("probing_slow.pcap", "probing"),
    ("normal_traffic.pcap", "normal"),
]

CSV_COLUMNS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "tcp_flags",
    "connection_status",
    "packet_length",
    "attempts_last_2s",
    "unique_dst_ports_2s",
    "unique_dst_ips_2s",
    "label",
]


def get_tcp_status(flags_str):
    """Traduit les drapeaux TCP en un état de connexion lisible."""
    if flags_str == "S":
        return "SYN_ATTEMPT"
    if flags_str == "SA":
        return "SYN_ACK_OPEN"
    if "R" in flags_str:
        return "RST_CLOSED"
    if "F" in flags_str:
        return "FIN_CLOSE"
    if "A" in flags_str:
        return "TCP_ACK_DATA"
    return f"TCP_{flags_str}"


def extract_packet_info(packet):
    """Extrait les champs utiles d'un paquet IP ou ARP."""
    ts = float(packet.time)
    length = len(packet)

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP):
            flags = str(packet[TCP].flags)
            return {
                "ts": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(packet[TCP].sport),
                "dst_port": int(packet[TCP].dport),
                "protocol": "TCP",
                "tcp_flags": flags,
                "connection_status": get_tcp_status(flags),
                "packet_length": length,
            }
        if packet.haslayer(UDP):
            return {
                "ts": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(packet[UDP].sport),
                "dst_port": int(packet[UDP].dport),
                "protocol": "UDP",
                "tcp_flags": "NONE",
                "connection_status": "UDP_PACKET",
                "packet_length": length,
            }
        if packet.haslayer(ICMP):
            icmp_type = int(packet[ICMP].type)
            status = "ICMP_ECHO_REQ" if icmp_type == 8 else (
                "ICMP_ECHO_REPLY" if icmp_type == 0 else f"ICMP_TYPE_{icmp_type}"
            )
            return {
                "ts": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": 0,
                "dst_port": 0,
                "protocol": "ICMP",
                "tcp_flags": "NONE",
                "connection_status": status,
                "packet_length": length,
            }
        return {
            "ts": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": 0,
            "dst_port": 0,
            "protocol": "IP_OTHER",
            "tcp_flags": "NONE",
            "connection_status": "OTHER",
            "packet_length": length,
        }

    if packet.haslayer(ARP):
        op = int(packet[ARP].op)
        return {
            "ts": ts,
            "src_ip": packet[ARP].psrc,
            "dst_ip": packet[ARP].pdst,
            "src_port": 0,
            "dst_port": 0,
            "protocol": "ARP",
            "tcp_flags": "NONE",
            "connection_status": "ARP_REQUEST" if op == 1 else "ARP_REPLY",
            "packet_length": length,
        }

    return None


def process_pcap(pcap_path, label):
    """Lit un fichier PCAP et calcule les statistiques par fenêtre de 2 secondes."""
    packets = rdpcap(pcap_path)
    rows = []
    history_by_src = defaultdict(deque)

    for pkt in packets:
        info = extract_packet_info(pkt)
        if info is None:
            continue

        src = info["src_ip"]
        ts = info["ts"]
        window = history_by_src[src]
        window.append((ts, info["dst_ip"], info["dst_port"]))

        while window and (ts - window[0][0]) > 2.0:
            window.popleft()

        unique_ports = len({item[2] for item in window if item[2] != 0})
        unique_ips = len({item[1] for item in window})

        rows.append({
            "timestamp": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "src_ip": src,
            "dst_ip": info["dst_ip"],
            "src_port": info["src_port"],
            "dst_port": info["dst_port"],
            "protocol": info["protocol"],
            "tcp_flags": info["tcp_flags"],
            "connection_status": info["connection_status"],
            "packet_length": info["packet_length"],
            "attempts_last_2s": len(window),
            "unique_dst_ports_2s": unique_ports,
            "unique_dst_ips_2s": unique_ips,
            "label": label,
        })

    return rows


def main():
    all_rows = []
    for filename, label in PCAP_SOURCES:
        pcap_path = os.path.join(CAPTURES_DIR, filename)
        if os.path.exists(pcap_path):
            print(f"[*] Lecture de {filename} (étiquette : {label})...")
            extracted = process_pcap(pcap_path, label)
            print(f"    -> {len(extracted)} lignes extraites.")
            all_rows.extend(extracted)
        else:
            print(f"[-] Fichier ignoré (non présent pour l'instant) : {filename}")

    if not all_rows:
        print("[!] Aucune donnée extraite.")
        return

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"\n[+] Fichier CSV généré avec succès : {OUTPUT_CSV}")
    print(f"[+] Nombre total d'enregistrements : {len(all_rows)}")


if __name__ == "__main__":
    main()
