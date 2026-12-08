import json
import time
from pathlib import Path
import joblib
import pandas as pd

# Chemins du projet
BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "model.pkl"
INFO_PATH = BASE_DIR / "models" / "model_info.json"


def main():
    # 1. Vérifier et charger le modèle sauvegardé (sans ré-entraîner)
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Modèle introuvable : {MODEL_PATH}")

    model = joblib.load(MODEL_PATH)
    with open(INFO_PATH, "r", encoding="utf-8") as f:
        model_info = json.load(f)

    expected_cols = model_info["expected_columns_order"]
    print(f"Modèle chargé avec succès : {model_info['best_model']}")
    print(f"Colonnes attendues ({len(expected_cols)}) : {expected_cols}\n")

    # 2. Créer 6 nouveaux scénarios jamais vus (3 légitimes + 3 attaques probing)
    scenarios = [
        {
            "nom": "Scénario 1A - Requête HTTP légitime (port 8000)",
            "attendu": "normal",
            "flux": {
                "dst_port": 8000,
                "packet_length": 540,
                "attempts_last_2s": 3,
                "unique_dst_ports_2s": 1,
                "unique_dst_ips_2s": 1,
                "protocol": "TCP",
                "tcp_flags": "PA",
                "connection_status": "TCP_ACK_DATA",
            },
        },
        {
            "nom": "Scénario 1B - Téléchargement HTTP normal",
            "attendu": "normal",
            "flux": {
                "dst_port": 8000,
                "packet_length": 1514,
                "attempts_last_2s": 12,
                "unique_dst_ports_2s": 1,
                "unique_dst_ips_2s": 1,
                "protocol": "TCP",
                "tcp_flags": "A",
                "connection_status": "TCP_ACK_DATA",
            },
        },
        {
            "nom": "Scénario 1C - Ping ICMP normal",
            "attendu": "normal",
            "flux": {
                "dst_port": 0,
                "packet_length": 98,
                "attempts_last_2s": 2,
                "unique_dst_ports_2s": 0,
                "unique_dst_ips_2s": 1,
                "protocol": "ICMP",
                "tcp_flags": "NONE",
                "connection_status": "ICMP_ECHO_REQ",
            },
        },
        {
            "nom": "Scénario 2A - Scan de ports rapide (TCP SYN)",
            "attendu": "probing",
            "flux": {
                "dst_port": 443,
                "packet_length": 60,
                "attempts_last_2s": 150,
                "unique_dst_ports_2s": 120,
                "unique_dst_ips_2s": 1,
                "protocol": "TCP",
                "tcp_flags": "S",
                "connection_status": "SYN_ATTEMPT",
            },
        },
        {
            "nom": "Scénario 2B - Ports fermés détectés durant scan (RST)",
            "attendu": "probing",
            "flux": {
                "dst_port": 3306,
                "packet_length": 60,
                "attempts_last_2s": 95,
                "unique_dst_ports_2s": 85,
                "unique_dst_ips_2s": 1,
                "protocol": "TCP",
                "tcp_flags": "RA",
                "connection_status": "RST_CLOSED",
            },
        },
        {
            "nom": "Scénario 2C - Découverte d'hôtes ARP (balayage réseau)",
            "attendu": "probing",
            "flux": {
                "dst_port": 0,
                "packet_length": 42,
                "attempts_last_2s": 60,
                "unique_dst_ports_2s": 0,
                "unique_dst_ips_2s": 60,
                "protocol": "ARP",
                "tcp_flags": "NONE",
                "connection_status": "ARP_REQUEST",
            },
        },
    ]

    print("================ TEST SUR NOUVEAUX SCÉNARIOS ================")
    correct_count = 0
    total_time_ms = 0.0

    for item in scenarios:
        df_one = pd.DataFrame([item["flux"]])[expected_cols]

        t0 = time.perf_counter()
        pred = int(model.predict(df_one)[0])
        proba_probing = float(model.predict_proba(df_one)[0][1])
        elapsed_ms = (time.perf_counter() - t0) * 1000
        total_time_ms += elapsed_ms

        pred_label = "probing" if pred == 1 else "normal"
        ok = pred_label == item["attendu"]
        if ok:
            correct_count += 1

        statut = "OK" if ok else "ERREUR"
        print(
            f"[{statut}] {item['nom']}\n"
            f"      Attendu : {item['attendu']:<7} | Prédit : {pred_label:<7} "
            f"| Probabilité probing : {proba_probing * 100:5.1f}% | Temps : {elapsed_ms:.1f} ms"
        )

    print("\n================ BILAN DU TEST ================")
    print(f"Scénarios réussis : {correct_count} / {len(scenarios)}")
    print(f"Temps moyen de prédiction par flux : {total_time_ms / len(scenarios):.2f} ms")


if __name__ == "__main__":
    main()