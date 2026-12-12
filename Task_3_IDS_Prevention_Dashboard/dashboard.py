
import json
from pathlib import Path

import pandas as pd
import streamlit as st

EVE_FILE = Path("C:/IDS-Project/logs/eve.json")
AI_FILE = Path(__file__).resolve().parent / "ai_alerts.json"

st.set_page_config(
    page_title="AI-Based IDS Dashboard",
    page_icon="🛡️",
    layout="wide"
)


def load_json_lines(file_path):
    records = []

    if not file_path.exists():
        return records

    with file_path.open("r", encoding="utf-8-sig") as file:
        for line in file:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return records


def load_suricata_alerts():
    alerts = []

    for event in load_json_lines(EVE_FILE):
        if event.get("event_type") == "alert":
            alert = event.get("alert", {})

            alerts.append({
                "Date": event.get("timestamp"),
                "IP source": event.get("src_ip"),
                "IP destination": event.get("dest_ip"),
                "Protocole": event.get("proto"),
                "Attaque": alert.get("signature"),
                "Gravité": alert.get("severity"),
                "Détection": "Suricata"
            })

    return alerts


def load_ai_alerts():
    alerts = []

    for event in load_json_lines(AI_FILE):
        alerts.append({
            "Date": event.get("timestamp"),
            "IP source": event.get("source_ip"),
            "IP destination": event.get("destination_ip"),
            "Protocole": event.get("protocol"),
            "Attaque": "Trafic suspect détecté par Random Forest",
            "Gravité": event.get("severity", 2),
            "Détection": "Intelligence artificielle"
        })

    return alerts


st.title("🛡️ AI-Based Probing Attack Detection")
st.subheader("IDS - Prevention - Monitoring Dashboard")

if st.button("Actualiser les alertes"):
    st.rerun()

suricata_alerts = load_suricata_alerts()
ai_alerts = load_ai_alerts()

df = pd.DataFrame(suricata_alerts + ai_alerts)

# Indicateurs
col1, col2, col3, col4 = st.columns(4)

col1.metric("Total des alertes", len(df))
col2.metric("Alertes Suricata", len(suricata_alerts))
col3.metric("Alertes IA", len(ai_alerts))

if not df.empty:
    col4.metric("IP sources suspectes", df["IP source"].nunique())
else:
    col4.metric("IP sources suspectes", 0)

st.divider()

# Historique
st.header("📋 Historique des alertes")

if not df.empty:
    st.dataframe(
        df.sort_values("Date", ascending=False),
        use_container_width=True
    )

    # Répartition par source
    st.header("📊 Répartition des détections")
    st.bar_chart(df["Détection"].value_counts())

    # Gravité
    st.header("⚠️ Répartition par gravité")
    severity_counts = (
        df["Gravité"]
        .fillna(0)
        .astype(int)
        .value_counts()
        .sort_index()
    )
    st.bar_chart(severity_counts)

    # IP suspectes
    st.header("🔴 Adresses IP suspectes")

    for ip in df["IP source"].dropna().unique():
        st.write(f"🔴 {ip}")

else:
    st.info("Aucune alerte disponible pour le moment.")

st.caption("AI-Based Network Intrusion Detection and Prevention System")
