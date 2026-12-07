
import json
from pathlib import Path

import pandas as pd
import streamlit as st

EVE_FILE = Path("C:/IDS-Project/logs/eve.json")


def load_alerts():
    alerts = []

    if not EVE_FILE.exists():
        return alerts

    with EVE_FILE.open("r", encoding="utf-8-sig") as file:
        for line in file:
            try:
                event = json.loads(line)

                if event.get("event_type") == "alert":
                    alert_data = event.get("alert", {})

                    alerts.append({
                        "Date": event.get("timestamp"),
                        "IP source": event.get("src_ip"),
                        "IP destination": event.get("dest_ip"),
                        "Protocole": event.get("proto"),
                        "Attaque": alert_data.get("signature"),
                        "Gravité": alert_data.get("severity")
                    })

            except json.JSONDecodeError:
                continue

    return alerts


# Configuration de la page
st.set_page_config(
    page_title="AI-Based IDS Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI-Based Probing Attack Detection")
st.subheader("IDS - Prevention - Monitoring Dashboard")

# Actualisation manuelle
if st.button("Actualiser les alertes"):
    st.rerun()

# Charger les alertes
alerts = load_alerts()
df = pd.DataFrame(alerts)

# Indicateurs
col1, col2, col3 = st.columns(3)

col1.metric("Total des alertes", len(df))

if not df.empty:
    col2.metric("IP sources suspectes", df["IP source"].nunique())
    col3.metric("Types d'attaques", df["Attaque"].nunique())
else:
    col2.metric("IP sources suspectes", 0)
    col3.metric("Types d'attaques", 0)

st.divider()

# Historique des alertes
st.header("Historique des alertes")

if not df.empty:
    st.dataframe(df, use_container_width=True)

    st.header("Répartition des alertes par gravité")

    severity_counts = (
        df["Gravité"]
        .fillna(0)
        .astype(int)
        .value_counts()
        .sort_index()
    )

    severity_counts.index = [
        f"Gravité {level}" for level in severity_counts.index
    ]

    st.bar_chart(severity_counts)

    st.header("Adresses IP suspectes")

    for ip in df["IP source"].dropna().unique():
        st.write(f"🔴 {ip}")

else:
    st.info("Aucune alerte disponible pour le moment.")
