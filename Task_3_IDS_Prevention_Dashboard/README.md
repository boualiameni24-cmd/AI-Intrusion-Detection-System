# 🛡️ AI-Based Probing Attack Detection and Prevention System

## IDS – Prevention – Monitoring Dashboard

### 1. Présentation du projet

Cette partie du projet consiste à développer un système intelligent de détection des attaques réseau de type Probing, combinant le moteur IDS Suricata et le Machine Learning.

Le système surveille le trafic réseau, identifie les comportements suspects, enregistre les alertes et centralise les résultats dans un tableau de bord interactif.

### 2. Objectifs

- Surveiller le trafic réseau.
- Détecter les activités suspectes avec un modèle Random Forest.
- Exploiter les alertes générées par Suricata.
- Enregistrer les alertes détectées par l'intelligence artificielle.
- Simuler la prévention des adresses IP suspectes.
- Visualiser les alertes et les statistiques dans un dashboard.

### 3. Technologies utilisées

- Python
- Scapy
- Pandas
- Scikit-learn
- Random Forest
- Suricata IDS
- Streamlit
- Joblib
- Windows / PowerShell
- Kali Linux

### 4. Architecture du système

Le système comporte trois modules principaux.

**A. Détection**

- Capture des paquets réseau avec Scapy.
- Extraction des caractéristiques du trafic.
- Analyse avec le modèle Random Forest.
- Génération des alertes IA.
- Exploitation des alertes Suricata.

**B. Prévention**

- Identification des adresses IP suspectes.
- Vérification des adresses IP protégées.
- Simulation du blocage avec `prevention.py`.

**C. Monitoring Dashboard**

- Lecture des alertes Suricata depuis `eve.json`.
- Lecture des alertes IA depuis `ai_alerts.json`.
- Affichage du nombre total d'alertes.
- Visualisation des statistiques, de la gravité et des IP suspectes.

### 5. Structure du projet

```text
Task_3_IDS_Prevention_Dashboard/
│
├── ai_detection.py
├── dashboard.py
├── ids_detection.py
├── prevention.py
├── requirements.txt
├── README.md
│
├── models/
│   └── model.pkl
│
└── rules/
    └── local.rules
```

### 6. Installation et exécution

Installer les dépendances :

```powershell
py -m pip install -r requirements.txt
```

Démarrer Suricata avec la règle locale (PowerShell administrateur) :

```powershell
& "C:\Program Files\Suricata\suricata.exe" -c "C:\Program Files\Suricata\suricata.yaml" -i 192.168.111.1 -l "C:\IDS-Project\logs" -S "C:\AI-Intrusion-Detection-System\Task_3_IDS_Prevention_Dashboard\rules\local.rules"
```

Lancer la détection IA :

```powershell
py ai_detection.py
```

Lancer le dashboard dans un autre terminal :

```powershell
py -m streamlit run dashboard.py
```

Pour arrêter les programmes de capture, utiliser `Ctrl + C` dans leurs fenêtres respectives.

### 7. Résultats de la démonstration

Lors des tests effectués avec Kali Linux, un scan TCP SYN a été réalisé depuis l'adresse IP `192.168.111.129` vers la machine cible `192.168.111.131`.

Suricata a détecté le trafic grâce à la règle locale :

`LOCAL Possible TCP SYN Port Scan`

Le modèle Random Forest a également identifié le trafic comme suspect et enregistré les alertes dans `ai_alerts.json`.

**Résultats observés sur le Dashboard lors de la dernière démonstration :**

| Indicateur | Résultat |
|---|---:|
| Total des alertes | 723 |
| Alertes Suricata | 721 |
| Alertes IA | 2 |
| IP sources suspectes | 1 |

Ces chiffres correspondent à une observation pendant la démonstration et peuvent évoluer lors de nouveaux tests.

### 8. Prévention

Le module de prévention identifie les adresses IP suspectes et simule leur blocage pendant une durée définie de 300 secondes.

**Remarque importante :** le paramètre `dry_run=True` est utilisé. Le blocage est donc simulé et aucune règle de blocage réelle n'est appliquée au pare-feu Windows.

### 9. Conclusion

Cette partie du projet met en œuvre une solution combinant la détection basée sur Suricata et l'analyse intelligente du trafic réseau avec un modèle Random Forest.

L'intégration des alertes dans un dashboard Streamlit permet de centraliser les événements et de faciliter la surveillance du réseau.

Les tests réalisés confirment le fonctionnement de la capture réseau, de la détection Suricata, de la détection IA, de l'enregistrement des alertes et de leur visualisation.
