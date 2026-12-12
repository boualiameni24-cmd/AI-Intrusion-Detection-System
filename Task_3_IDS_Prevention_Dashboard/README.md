# \# 🛡️ AI-Based Probing Attack Detection and Prevention System

# 

# \## IDS – Prevention – Monitoring Dashboard

# 

# \### 1. Présentation du projet

# 

# Ce projet consiste à développer un système intelligent de détection des attaques réseau de type Probing à l'aide du Machine Learning et de Suricata.

# 

# Le système permet de surveiller le trafic réseau, de détecter les comportements suspects, d'enregistrer les alertes et de visualiser les résultats dans un tableau de bord interactif.

# 

# \### 2. Objectifs

# 

# \- Surveiller le trafic réseau en temps réel.

# \- Détecter les activités suspectes à l'aide d'un modèle Random Forest.

# \- Exploiter les alertes générées par Suricata.

# \- Enregistrer les alertes détectées par l'intelligence artificielle.

# \- Simuler la prévention des adresses IP suspectes.

# \- Visualiser les alertes et les statistiques dans un Dashboard.

# 

# \### 3. Technologies utilisées

# 

# \- Python

# \- Scapy

# \- Pandas

# \- Scikit-learn

# \- Random Forest

# \- Suricata IDS

# \- Streamlit

# \- Joblib

# \- Windows / PowerShell

# 

# \### 4. Architecture du système

# 

# Le système est composé de trois parties principales :

# 

# \*\*A. Détection\*\*

# 

# \- Capture des paquets réseau avec Scapy.

# \- Extraction des caractéristiques du trafic.

# \- Analyse du trafic avec le modèle Random Forest.

# \- Génération des alertes IA.

# 

# \*\*B. Prévention\*\*

# 

# \- Identification des adresses IP suspectes.

# \- Vérification des adresses IP protégées.

# \- Simulation du blocage des adresses IP avec le module `prevention.py`.

# 

# \*\*C. Monitoring Dashboard\*\*

# 

# \- Lecture des alertes Suricata depuis `eve.json`.

# \- Lecture des alertes IA depuis `ai\_alerts.json`.

# \- Affichage du nombre total d'alertes.

# \- Affichage des statistiques et des adresses IP suspectes.

# 

# \### 5. Structure du projet

# 

# ```text

# Task\_3\_IDS\_Prevention\_Dashboard/

# │

# ├── ai\_detection.py

# ├── dashboard.py

# ├── ids\_detection.py

# ├── prevention.py

# ├── requirements.txt

# ├── README.md

# │

# ├── models/

# │   └── model.pkl

# │

# └── rules/

# &#x20;   └── local.rules

# ```

# 

# \### 6. Exécution du projet

# 

# Installer les dépendances :

# 

# ```bash

# pip install -r requirements.txt

# ```

# 

# Lancer la détection IA :

# 

# ```bash

# py ai\_detection.py

# ```

# 

# Lancer le Dashboard :

# 

# ```bash

# py -m streamlit run dashboard.py

# ```

# 

# Arrêter la capture avec `Ctrl + C`.

# 

# \### 7. Résultats des tests

# 

# Lors du test effectué avec une machine Kali Linux, le système a détecté un trafic TCP suspect provenant de l'adresse IP `192.168.111.129` et destiné à la machine `192.168.111.131`.

# 

# L'alerte IA a été enregistrée avec succès dans le fichier `ai\_alerts.json`.

# 

# \*\*Résultats observés sur le Dashboard :\*\*

# 

# | Indicateur | Résultat |

# |---|---:|

# | Total des alertes | 362 |

# | Alertes Suricata | 361 |

# | Alertes IA | 1 |

# | IP sources suspectes | 1 |

# 

# \### 8. Prévention

# 

# Le module de prévention identifie les adresses IP suspectes et simule leur blocage pendant une durée définie.

# 

# \*\*Remarque :\*\* le mode `dry\_run=True` est utilisé pour les tests. Aucun blocage réel par le pare-feu Windows n'est effectué.

# 

# \### 9. Conclusion

# 

# Ce projet met en œuvre une solution combinant un IDS basé sur Suricata et une détection intelligente utilisant le Machine Learning.

# 

# L'intégration des deux sources de détection dans un Dashboard Streamlit permet de centraliser les alertes et de faciliter la surveillance du réseau.

# 

# Les tests réalisés confirment le fonctionnement de la détection IA, l'enregistrement des alertes et leur visualisation dans le Dashboard.

