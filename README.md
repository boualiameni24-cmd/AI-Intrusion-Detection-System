# AI-Intrusion-Detection-System
AI-based network intrusion detection and prevention using machine learning

## Tâche 1 — Simulation et collecte du trafic réseau (Membre 1)

### Environnement de laboratoire isolé
- **Réseau virtuel** : VirtualBox `Internal Network` (`labo_probing`, sous-réseau `192.168.50.0/24`)
- **Machine attaquante / collectrice** : Ubuntu 22.04.5 LTS (`192.168.50.10`, interface `enp0s8`)
- **Machine cible** : Ubuntu 22.04.5 LTS (`192.168.50.20`, serveur HTTP de test sur le port `8000`)
- **Outils utilisés** : Python 3.10, Nmap 7.80, tcpdump, Scapy

### Structure du dossier `Probing_Attack_Project/`
- `attack_simulation.py` : exécution automatisée des scénarios Nmap (`-sn`, `-sT`, `-sV`)
- `traffic_capture.py` : capture réseau en direct avec Scapy au format `.pcap`
- `data_extraction.py` : extraction des caractéristiques réseau (avec fenêtre glissante de 2 s) vers CSV
- `captures/` : `probing_attack.pcap`, `probing_slow.pcap`, `normal_traffic.pcap`
- `dataset/network_data.csv` : **3581 enregistrements** (`2925` `probing` + `656` `normal`, 13 colonnes)
- `reports/simulation_results.txt` : résultats complets des simulations Nmap
- `screenshots/` : captures d'écran du laboratoire et des tests
