# Task 3 - IDS, Prevention & Dashboard

## 1. Objective
This module implements the Intrusion Detection System (IDS),
basic prevention logic, and a Streamlit dashboard.

## 2. Technologies
- Suricata 8.0.8
- Python 3
- Streamlit
- Pandas
- JSON (Suricata EVE logs)

## 3. Project Structure
- ids_detection.py: reads and processes Suricata alerts.
- prevention.py: validates IP addresses and simulates blocking.
- dashboard.py: displays alerts and statistics.
- requirements.txt: Python dependencies.
- rules/local.rules: custom TCP SYN scan detection rule.

## 4. Detection
Suricata monitors network traffic and generates alerts
in EVE JSON format.

The Python detection module reads these alerts and extracts
information such as source IP, destination IP, protocol,
signature, and severity.

## 5. Prevention
The current implementation uses dry-run mode.
It simulates IP blocking without modifying Windows Firewall rules.

## 6. Dashboard
The Streamlit dashboard displays alert statistics,
suspicious source IP addresses, and detection signatures.

## 7. Current Status
- Suricata detection tested with Nmap TCP SYN scan.
- EVE JSON alert processing implemented.
- Streamlit dashboard tested.
- Prevention simulation implemented.
- Machine Learning integration pending.
