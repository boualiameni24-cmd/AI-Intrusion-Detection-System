# Tâche 2 — Détection par Machine Learning (Membre 2)

## 1. Fichiers développés
- `data_preprocessing.py` : chargement de `dataset/network_data.csv`, sélection des 8 caractéristiques comportementales, encodage (`StandardScaler` + `OneHotEncoder(handle_unknown="ignore")`) et séparation Train/Test stratifiée (`80% / 20%`).
- `model_evaluation.py` : calcul de l'Accuracy, Precision, Recall, F1-score, False Positive Rate (FPR), matrice de confusion et génération des graphiques dans `reports/`.
- `train_model.py` : validation croisée (5 plis), comparaison de 4 modèles (`Random Forest`, `Decision Tree`, `Logistic Regression`, `SVM (RBF)`) avec `class_weight="balanced"`, et sauvegarde du Pipeline complet.
- `models/model.pkl` : Pipeline complet prêt à l'emploi (prétraitement + meilleur modèle).
- `models/model_info.json` : documentation technique (colonnes attendues, mapping, métriques).

---

## 2. Compatibilité NSL-KDD vs `network_data.csv`
Le dataset standard **NSL-KDD** possède **41 caractéristiques** différentes des **13 colonnes** extraites par `data_extraction.py` dans `dataset/network_data.csv`.  
Un modèle entraîné sur NSL-KDD ne peut donc pas être appliqué directement aux captures temps réel du Membre 1 sans réaligner toutes les colonnes.  
Le modèle `models/model.pkl` a donc été entraîné directement sur `dataset/network_data.csv` (3 581 enregistrements : 2 925 `probing`, 656 `normal`) afin d'être **100 % compatible** avec le trafic capturé par le Membre 1 et intégré par le Membre 3.

---

## 3. Colonnes attendues par `models/model.pkl`

### Colonnes exclues (pour éviter le surapprentissage sur le labo)
- `timestamp`, `src_ip`, `dst_ip`, `src_port`

### Ordre exact des 8 colonnes d'entrée
1. `dst_port` *(int)*
2. `packet_length` *(int)*
3. `attempts_last_2s` *(int)*
4. `unique_dst_ports_2s` *(int)*
5. `unique_dst_ips_2s` *(int)*
6. `protocol` *(str : `TCP`, `ARP`, `ICMP`, ...)*
7. `tcp_flags` *(str : `S`, `RA`, `NONE`, `A`, `PA`, ...)*
8. `connection_status` *(str : `SYN_ATTEMPT`, `RST_CLOSED`, `ARP_REQUEST`, `TCP_ACK_DATA`, ...)*

Mapping de sortie : `0` = `normal`, `1` = `probing`.

---

## 4. Exemple d'intégration pour le Membre 3

`models/model.pkl` contient déjà le `StandardScaler` et le `OneHotEncoder`. Le Membre 3 peut donc envoyer directement les données brutes :

```python
import joblib
import pandas as pd

EXPECTED_COLUMNS = [
    "dst_port",
    "packet_length",
    "attempts_last_2s",
    "unique_dst_ports_2s",
    "unique_dst_ips_2s",
    "protocol",
    "tcp_flags",
    "connection_status",
]

model = joblib.load("models/model.pkl")

sample = pd.DataFrame([{
    "dst_port": 22,
    "packet_length": 60,
    "attempts_last_2s": 45,
    "unique_dst_ports_2s": 25,
    "unique_dst_ips_2s": 1,
    "protocol": "TCP",
    "tcp_flags": "S",
    "connection_status": "SYN_ATTEMPT",
}])[EXPECTED_COLUMNS]

pred = int(model.predict(sample)[0])           # 0 = normal, 1 = probing
proba = float(model.predict_proba(sample)[0][1])
print("Résultat :", "probing" if pred == 1 else "normal", "| Probabilité :", round(proba, 4))
```

---

## 5. Résultats comparatifs (Jeu de test : 717 flux)

| Modèle | Accuracy | Precision | Recall | F1-score | FPR | CV F1 (5 folds) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (retenu)** | **98,05 %** | 0,9931 | 0,9829 | **0,9880** | 3,05 % | **0,9890** |
| Decision Tree | 97,63 % | 0,9863 | 0,9846 | 0,9855 | 6,11 % | 0,9876 |
| Logistic Regression | 94,84 % | 0,9982 | 0,9386 | 0,9675 | 0,76 % | 0,9788 |
| SVM (RBF) | 93,03 % | 0,9981 | 0,9164 | 0,9555 | 0,76 % | 0,9733 |