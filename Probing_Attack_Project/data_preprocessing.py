from pathlib import Path
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OneHotEncoder, StandardScaler

# Chemins du projet
BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "dataset" / "network_data.csv"

# Colonnes exclues (identifiants du labo / fuite temporelle) et colonnes retenues
EXCLUDED_COLUMNS = ["timestamp", "src_ip", "dst_ip", "src_port"]
NUMERIC_FEATURES = [
    "dst_port",
    "packet_length",
    "attempts_last_2s",
    "unique_dst_ports_2s",
    "unique_dst_ips_2s",
]
CATEGORICAL_FEATURES = ["protocol", "tcp_flags", "connection_status"]
FEATURE_COLUMNS = NUMERIC_FEATURES + CATEGORICAL_FEATURES
TARGET_COLUMN = "label"
LABEL_MAPPING = {"normal": 0, "probing": 1}


def load_data(file_path=DATA_PATH):
    """
    Charger le dataset network_data.csv généré par le Membre 1.
    """
    if not Path(file_path).exists():
        raise FileNotFoundError(f"Fichier introuvable : {file_path}")

    # keep_default_na=False évite de transformer le texte 'NONE' (tcp_flags) en NaN
    df = pd.read_csv(file_path, keep_default_na=False)
    print(f"Dataset chargé : {df.shape[0]} lignes x {df.shape[1]} colonnes")
    return df


def inspect_data(df):
    """
    Analyser la structure réelle de network_data.csv avant le preprocessing.
    """
    print("\n================ INSPECTION DE NETWORK_DATA.CSV ================")
    print("Colonnes :", list(df.columns))

    print("\n--- Types de données ---")
    print(df.dtypes)

    print("\n--- Valeurs vides ou manquantes ---")
    empty_counts = (df == "").sum() + df.isnull().sum()
    print(empty_counts)

    print("\n--- Répartition de la cible (label) ---")
    counts = df[TARGET_COLUMN].value_counts()
    percentages = df[TARGET_COLUMN].value_counts(normalize=True) * 100
    for cls in counts.index:
        print(f"  {cls:<10} : {counts[cls]:4d} ({percentages[cls]:.2f}%)")


def build_preprocessor():
    """
    Construire le préprocesseur scikit-learn (StandardScaler + OneHotEncoder).
    """
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), NUMERIC_FEATURES),
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL_FEATURES,
            ),
        ]
    )
    return preprocessor


def prepare_features_and_split(df, test_size=0.2, random_state=42):
    """
    Sélectionner les 8 features utiles, encoder la cible et découper en Train/Test stratifié.
    """
    missing_cols = [col for col in FEATURE_COLUMNS + [TARGET_COLUMN] if col not in df.columns]
    if missing_cols:
        raise KeyError(f"Colonnes manquantes dans le dataset : {missing_cols}")

    X = df[FEATURE_COLUMNS].copy()
    y = df[TARGET_COLUMN].astype(str).str.strip().map(LABEL_MAPPING)

    if y.isnull().any():
        unknown_labels = df[TARGET_COLUMN][y.isnull()].unique().tolist()
        raise ValueError(f"Labels inconnus détectés : {unknown_labels}")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    print("\n================ PRÉPARATION TRAIN / TEST ================")
    print(f"Colonnes exclues ({len(EXCLUDED_COLUMNS)}) : {EXCLUDED_COLUMNS}")
    print(f"Features retenues ({len(FEATURE_COLUMNS)}) : {FEATURE_COLUMNS}")
    print(f"X_train : {X_train.shape} | X_test : {X_test.shape}")
    print(f"Proportion 'probing' dans y_train : {y_train.mean() * 100:.2f}%")
    print(f"Proportion 'probing' dans y_test  : {y_test.mean() * 100:.2f}%")

    return X_train, X_test, y_train, y_test


if __name__ == "__main__":
    df_raw = load_data()
    X_train, X_test, y_train, y_test = prepare_features_and_split(df_raw)

    preprocessor = build_preprocessor()
    X_train_encoded = preprocessor.fit_transform(X_train)
    X_test_encoded = preprocessor.transform(X_test)

    encoded_names = preprocessor.get_feature_names_out()
    print(f"\nNombre de colonnes après encodage (StandardScaler + OneHotEncoder) : {len(encoded_names)}")
    print(f"Forme X_train transformé : {X_train_encoded.shape} | X_test transformé : {X_test_encoded.shape}")
    print("Exemples de colonnes générées :", list(encoded_names[:10]))