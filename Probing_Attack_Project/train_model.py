import json
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from data_preprocessing import (
    CATEGORICAL_FEATURES,
    EXCLUDED_COLUMNS,
    FEATURE_COLUMNS,
    LABEL_MAPPING,
    NUMERIC_FEATURES,
    build_preprocessor,
    load_data,
    prepare_features_and_split,
)
from model_evaluation import (
    compare_models,
    evaluate_model,
    save_confusion_matrix_plot,
)

# Chemins du projet
BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"


def train_and_select_model():
    """
    Entraîner et comparer plusieurs modèles dans un Pipeline complet,
    puis sauvegarder le meilleur dans models/model.pkl.
    """
    # 1. Chargement et séparation Train / Test stratifiée
    df = load_data()
    X_train, X_test, y_train, y_test = prepare_features_and_split(df)

    # 2. Définition des modèles avec gestion du déséquilibre (class_weight="balanced")
    classifiers = {
        "Logistic Regression": LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        ),
        "Decision Tree": DecisionTreeClassifier(
            class_weight="balanced",
            random_state=42,
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        ),
        "SVM (RBF)": SVC(
            kernel="rbf",
            class_weight="balanced",
            probability=True,
            random_state=42,
        ),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    results = []
    trained_pipelines = {}
    confusion_matrices = {}

    # 3. Validation croisée + entraînement + évaluation sur le jeu de test
    for name, clf in classifiers.items():
        pipeline = Pipeline([
            ("preprocessor", build_preprocessor()),
            ("classifier", clf),
        ])

        cv_scores = cross_val_score(pipeline, X_train, y_train, cv=cv, scoring="f1")
        pipeline.fit(X_train, y_train)

        result, cm = evaluate_model(
            pipeline,
            X_test,
            y_test,
            model_name=name,
            cv_f1_mean=float(cv_scores.mean()),
            cv_f1_std=float(cv_scores.std()),
        )

        results.append(result)
        trained_pipelines[name] = pipeline
        confusion_matrices[name] = cm

    # 4. Comparaison objective basée sur les résultats réels
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    results_df = compare_models(results, output_dir=REPORTS_DIR)

    # 5. Sélection et sauvegarde du meilleur modèle
    best_row = results_df.iloc[0]
    best_name = best_row["Model"]
    best_pipeline = trained_pipelines[best_name]
    best_cm = confusion_matrices[best_name]

    cm_path = REPORTS_DIR / "best_confusion_matrix.png"
    save_confusion_matrix_plot(best_cm, best_name, cm_path)
    print(f"Matrice de confusion sauvegardée : {cm_path}")

    # Afficher les variables les plus influentes si le modèle le permet
    clf_step = best_pipeline.named_steps["classifier"]
    if hasattr(clf_step, "feature_importances_"):
        feature_names = best_pipeline.named_steps["preprocessor"].get_feature_names_out()
        importances = pd.Series(clf_step.feature_importances_, index=feature_names)
        print("\n--- Top 10 des caractéristiques les plus importantes ---")
        print(importances.sort_values(ascending=False).head(10).round(4))

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = MODELS_DIR / "model.pkl"
    joblib.dump(best_pipeline, model_path)

    # Documentation exacte du contrat d'entrée pour le Membre 3
    model_info = {
        "best_model": best_name,
        "expected_columns_order": FEATURE_COLUMNS,
        "numeric_features": NUMERIC_FEATURES,
        "categorical_features": CATEGORICAL_FEATURES,
        "excluded_columns": EXCLUDED_COLUMNS,
        "label_mapping": LABEL_MAPPING,
        "test_metrics": {
            "accuracy": float(best_row["Accuracy"]),
            "precision": float(best_row["Precision"]),
            "recall": float(best_row["Recall"]),
            "f1_score": float(best_row["F1-score"]),
            "fpr": float(best_row["FPR"]),
            "cv_f1_mean": float(best_row["CV_F1_Mean"]),
            "cv_f1_std": float(best_row["CV_F1_Std"]),
        },
    }
    info_path = MODELS_DIR / "model_info.json"
    with open(info_path, "w", encoding="utf-8") as f:
        json.dump(model_info, f, indent=2, ensure_ascii=False)

    print("\n================ SAUVEGARDE TERMINÉE ================")
    print(f"Meilleur modèle retenu : {best_name}")
    print(f"Pipeline sauvegardé    : {model_path}")
    print(f"Documentation JSON     : {info_path}")

    # 6. Test de rechargement immédiat avec Joblib (comme le fera le Membre 3)
    loaded_model = joblib.load(model_path)
    sample_X = X_test[FEATURE_COLUMNS].iloc[:3]
    sample_preds = loaded_model.predict(sample_X)
    print("\nVérification rechargement model.pkl sur 3 flux test :")
    print("  Prédictions :", sample_preds.tolist(), "| Réels :", y_test.iloc[:3].tolist())


if __name__ == "__main__":
    train_and_select_model()