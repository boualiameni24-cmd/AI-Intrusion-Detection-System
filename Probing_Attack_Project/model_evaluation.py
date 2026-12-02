from pathlib import Path
import matplotlib

# Backend sans interface graphique pour sauvegarder les images sans bloquer le terminal
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def evaluate_model(model, X_test, y_test, model_name, cv_f1_mean=None, cv_f1_std=None):
    """
    Évaluer un Pipeline entraîné sur le jeu de test (0 = normal, 1 = probing).
    """
    y_pred = model.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred, pos_label=1, zero_division=0)
    recall = recall_score(y_test, y_pred, pos_label=1, zero_division=0)
    f1 = f1_score(y_test, y_pred, pos_label=1, zero_division=0)

    # Matrice de confusion : [0 = normal, 1 = probing]
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    print(f"\n================ ÉVALUATION : {model_name} ================")
    if cv_f1_mean is not None and cv_f1_std is not None:
        print(f"CV F1-score (5 folds) : {cv_f1_mean:.4f} (+/- {cv_f1_std:.4f})")
    print(f"Accuracy              : {accuracy:.4f} ({accuracy * 100:.2f}%)")
    print(f"Precision (probing)   : {precision:.4f}")
    print(f"Recall    (probing)   : {recall:.4f}")
    print(f"F1-score  (probing)   : {f1:.4f}")
    print(f"False Positive Rate   : {fpr:.4f} ({fpr * 100:.2f}%)")
    print(
        f"Matrice de confusion  -> TN (normal->normal): {tn} | FP (fausse alerte): {fp} | "
        f"FN (probing raté): {fn} | TP (probing détecté): {tp}"
    )
    print("\nRapport détaillé par classe :")
    print(classification_report(y_test, y_pred, target_names=["normal", "probing"], zero_division=0))

    result = {
        "Model": model_name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1-score": f1,
        "FPR": fpr,
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp),
    }
    if cv_f1_mean is not None:
        result["CV_F1_Mean"] = cv_f1_mean
        result["CV_F1_Std"] = cv_f1_std if cv_f1_std is not None else 0.0

    return result, cm


def plot_model_comparison(results_df, save_path):
    """
    Sauvegarder un graphique comparatif des métriques sur le jeu de test.
    """
    metrics = ["Accuracy", "Precision", "Recall", "F1-score"]
    ax = results_df.set_index("Model")[metrics].plot(kind="bar", figsize=(10, 6))
    ax.set_title("Comparaison des modèles ML — Détection Probing Attack")
    ax.set_ylabel("Score")
    ax.set_ylim(0, 1.08)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    plt.xticks(rotation=15)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()


def save_confusion_matrix_plot(cm, model_name, save_path):
    """
    Sauvegarder l'image de la matrice de confusion du meilleur modèle.
    """
    disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=["normal", "probing"])
    fig, ax = plt.subplots(figsize=(6, 5))
    disp.plot(ax=ax, cmap="Blues", values_format="d")
    ax.set_title(f"Matrice de confusion — {model_name}")
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()


def compare_models(results_list, output_dir=None):
    """
    Classer les modèles selon les résultats réels et sauvegarder le bilan dans reports/.
    """
    results_df = pd.DataFrame(results_list)

    sort_cols = ["F1-score"]
    ascending = [False]
    if "CV_F1_Mean" in results_df.columns:
        sort_cols.append("CV_F1_Mean")
        ascending.append(False)
    sort_cols.extend(["Recall", "FPR"])
    ascending.extend([False, True])

    results_df = results_df.sort_values(by=sort_cols, ascending=ascending).reset_index(drop=True)

    print("\n================ TABLEAU COMPARATIF DES MODÈLES ================")
    display_cols = ["Model", "Accuracy", "Precision", "Recall", "F1-score", "FPR"]
    if "CV_F1_Mean" in results_df.columns:
        display_cols.append("CV_F1_Mean")
    print(results_df[display_cols].to_string(index=False))

    if output_dir is not None:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        csv_path = out_path / "model_comparison.csv"
        results_df.to_csv(csv_path, index=False)

        chart_path = out_path / "model_comparison.png"
        plot_model_comparison(results_df, chart_path)

        print(f"\nTableau sauvegardé   : {csv_path}")
        print(f"Graphique sauvegardé : {chart_path}")

    return results_df


if __name__ == "__main__":
    print("Module d'évaluation prêt (Probing_Attack_Project).")