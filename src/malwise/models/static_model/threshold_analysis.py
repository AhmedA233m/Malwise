import os
import warnings
import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix
)

warnings.filterwarnings("ignore")


def load_dataset(csv_path: str) -> pd.DataFrame:
    """
    Load dataset from CSV file.
    """
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at: {csv_path}")

    df = pd.read_csv(csv_path)
    print(f"Dataset loaded successfully from: {csv_path}")
    print(f"Dataset shape: {df.shape}")
    return df


def clean_dataset(df: pd.DataFrame):
    """
    Clean dataset for threshold analysis:
    - Drop non-feature columns
    - Separate features and label
    - Convert booleans to integers
    - Keep only numeric columns
    - Replace inf/-inf
    - Fill NaN with 0
    """
    print("\n===== CLEANING DATASET =====")

    if "label" not in df.columns:
        raise ValueError("The dataset does not contain a 'label' column.")

    columns_to_drop = ["file_path", "file_name"]
    existing_drop_cols = [col for col in columns_to_drop if col in df.columns]

    if existing_drop_cols:
        print(f"Dropping non-feature columns: {existing_drop_cols}")
        df = df.drop(columns=existing_drop_cols)

    X = df.drop(columns=["label"])
    y = df["label"]

    bool_cols = X.select_dtypes(include=["bool"]).columns.tolist()
    if bool_cols:
        print(f"Converting {len(bool_cols)} boolean columns to integers.")
        X[bool_cols] = X[bool_cols].astype(int)

    numeric_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    non_numeric_cols = [col for col in X.columns if col not in numeric_cols]

    if non_numeric_cols:
        print(f"Dropping non-numeric columns: {non_numeric_cols}")

    X = X[numeric_cols].copy()

    X.replace([np.inf, -np.inf], np.nan, inplace=True)

    nan_count = X.isna().sum().sum()
    if nan_count > 0:
        print(f"Found {nan_count} NaN values. Filling with 0.")
        X.fillna(0, inplace=True)

    print(f"Final feature matrix shape: {X.shape}")
    print(f"Final label vector shape: {y.shape}")

    return X, y


def split_dataset(X: pd.DataFrame, y: pd.Series):
    """
    Split dataset exactly like train_static_model.py so evaluation remains consistent.
    """
    print("\n===== SPLITTING DATA =====")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    print(f"Training set shape: {X_train.shape}")
    print(f"Testing set shape:  {X_test.shape}")

    return X_train, X_test, y_train, y_test


def load_or_train_model(model_path: str, X_train, y_train):
    """
    Load saved model if present. Otherwise train and save a new one.
    """
    if os.path.exists(model_path):
        print(f"\nLoading saved model from: {model_path}")
        model = joblib.load(model_path)
        return model

    print("\nSaved model not found. Training a new XGBoost model...")

    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=42,
        n_jobs=6
    )

    model.fit(X_train, y_train)
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(model, model_path)
    print(f"New model trained and saved to: {model_path}")
    return model


def evaluate_single_threshold(y_true, y_prob, threshold: float):
    """
    Evaluate normal binary classification at a single threshold.
    """
    y_pred = (y_prob >= threshold).astype(int)

    accuracy = accuracy_score(y_true, y_pred)
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    cm = confusion_matrix(y_true, y_pred)

    return {
        "threshold": threshold,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "confusion_matrix": cm
    }


def analyze_standard_thresholds(y_test, y_prob):
    """
    Analyze regular binary thresholds from 0.1 to 0.9.
    """
    print("\n===== STANDARD THRESHOLD ANALYSIS =====")

    results = []
    thresholds = np.arange(0.1, 1.0, 0.1)

    for threshold in thresholds:
        metrics = evaluate_single_threshold(y_test, y_prob, threshold)
        results.append(metrics)

        print(f"\nThreshold = {threshold:.1f}")
        print(f"Accuracy : {metrics['accuracy']:.4f}")
        print(f"Precision: {metrics['precision']:.4f}")
        print(f"Recall   : {metrics['recall']:.4f}")
        print(f"F1 Score : {metrics['f1']:.4f}")
        print("Confusion Matrix:")
        print(metrics["confusion_matrix"])

    return results


def analyze_uncertain_band(y_test, y_prob, benign_threshold: float, malware_threshold: float):
    """
    Hybrid-style analysis:
    - prob <= benign_threshold  -> benign
    - prob >= malware_threshold -> malware
    - otherwise                 -> uncertain

    Also evaluates only on confident predictions.
    """
    print("\n===== HYBRID TRIAGE ANALYSIS =====")
    print(f"Benign threshold : {benign_threshold:.2f}")
    print(f"Malware threshold: {malware_threshold:.2f}")

    confident_mask = (y_prob <= benign_threshold) | (y_prob >= malware_threshold)
    uncertain_mask = ~confident_mask

    confident_probs = y_prob[confident_mask]
    confident_true = y_test[confident_mask]
    uncertain_true = y_test[uncertain_mask]

    confident_pred = np.where(confident_probs >= malware_threshold, 1, 0)

    total_samples = len(y_test)
    confident_count = confident_mask.sum()
    uncertain_count = uncertain_mask.sum()

    benign_confident = (y_prob <= benign_threshold).sum()
    malware_confident = (y_prob >= malware_threshold).sum()

    print(f"\nTotal test samples         : {total_samples}")
    print(f"Confident benign predictions: {benign_confident}")
    print(f"Confident malware predictions: {malware_confident}")
    print(f"Uncertain samples            : {uncertain_count}")
    print(f"Uncertain percentage         : {(uncertain_count / total_samples) * 100:.2f}%")

    if confident_count == 0:
        print("\nNo confident predictions for this threshold pair.")
        return {
            "benign_threshold": benign_threshold,
            "malware_threshold": malware_threshold,
            "total_samples": total_samples,
            "confident_count": 0,
            "uncertain_count": uncertain_count,
            "uncertain_percentage": (uncertain_count / total_samples) * 100
        }

    accuracy = accuracy_score(confident_true, confident_pred)
    precision = precision_score(confident_true, confident_pred, zero_division=0)
    recall = recall_score(confident_true, confident_pred, zero_division=0)
    f1 = f1_score(confident_true, confident_pred, zero_division=0)
    cm = confusion_matrix(confident_true, confident_pred)

    print("\nPerformance on confident predictions only:")
    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")
    print("Confusion Matrix:")
    print(cm)

    if uncertain_count > 0:
        uncertain_malware = int((uncertain_true == 1).sum())
        uncertain_benign = int((uncertain_true == 0).sum())
        print("\nUncertain sample composition:")
        print(f"Benign in uncertain zone : {uncertain_benign}")
        print(f"Malware in uncertain zone: {uncertain_malware}")

    return {
        "benign_threshold": benign_threshold,
        "malware_threshold": malware_threshold,
        "total_samples": total_samples,
        "confident_count": int(confident_count),
        "uncertain_count": int(uncertain_count),
        "uncertain_percentage": (uncertain_count / total_samples) * 100,
        "accuracy_confident": accuracy,
        "precision_confident": precision,
        "recall_confident": recall,
        "f1_confident": f1,
        "confusion_matrix_confident": cm
    }


def search_best_hybrid_thresholds(y_test, y_prob):
    """
    Search multiple threshold pairs to find strong hybrid routing settings.
    """
    print("\n===== SEARCHING HYBRID THRESHOLD PAIRS =====")

    candidate_pairs = [
        (0.20, 0.80),
        (0.25, 0.75),
        (0.30, 0.70),
        (0.35, 0.65),
        (0.40, 0.60),
    ]

    summary_rows = []

    for benign_th, malware_th in candidate_pairs:
        result = analyze_uncertain_band(y_test, y_prob, benign_th, malware_th)

        summary_rows.append({
            "benign_threshold": benign_th,
            "malware_threshold": malware_th,
            "confident_count": result.get("confident_count", 0),
            "uncertain_count": result.get("uncertain_count", 0),
            "uncertain_percentage": result.get("uncertain_percentage", 0.0),
            "accuracy_confident": result.get("accuracy_confident", np.nan),
            "precision_confident": result.get("precision_confident", np.nan),
            "recall_confident": result.get("recall_confident", np.nan),
            "f1_confident": result.get("f1_confident", np.nan),
        })

    summary_df = pd.DataFrame(summary_rows)

    print("\n===== HYBRID THRESHOLD SUMMARY =====")
    print(summary_df.to_string(index=False))

    return summary_df


def plot_threshold_metrics(standard_results, output_dir: str):
    """
    Save metric-vs-threshold plots.
    """
    os.makedirs(output_dir, exist_ok=True)

    thresholds = [r["threshold"] for r in standard_results]
    accuracies = [r["accuracy"] for r in standard_results]
    precisions = [r["precision"] for r in standard_results]
    recalls = [r["recall"] for r in standard_results]
    f1s = [r["f1"] for r in standard_results]

    plt.figure(figsize=(10, 6))
    plt.plot(thresholds, accuracies, marker="o", label="Accuracy")
    plt.plot(thresholds, precisions, marker="o", label="Precision")
    plt.plot(thresholds, recalls, marker="o", label="Recall")
    plt.plot(thresholds, f1s, marker="o", label="F1 Score")
    plt.xlabel("Threshold")
    plt.ylabel("Score")
    plt.title("Threshold vs Evaluation Metrics")
    plt.legend()
    plt.grid(True)
    plt.tight_layout()

    output_path = os.path.join(output_dir, "threshold_metrics.png")
    plt.savefig(output_path, dpi=300)
    plt.close()

    print(f"\nThreshold metrics plot saved to: {output_path}")


def save_results(standard_results, hybrid_summary_df, output_dir: str):
    """
    Save threshold analysis results to CSV files.
    """
    os.makedirs(output_dir, exist_ok=True)

    standard_df = pd.DataFrame([
        {
            "threshold": r["threshold"],
            "accuracy": r["accuracy"],
            "precision": r["precision"],
            "recall": r["recall"],
            "f1": r["f1"],
        }
        for r in standard_results
    ])

    standard_csv_path = os.path.join(output_dir, "standard_threshold_results.csv")
    hybrid_csv_path = os.path.join(output_dir, "hybrid_threshold_summary.csv")

    standard_df.to_csv(standard_csv_path, index=False)
    hybrid_summary_df.to_csv(hybrid_csv_path, index=False)

    print(f"Standard threshold results saved to: {standard_csv_path}")
    print(f"Hybrid threshold summary saved to: {hybrid_csv_path}")


def main():
    print("===== THRESHOLD ANALYSIS STARTED =====")

    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

    dataset_path = os.path.join(project_root, "data", "processed", "static_dataset.csv")
    model_path = os.path.join(project_root, "models", "static_model", "static_xgboost_model.pkl")
    results_dir = os.path.join(project_root, "models", "static_model", "threshold_results")

    # Load and clean dataset
    df = load_dataset(dataset_path)
    X, y = clean_dataset(df)

    # Split same as training script
    X_train, X_test, y_train, y_test = split_dataset(X, y)

    # Load trained model
    model = load_or_train_model(model_path, X_train, y_train)

    # Get probabilities
    print("\n===== GENERATING PREDICTION PROBABILITIES =====")
    y_prob = model.predict_proba(X_test)[:, 1]

    roc_auc = roc_auc_score(y_test, y_prob)
    print(f"ROC AUC using predicted probabilities: {roc_auc:.4f}")

    # Standard threshold analysis
    standard_results = analyze_standard_thresholds(y_test, y_prob)

    # Hybrid threshold search
    hybrid_summary_df = search_best_hybrid_thresholds(y_test, y_prob)

    # Save results
    save_results(standard_results, hybrid_summary_df, results_dir)

    # Plot
    plot_threshold_metrics(standard_results, results_dir)

    print("\n===== THRESHOLD ANALYSIS COMPLETED =====")


if __name__ == "__main__":
    main()