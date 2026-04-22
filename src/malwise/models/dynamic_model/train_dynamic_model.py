import json
import joblib
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    classification_report,
    confusion_matrix,
)
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier

warnings.filterwarnings("ignore")

# XGBoost is optional but recommended
try:
    from xgboost import XGBClassifier
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False


# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent

INPUT_CSV = PROJECT_ROOT / "data" / "processed" / "dynamic_dataset.csv"

MODELS_DIR = PROJECT_ROOT / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)

LOGS_DIR = PROJECT_ROOT / "logs"
LOGS_DIR.mkdir(parents=True, exist_ok=True)

BEST_MODEL_PATH = MODELS_DIR / "dynamic_model.pkl"
RESULTS_JSON = LOGS_DIR / "dynamic_model_results.json"
REPORT_TXT = LOGS_DIR / "dynamic_model_report.txt"
FEATURE_IMPORTANCE_CSV = LOGS_DIR / "dynamic_feature_importance.csv"


# =========================================================
# SETTINGS
# =========================================================
TEST_SIZE = 0.2
RANDOM_STATE = 42

# Train dynamic model only on samples with actual behavior
FILTER_TO_BEHAVIOR_LOGS = True

# Columns that are not useful as ML features
DROP_COLUMNS = [
    "sample_name",
    "bad_bson_files",   # always 0 in your summary
]

# BSON category count columns
CATEGORY_COLUMNS = [
    "cat_system",
    "cat_process",
    "cat_registry",
    "cat_filesystem",
    "cat_misc",
    "cat_threading",
    "cat_notification",
    "cat_synchronization",
    "cat_device",
    "cat_hooking",
    "cat_network",
    "cat_crypto",
    "cat_com",
    "cat_windows",
    "cat_services",
    "cat_other",
]


# =========================================================
# HELPERS
# =========================================================
def sanitize_feature_names(df: pd.DataFrame) -> pd.DataFrame:
    """
    XGBoost does not allow [, ], < in feature names.
    """
    df = df.copy()
    new_columns = []
    for col in df.columns:
        safe_col = (
            str(col)
            .replace("[", "_")
            .replace("]", "_")
            .replace("<", "_lt_")
            .replace(" ", "_")
        )
        new_columns.append(safe_col)
    df.columns = new_columns
    return df


def safe_divide(series_num: pd.Series, series_den: pd.Series) -> pd.Series:
    """
    Divide safely and return 0 where denominator is 0.
    """
    return np.where(series_den > 0, series_num / series_den, 0.0)


def prepare_dataset(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
    """
    Prepare ML-ready dataset.
    Returns:
      X, y, processed_df
    """
    df = df.copy()

    # -----------------------------------------------------
    # Keep only samples with behavior logs for dynamic model
    # -----------------------------------------------------
    if FILTER_TO_BEHAVIOR_LOGS:
        df = df[df["has_behavior_log"] == 1].copy()

    # -----------------------------------------------------
    # Convert class label
    # -----------------------------------------------------
    df["class"] = df["class"].map({"benign": 0, "malware": 1})

    # -----------------------------------------------------
    # Create ratio features from BSON categories
    # -----------------------------------------------------
    for col in CATEGORY_COLUMNS:
        ratio_col = f"{col}_ratio"
        df[ratio_col] = safe_divide(df[col], df["total_bson_docs"])

    # -----------------------------------------------------
    # Optional log-transform on skewed raw count features
    # Helps with very large count ranges
    # -----------------------------------------------------
    skewed_cols = [
        "total_bson_docs",
        "bson_file_count_parsed",
        "total_recursive_files",
        "aux_file_count",
        "CAPE_file_count",
        "debugger_file_count",
        "files_file_count",
        "logs_file_count",
        "procdump_file_count",
        "count_.bson",
        "count_.json",
        "count_.log",
        "count_[no_ext]",
    ]

    for col in skewed_cols:
        if col in df.columns:
            df[f"{col}_log1p"] = np.log1p(df[col])

    # -----------------------------------------------------
    # Drop useless columns
    # -----------------------------------------------------
    for col in DROP_COLUMNS:
        if col in df.columns:
            df = df.drop(columns=col)
    
    # Sanitize column names for XGBoost compatibility
    df = sanitize_feature_names(df)

    # -----------------------------------------------------
    # Split X and y
    # -----------------------------------------------------
    y = df["class"]
    X = df.drop(columns=["class"])

    return X, y, df


def evaluate_model(model_name: str, model, X_train, X_test, y_train, y_test) -> dict:
    """
    Train and evaluate one model.
    """
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)

    # probability if available
    if hasattr(model, "predict_proba"):
        y_prob = model.predict_proba(X_test)[:, 1]
    else:
        y_prob = None

    results = {
        "model_name": model_name,
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1": float(f1_score(y_test, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, y_prob)) if y_prob is not None else None,
        "classification_report": classification_report(y_test, y_pred, digits=4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "model_object": model,
    }

    return results


def get_feature_importance(model, feature_names: list[str]) -> pd.DataFrame:
    """
    Extract feature importance for tree-based models.
    """
    if hasattr(model, "feature_importances_"):
        importance = model.feature_importances_
        df_imp = pd.DataFrame({
            "feature": feature_names,
            "importance": importance
        }).sort_values("importance", ascending=False)
        return df_imp

    # LogisticRegression
    if hasattr(model, "coef_"):
        coef = np.abs(model.coef_[0])
        df_imp = pd.DataFrame({
            "feature": feature_names,
            "importance": coef
        }).sort_values("importance", ascending=False)
        return df_imp

    return pd.DataFrame(columns=["feature", "importance"])


# =========================================================
# MAIN
# =========================================================
def main():
    print("[INFO] Loading dataset...")
    df = pd.read_csv(INPUT_CSV)

    print(f"[INFO] Original dataset shape: {df.shape}")

    X, y, processed_df = prepare_dataset(df)

    print(f"[INFO] Processed dataset shape: {processed_df.shape}")
    print("[INFO] Class distribution after filtering:")
    print(y.value_counts())

    # Shuffle explicitly
    shuffled_idx = np.random.RandomState(RANDOM_STATE).permutation(len(X))
    X = X.iloc[shuffled_idx].reset_index(drop=True)
    y = y.iloc[shuffled_idx].reset_index(drop=True)

    # Stratified split
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
        shuffle=True,
    )

    print(f"[INFO] Train shape: {X_train.shape}")
    print(f"[INFO] Test shape:  {X_test.shape}")

    # -----------------------------------------------------
    # Models
    # -----------------------------------------------------
    models = {
        "LogisticRegression": LogisticRegression(
            max_iter=2000,
            random_state=RANDOM_STATE
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=300,
            max_depth=None,
            min_samples_split=2,
            min_samples_leaf=1,
            random_state=RANDOM_STATE,
            n_jobs=-1,
            class_weight="balanced",
        ),
    }

    if XGBOOST_AVAILABLE:
        models["XGBoost"] = XGBClassifier(
            n_estimators=400,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            objective="binary:logistic",
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )

    # -----------------------------------------------------
    # Train and evaluate all models
    # -----------------------------------------------------
    all_results = []
    best_result = None

    for model_name, model in models.items():
        print(f"\n[INFO] Training {model_name}...")
        result = evaluate_model(model_name, model, X_train, X_test, y_train, y_test)
        all_results.append(result)

        print(f"Accuracy : {result['accuracy']:.4f}")
        print(f"Precision: {result['precision']:.4f}")
        print(f"Recall   : {result['recall']:.4f}")
        print(f"F1       : {result['f1']:.4f}")
        if result["roc_auc"] is not None:
            print(f"ROC-AUC  : {result['roc_auc']:.4f}")

        # choose best by ROC-AUC, then F1
        if best_result is None:
            best_result = result
        else:
            current_score = (
                result["roc_auc"] if result["roc_auc"] is not None else result["f1"]
            )
            best_score = (
                best_result["roc_auc"] if best_result["roc_auc"] is not None else best_result["f1"]
            )
            if current_score > best_score:
                best_result = result

    # -----------------------------------------------------
    # Save best model
    # -----------------------------------------------------
    best_model = best_result["model_object"]
    joblib.dump(best_model, BEST_MODEL_PATH)

    # -----------------------------------------------------
    # Save feature importance of best model
    # -----------------------------------------------------
    importance_df = get_feature_importance(best_model, list(X.columns))
    importance_df.to_csv(FEATURE_IMPORTANCE_CSV, index=False)

    # -----------------------------------------------------
    # Save results JSON
    # -----------------------------------------------------
    json_results = []
    for res in all_results:
        json_results.append({
            "model_name": res["model_name"],
            "accuracy": res["accuracy"],
            "precision": res["precision"],
            "recall": res["recall"],
            "f1": res["f1"],
            "roc_auc": res["roc_auc"],
            "confusion_matrix": res["confusion_matrix"],
        })

    with open(RESULTS_JSON, "w", encoding="utf-8") as f:
        json.dump(json_results, f, indent=2)

    # -----------------------------------------------------
    # Save detailed text report
    # -----------------------------------------------------
    with open(REPORT_TXT, "w", encoding="utf-8") as f:
        f.write("=====================================================\n")
        f.write("DYNAMIC MODEL TRAINING REPORT\n")
        f.write("=====================================================\n\n")

        f.write(f"Original dataset shape: {df.shape}\n")
        f.write(f"Processed dataset shape: {processed_df.shape}\n")
        f.write(f"Train shape: {X_train.shape}\n")
        f.write(f"Test shape: {X_test.shape}\n")
        f.write(f"Filter to behavior logs only: {FILTER_TO_BEHAVIOR_LOGS}\n\n")

        f.write("Class distribution after filtering:\n")
        f.write(str(y.value_counts()) + "\n\n")

        for res in all_results:
            f.write("-----------------------------------------------------\n")
            f.write(f"MODEL: {res['model_name']}\n")
            f.write("-----------------------------------------------------\n")
            f.write(f"Accuracy : {res['accuracy']:.4f}\n")
            f.write(f"Precision: {res['precision']:.4f}\n")
            f.write(f"Recall   : {res['recall']:.4f}\n")
            f.write(f"F1       : {res['f1']:.4f}\n")
            if res["roc_auc"] is not None:
                f.write(f"ROC-AUC  : {res['roc_auc']:.4f}\n")
            f.write(f"Confusion Matrix: {res['confusion_matrix']}\n\n")
            f.write("Classification Report:\n")
            f.write(res["classification_report"] + "\n\n")

        f.write("=====================================================\n")
        f.write(f"BEST MODEL: {best_result['model_name']}\n")
        f.write("=====================================================\n")
        f.write(f"Accuracy : {best_result['accuracy']:.4f}\n")
        f.write(f"Precision: {best_result['precision']:.4f}\n")
        f.write(f"Recall   : {best_result['recall']:.4f}\n")
        f.write(f"F1       : {best_result['f1']:.4f}\n")
        if best_result["roc_auc"] is not None:
            f.write(f"ROC-AUC  : {best_result['roc_auc']:.4f}\n")

        f.write("\nTop 20 feature importances:\n")
        if not importance_df.empty:
            f.write(importance_df.head(20).to_string(index=False))
        else:
            f.write("No feature importance available.")

    print("\n[DONE] Dynamic model training completed.")
    print(f"[SAVED] Best model:         {BEST_MODEL_PATH}")
    print(f"[SAVED] Results JSON:       {RESULTS_JSON}")
    print(f"[SAVED] Report:             {REPORT_TXT}")
    print(f"[SAVED] Feature importance: {FEATURE_IMPORTANCE_CSV}")
    print(f"\n[BEST MODEL] {best_result['model_name']}")
    print(f"Accuracy : {best_result['accuracy']:.4f}")
    print(f"Precision: {best_result['precision']:.4f}")
    print(f"Recall   : {best_result['recall']:.4f}")
    print(f"F1       : {best_result['f1']:.4f}")
    if best_result["roc_auc"] is not None:
        print(f"ROC-AUC  : {best_result['roc_auc']:.4f}")


if __name__ == "__main__":
    main()