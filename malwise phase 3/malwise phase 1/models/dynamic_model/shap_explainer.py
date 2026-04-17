import json
import joblib
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import shap
import matplotlib.pyplot as plt

warnings.filterwarnings("ignore")

# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent

INPUT_CSV = PROJECT_ROOT / "data" / "processed" / "dynamic_dataset.csv"
MODEL_PATH = PROJECT_ROOT / "models" / "dynamic_model" / "dynamic_model.pkl"

OUTPUT_DIR = PROJECT_ROOT / "logs" / "dynamic_shap"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

SUMMARY_PNG = OUTPUT_DIR / "dynamic_shap_summary.png"
BAR_PNG = OUTPUT_DIR / "dynamic_shap_bar.png"
IMPORTANCE_CSV = OUTPUT_DIR / "dynamic_shap_importance.csv"
REPORT_TXT = OUTPUT_DIR / "dynamic_shap_report.txt"
MALWARE_JSON = OUTPUT_DIR / "dynamic_sample_explanation_malware.json"
BENIGN_JSON = OUTPUT_DIR / "dynamic_sample_explanation_benign.json"

# =========================================================
# SETTINGS
# =========================================================
FILTER_TO_BEHAVIOR_LOGS = True
DROP_COLUMNS = [
    "sample_name",
    "bad_bson_files",
]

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

MAX_BACKGROUND_SAMPLES = 300
TOP_N_LOCAL = 10


# =========================================================
# HELPERS
# =========================================================
def safe_divide(series_num: pd.Series, series_den: pd.Series) -> pd.Series:
    return np.where(series_den > 0, series_num / series_den, 0.0)


def sanitize_feature_names(df: pd.DataFrame) -> pd.DataFrame:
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


def prepare_dataset(df: pd.DataFrame):
    df = df.copy()

    if FILTER_TO_BEHAVIOR_LOGS:
        df = df[df["has_behavior_log"] == 1].copy()

    df["class"] = df["class"].map({"benign": 0, "malware": 1})

    for col in CATEGORY_COLUMNS:
        ratio_col = f"{col}_ratio"
        df[ratio_col] = safe_divide(df[col], df["total_bson_docs"])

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

    sample_names = df["sample_name"].tolist()

    for col in DROP_COLUMNS:
        if col in df.columns:
            df = df.drop(columns=col)

    df = sanitize_feature_names(df)

    y = df["class"]
    X = df.drop(columns=["class"])

    return X, y, sample_names


def save_local_explanation(
    sample_idx: int,
    sample_name: str,
    true_label: int,
    pred_prob: float,
    pred_label: int,
    shap_values_row: np.ndarray,
    feature_row: pd.Series,
    output_path: Path,
    top_n: int = 10,
):
    contributions = []
    for feature_name, shap_val, feat_val in zip(feature_row.index, shap_values_row, feature_row.values):
        contributions.append({
            "feature": feature_name,
            "feature_value": float(feat_val) if pd.notna(feat_val) else None,
            "shap_value": float(shap_val),
        })

    contributions_sorted = sorted(contributions, key=lambda x: abs(x["shap_value"]), reverse=True)
    top_features = contributions_sorted[:top_n]

    payload = {
        "sample_index": int(sample_idx),
        "sample_name": sample_name,
        "true_label": "malware" if true_label == 1 else "benign",
        "predicted_label": "malware" if pred_label == 1 else "benign",
        "predicted_probability_malware": float(pred_prob),
        "top_feature_contributions": top_features,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


# =========================================================
# MAIN
# =========================================================
def main():
    print("[INFO] Loading dataset and model...")
    raw_df = pd.read_csv(INPUT_CSV)
    model = joblib.load(MODEL_PATH)

    X, y, sample_names = prepare_dataset(raw_df)

    print(f"[INFO] Processed dataset shape: {X.shape}")
    print(f"[INFO] Using model: {type(model).__name__}")

    # For tree models, TreeExplainer is efficient
    explainer = shap.TreeExplainer(model)

    # SHAP values
    shap_values = explainer.shap_values(X)

    # Handle different SHAP output formats safely
    if isinstance(shap_values, list):
        # Old style: list of arrays, one per class
        shap_values_class1 = shap_values[1]

    elif isinstance(shap_values, np.ndarray):
        if shap_values.ndim == 3:
            # New style: (n_samples, n_features, n_classes)
            shap_values_class1 = shap_values[:, :, 1]
        elif shap_values.ndim == 2:
            # Already class-1 style
            shap_values_class1 = shap_values
        else:
            raise ValueError(f"Unexpected SHAP array shape: {shap_values.shape}")

    else:
        raise ValueError(f"Unsupported SHAP output type: {type(shap_values)}")

    # -----------------------------------------------------
    # Global importance
    # -----------------------------------------------------
    mean_abs_shap = np.abs(shap_values_class1).mean(axis=0)

    # Ensure 1D
    mean_abs_shap = np.asarray(mean_abs_shap).reshape(-1)

    print("[DEBUG] X shape:", X.shape)
    print("[DEBUG] shap_values_class1 shape:", shap_values_class1.shape)
    print("[DEBUG] mean_abs_shap shape:", mean_abs_shap.shape)
    print("[DEBUG] number of feature names:", len(X.columns))

    importance_df = pd.DataFrame({
        "feature": list(X.columns),
        "mean_abs_shap": mean_abs_shap,
    }).sort_values("mean_abs_shap", ascending=False)

    importance_df.to_csv(IMPORTANCE_CSV, index=False)

    # SHAP summary plot
    plt.figure()
    shap.summary_plot(shap_values_class1, X, show=False)
    plt.tight_layout()
    plt.savefig(SUMMARY_PNG, dpi=300, bbox_inches="tight")
    plt.close()

    # SHAP bar plot
    plt.figure()
    shap.summary_plot(shap_values_class1, X, plot_type="bar", show=False)
    plt.tight_layout()
    plt.savefig(BAR_PNG, dpi=300, bbox_inches="tight")
    plt.close()

    # -----------------------------------------------------
    # Predictions for local explanations
    # -----------------------------------------------------
    y_prob = model.predict_proba(X)[:, 1]
    y_pred = model.predict(X)

    # One confident malware and one confident benign example
    malware_candidates = np.where(y == 1)[0]
    benign_candidates = np.where(y == 0)[0]

    malware_idx = malware_candidates[np.argmax(y_prob[malware_candidates])]
    benign_idx = benign_candidates[np.argmin(y_prob[benign_candidates])]

    save_local_explanation(
        sample_idx=malware_idx,
        sample_name=sample_names[malware_idx],
        true_label=int(y.iloc[malware_idx]),
        pred_prob=float(y_prob[malware_idx]),
        pred_label=int(y_pred[malware_idx]),
        shap_values_row=shap_values_class1[malware_idx],
        feature_row=X.iloc[malware_idx],
        output_path=MALWARE_JSON,
        top_n=TOP_N_LOCAL,
    )

    save_local_explanation(
        sample_idx=benign_idx,
        sample_name=sample_names[benign_idx],
        true_label=int(y.iloc[benign_idx]),
        pred_prob=float(y_prob[benign_idx]),
        pred_label=int(y_pred[benign_idx]),
        shap_values_row=shap_values_class1[benign_idx],
        feature_row=X.iloc[benign_idx],
        output_path=BENIGN_JSON,
        top_n=TOP_N_LOCAL,
    )

    # -----------------------------------------------------
    # Report
    # -----------------------------------------------------
    with open(REPORT_TXT, "w", encoding="utf-8") as f:
        f.write("=====================================================\n")
        f.write("DYNAMIC SHAP EXPLAINABILITY REPORT\n")
        f.write("=====================================================\n\n")
        f.write(f"Processed dataset shape: {X.shape}\n")
        f.write(f"Model type: {type(model).__name__}\n")
        f.write(f"Filter to behavior logs only: {FILTER_TO_BEHAVIOR_LOGS}\n\n")

        f.write("---------- TOP 20 GLOBAL FEATURES ----------\n")
        for _, row in importance_df.head(20).iterrows():
            f.write(f"{row['feature']}: {row['mean_abs_shap']:.6f}\n")

        f.write("\n---------- LOCAL EXPLANATION FILES ----------\n")
        f.write(f"Malware explanation: {MALWARE_JSON}\n")
        f.write(f"Benign explanation: {BENIGN_JSON}\n")

        f.write("\n---------- PLOT FILES ----------\n")
        f.write(f"Summary plot: {SUMMARY_PNG}\n")
        f.write(f"Bar plot: {BAR_PNG}\n")
        f.write(f"Importance CSV: {IMPORTANCE_CSV}\n")

    print("\n[DONE] Dynamic SHAP completed.")
    print(f"[SAVED] Summary plot: {SUMMARY_PNG}")
    print(f"[SAVED] Bar plot:     {BAR_PNG}")
    print(f"[SAVED] Importance:   {IMPORTANCE_CSV}")
    print(f"[SAVED] Report:       {REPORT_TXT}")
    print(f"[SAVED] Malware JSON: {MALWARE_JSON}")
    print(f"[SAVED] Benign JSON:  {BENIGN_JSON}")


if __name__ == "__main__":
    main()