import joblib
import numpy as np
import pandas as pd
from pathlib import Path

# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent

INPUT_CSV = PROJECT_ROOT / "data" / "processed" / "dynamic_dataset.csv"
MODEL_PATH = PROJECT_ROOT / "models" / "dynamic_model" / "dynamic_model.pkl"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_CSV = OUTPUT_DIR / "dynamic_predictions.csv"

# =========================================================
# SETTINGS
# =========================================================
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

def safe_divide(series_num, series_den):
    return np.where(series_den > 0, series_num / series_den, 0.0)

def sanitize_feature_names(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [
        str(col).replace("[", "_").replace("]", "_").replace("<", "_lt_").replace(" ", "_")
        for col in df.columns
    ]
    return df

def prepare_features(df: pd.DataFrame):
    df = df.copy()

    original_info = df[["sample_name", "class", "has_behavior_log"]].copy()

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

    for col in DROP_COLUMNS:
        if col in df.columns:
            df = df.drop(columns=col)

    df = sanitize_feature_names(df)

    X = df.drop(columns=["class"])
    return X, original_info

def main():
    df = pd.read_csv(INPUT_CSV)
    model = joblib.load(MODEL_PATH)

    X, info = prepare_features(df)

    dynamic_prob = model.predict_proba(X)[:, 1]
    dynamic_pred = model.predict(X)

    out_df = info.copy()
    out_df["dynamic_probability"] = dynamic_prob
    out_df["dynamic_prediction"] = dynamic_pred

    out_df.to_csv(OUTPUT_CSV, index=False)

    print("[DONE] Dynamic predictions saved to:")
    print(OUTPUT_CSV)
    print("\nShape:", out_df.shape)
    print(out_df.head())

if __name__ == "__main__":
    main()