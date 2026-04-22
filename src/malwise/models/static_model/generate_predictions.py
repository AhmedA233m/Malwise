import os
import sys
import joblib
import warnings
from pathlib import Path
from multiprocessing import Pool, cpu_count

import pandas as pd

warnings.filterwarnings("ignore")

# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent

MAPPING_CSV = PROJECT_ROOT / "data" / "processed" / "dynamic_static_mapping.csv"
MODEL_PATH = PROJECT_ROOT / "models" / "static_model" / "static_xgboost_model.pkl"
OUTPUT_CSV = PROJECT_ROOT / "data" / "processed" / "static_predictions.csv"
FAILED_CSV = PROJECT_ROOT / "logs" / "static_prediction_failures.csv"

sys.path.append(str(PROJECT_ROOT))

from malwise.static_analysis.feature_builder import FeatureBuilder

# =========================================================
# SETTINGS
# =========================================================
DROP_RAW_COLUMNS = [
    "file_path",
    "file_name",
    "label",
    "validation_errors",
    "file_extension",
]

# Adjust if needed
N_WORKERS = max(1, cpu_count() - 1)

# Global per-worker objects
WORKER_MODEL = None
WORKER_BUILDER = None


# =========================================================
# WORKER INITIALIZER
# =========================================================
def init_worker(model_path: str):
    global WORKER_MODEL, WORKER_BUILDER
    WORKER_MODEL = joblib.load(model_path)
    WORKER_BUILDER = FeatureBuilder()


# =========================================================
# HELPERS
# =========================================================
def convert_feature_output_to_dataframe_row(features: dict) -> pd.DataFrame:
    if not isinstance(features, dict):
        raise TypeError(f"Expected dict from FeatureBuilder, got {type(features)}")
    return pd.DataFrame([features])


def clean_feature_row(X_row: pd.DataFrame) -> pd.DataFrame:
    for col in DROP_RAW_COLUMNS:
        if col in X_row.columns:
            X_row = X_row.drop(columns=col)
    return X_row


def align_features_to_model(X_row: pd.DataFrame, model) -> pd.DataFrame:
    if not hasattr(model, "feature_names_in_"):
        return X_row

    expected_features = list(model.feature_names_in_)

    for col in expected_features:
        if col not in X_row.columns:
            X_row[col] = 0

    X_row = X_row[expected_features]
    return X_row


# =========================================================
# WORKER FUNCTION
# =========================================================
def process_one_sample(row_dict: dict):
    global WORKER_MODEL, WORKER_BUILDER

    sample_name = row_dict["sample_name"]
    task_id = row_dict["task_id"]
    class_label = row_dict["class"]
    source_file = row_dict["source_file"]

    try:
        if not isinstance(source_file, str) or not os.path.exists(source_file):
            raise FileNotFoundError(f"PE file not found: {source_file}")

        features = WORKER_BUILDER.build_features(source_file, label=None)
        X_row = convert_feature_output_to_dataframe_row(features)

        if "is_valid" in X_row.columns and int(X_row.iloc[0]["is_valid"]) != 1:
            raise ValueError(
                f"FeatureBuilder marked file invalid. "
                f"validation_error_count={X_row.iloc[0].get('validation_error_count', 'NA')}"
            )

        X_row = clean_feature_row(X_row)
        X_row = align_features_to_model(X_row, WORKER_MODEL)

        static_prob = float(WORKER_MODEL.predict_proba(X_row)[0][1])
        static_pred = int(WORKER_MODEL.predict(X_row)[0])

        return {
            "ok": True,
            "sample_name": sample_name,
            "task_id": task_id,
            "class": class_label,
            "source_file": source_file,
            "static_probability": static_prob,
            "static_prediction": static_pred,
        }

    except Exception as e:
        return {
            "ok": False,
            "sample_name": sample_name,
            "task_id": task_id,
            "class": class_label,
            "source_file": source_file,
            "error": str(e),
        }


# =========================================================
# MAIN
# =========================================================
def main():
    print("[INFO] Loading mapping CSV...")
    mapping_df = pd.read_csv(MAPPING_CSV)
    print(f"[INFO] Total mapped samples: {len(mapping_df)}")
    print(f"[INFO] Using workers: {N_WORKERS}")

    rows = mapping_df.to_dict(orient="records")

    results = []
    failures = []

    with Pool(
        processes=N_WORKERS,
        initializer=init_worker,
        initargs=(str(MODEL_PATH),)
    ) as pool:
        for idx, output in enumerate(pool.imap_unordered(process_one_sample, rows), start=1):
            if output["ok"]:
                results.append({
                    "sample_name": output["sample_name"],
                    "task_id": output["task_id"],
                    "class": output["class"],
                    "source_file": output["source_file"],
                    "static_probability": output["static_probability"],
                    "static_prediction": output["static_prediction"],
                })
            else:
                failures.append({
                    "sample_name": output["sample_name"],
                    "task_id": output["task_id"],
                    "class": output["class"],
                    "source_file": output["source_file"],
                    "error": output["error"],
                })

            if idx % 100 == 0:
                print(f"[INFO] Processed {idx}/{len(rows)} samples...")

    results_df = pd.DataFrame(results)
    failures_df = pd.DataFrame(failures)

    # Optional: sort back by task_id for readability
    if not results_df.empty:
        results_df = results_df.sort_values(by="task_id").reset_index(drop=True)
    if not failures_df.empty:
        failures_df = failures_df.sort_values(by="task_id").reset_index(drop=True)

    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    FAILED_CSV.parent.mkdir(parents=True, exist_ok=True)

    results_df.to_csv(OUTPUT_CSV, index=False)
    failures_df.to_csv(FAILED_CSV, index=False)

    print("\n[DONE] Static predictions generated.")
    print(f"[SAVED] Predictions: {OUTPUT_CSV}")
    print(f"[SAVED] Failures:    {FAILED_CSV}")
    print(f"[INFO] Successful predictions: {len(results_df)}")
    print(f"[INFO] Failed predictions:     {len(failures_df)}")

    if not results_df.empty:
        print("\nPreview:")
        print(results_df.head())

    if not failures_df.empty:
        print("\nFirst few failures:")
        print(failures_df.head())


if __name__ == "__main__":
    main()