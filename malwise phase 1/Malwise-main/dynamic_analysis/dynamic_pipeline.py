import os
import json
import time
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
import subprocess
import re

from dynamic_analysis.build_dynamic_dataset import (
    extract_category_counts_from_sample,
    DISCOVERED_CATEGORIES,
    CATEGORY_TO_COLUMN,
)

# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent

DYNAMIC_MODEL_PATH = PROJECT_ROOT / "models" / "dynamic_model" / "dynamic_model.pkl"
FEATURE_COLUMNS_PATH = PROJECT_ROOT / "models" / "dynamic_model" / "dynamic_feature_columns.json"

# Optional CAPE integration paths
CAPE_STORAGE = "/home/cape/CAPEv2/storage/analyses"
CAPE_SUBMIT_SCRIPT = "/home/cape/CAPEv2/utils/submit.py"

CAPE_PYTHON = "/home/cape/CAPEv2/venv/bin/python3"
CAPE_ROOT = "/home/cape/CAPEv2"


class DynamicPipeline:
    def __init__(self):
        print("[INFO] Loading dynamic model...")
        self.model = joblib.load(DYNAMIC_MODEL_PATH)

        if hasattr(self.model, "feature_names_in_"):
            self.feature_columns = list(self.model.feature_names_in_)
        else:
            self.feature_columns = None

    # -----------------------------------------------------
    # CAPE SERVER EXECUTION HELPERS
    # -----------------------------------------------------
    def submit_file_to_cape(self, file_path: str) -> int:
        """
        Submit file to CAPE and return task_id.
        Uses CAPE's own Python interpreter.
        """
        cmd = [CAPE_PYTHON, CAPE_SUBMIT_SCRIPT, file_path]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=CAPE_ROOT
        )

        stdout = result.stdout.strip()
        stderr = result.stderr.strip()

        print("\n[DEBUG] CAPE SUBMIT STDOUT:")
        print(stdout if stdout else "[empty]")

        print("\n[DEBUG] CAPE SUBMIT STDERR:")
        print(stderr if stderr else "[empty]")

        if result.returncode != 0:
            raise RuntimeError(
                f"CAPE submit failed with return code {result.returncode}\n"
                f"STDOUT:\n{stdout}\n\nSTDERR:\n{stderr}"
            )

        patterns = [
            r"Task added with ID\s+(\d+)",
            r"added as task\s+(\d+)",
            r"task[_ ]id[: ]+(\d+)",
        ]

        for pattern in patterns:
            match = re.search(pattern, stdout, re.IGNORECASE)
            if match:
                return int(match.group(1))

        raise RuntimeError(
            f"Could not parse CAPE task_id from output.\n"
            f"STDOUT:\n{stdout}\n\nSTDERR:\n{stderr}"
        )

    def wait_for_analysis(self, task_id: int, timeout: int = 600, poll_interval: int = 10) -> Path:
        """
        Wait until analysis folder appears and analysis.log exists.
        """
        analysis_path = Path(CAPE_STORAGE) / str(task_id)

        waited = 0
        while waited < timeout:
            if analysis_path.exists() and (analysis_path / "analysis.log").exists():
                return analysis_path

            time.sleep(poll_interval)
            waited += poll_interval

        raise TimeoutError(f"CAPE analysis timed out for task_id={task_id}")

    # -----------------------------------------------------
    # FEATURE EXTRACTION
    # -----------------------------------------------------
    @staticmethod
    def safe_divide(series_num: pd.Series, series_den: pd.Series) -> pd.Series:
        return np.where(series_den > 0, series_num / series_den, 0.0)

    @staticmethod
    def sanitize_feature_names(df: pd.DataFrame) -> pd.DataFrame:
        df = df.copy()
        df.columns = [
            str(col).replace("[", "_").replace("]", "_").replace("<", "_lt_").replace(" ", "_")
            for col in df.columns
        ]
        return df

    def extract_raw_features_from_analysis(self, analysis_path: Path, sample_name: str = "runtime_sample") -> pd.DataFrame:
        """
        Extract raw dynamic features from one CAPE analysis folder,
        using same core logic as training dataset builder.
        """
        parsed = extract_category_counts_from_sample(analysis_path)
        category_counts = parsed["category_counts"]

        row = {
            "sample_name": sample_name,
            "has_behavior_log": 1 if parsed["bson_file_count_parsed"] > 0 else 0,
            "bson_file_count_parsed": parsed["bson_file_count_parsed"],
            "total_bson_docs": parsed["total_bson_docs"],
            "bad_bson_files": parsed["bad_bson_files"],
        }

        # Category counts
        for category in DISCOVERED_CATEGORIES:
            col = CATEGORY_TO_COLUMN[category]
            row[col] = category_counts.get(category, 0)

        known_total = sum(category_counts.get(cat, 0) for cat in DISCOVERED_CATEGORIES)
        row["cat_other"] = sum(category_counts.values()) - known_total

        # Artifact features
        row["total_recursive_files"] = 0
        row["files_file_count"] = 0
        row["logs_file_count"] = 0
        row["procdump_file_count"] = 0
        row["CAPE_file_count"] = 0
        row["debugger_file_count"] = 0
        row["aux_file_count"] = 0
        row["count_.bson"] = 0
        row["count_.json"] = 0
        row["count_.log"] = 0
        row["count_[no_ext]"] = 0
        row["has_file_analysis_log"] = 0
        row["has_file_cuckoo_log"] = 0
        row["has_file_files_json"] = 0

        for root, dirs, files in os.walk(analysis_path):
            for file in files:
                row["total_recursive_files"] += 1
                ext = os.path.splitext(file)[1].lower()

                if ext == ".bson":
                    row["count_.bson"] += 1
                elif ext == ".json":
                    row["count_.json"] += 1
                elif ext == ".log":
                    row["count_.log"] += 1
                elif ext == "":
                    row["count_[no_ext]"] += 1

                if file == "analysis.log":
                    row["has_file_analysis_log"] = 1
                if file == "cuckoo.log":
                    row["has_file_cuckoo_log"] = 1
                if file == "files.json":
                    row["has_file_files_json"] = 1

            for d in dirs:
                folder_path = os.path.join(root, d)
                try:
                    count = len(os.listdir(folder_path))
                except Exception:
                    count = 0

                if d == "files":
                    row["files_file_count"] = count
                elif d == "logs":
                    row["logs_file_count"] = count
                elif d == "procdump":
                    row["procdump_file_count"] = count
                elif d == "CAPE":
                    row["CAPE_file_count"] = count
                elif d == "debugger":
                    row["debugger_file_count"] = count
                elif d == "aux":
                    row["aux_file_count"] = count

        return pd.DataFrame([row])

    def preprocess_features(self, raw_df: pd.DataFrame) -> pd.DataFrame:
        """
        Apply the same preprocessing used during training.
        Align final features to the model's actual expected columns.
        """
        df = raw_df.copy()

        # Category columns used for ratio features
        category_columns = [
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

        # Ratio features
        for col in category_columns:
            ratio_col = f"{col}_ratio"
            df[ratio_col] = self.safe_divide(df[col], df["total_bson_docs"])

        # Log1p features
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

        # Drop columns not used at training time
        drop_cols = ["sample_name", "bad_bson_files"]
        for col in drop_cols:
            if col in df.columns:
                df = df.drop(columns=[col])

        # Sanitize feature names exactly like training code
        df = self.sanitize_feature_names(df)

        # Use model's actual expected columns, not raw JSON
        if hasattr(self.model, "feature_names_in_"):
            expected_cols = list(self.model.feature_names_in_)
        else:
            raise ValueError(
                "Model does not expose feature_names_in_. "
                "Please retrain/save model with feature names or save the final processed feature list."
            )

        # Add any missing columns as zeros
        for col in expected_cols:
            if col not in df.columns:
                df[col] = 0

        # Remove any extra columns not used by model
        df = df[expected_cols]

        # Final cleanup
        df = df.fillna(0)

        return df

    def predict(self, feature_df: pd.DataFrame):
        prob = float(self.model.predict_proba(feature_df)[0][1])
        pred = int(self.model.predict(feature_df)[0])
        return prob, pred

    # -----------------------------------------------------
    # MAIN RUNTIME ENTRY POINTS
    # -----------------------------------------------------
    def analyze_existing_analysis(self, analysis_path: str, sample_name: str = "runtime_sample"):
        analysis_path = Path(analysis_path)

        raw_df = self.extract_raw_features_from_analysis(analysis_path, sample_name=sample_name)
        feature_df = self.preprocess_features(raw_df)
        prob, pred = self.predict(feature_df)

        return {
            "task_id": None,
            "dynamic_probability": prob,
            "dynamic_prediction": pred,
            "features": feature_df,
            "analysis_path": str(analysis_path),
        }

    def run(self, file_path: str, timeout: int = 600):
        """
        Full dynamic runtime:
        submit file -> wait -> extract -> preprocess -> predict
        """
        task_id = self.submit_file_to_cape(file_path)
        analysis_path = self.wait_for_analysis(task_id, timeout=timeout)

        raw_df = self.extract_raw_features_from_analysis(analysis_path, sample_name=f"task_{task_id}")
        feature_df = self.preprocess_features(raw_df)
        prob, pred = self.predict(feature_df)

        return {
            "task_id": task_id,
            "dynamic_probability": prob,
            "dynamic_prediction": pred,
            "features": feature_df,
            "analysis_path": str(analysis_path),
        }


if __name__ == "__main__":
    pipeline = DynamicPipeline()

    # Example for already existing analysis folder:
    # result = pipeline.analyze_existing_analysis("/home/cape/CAPEv2/storage/analyses/1000")

    # Example for real submission:
    # result = pipeline.run("/home/cape/test_files/sample.exe")

    print("DynamicPipeline loaded successfully.")