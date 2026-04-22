import sys
import joblib
import pandas as pd
from pathlib import Path

# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent

MODEL_PATH = PROJECT_ROOT / "models" / "static_model" / "static_xgboost_model.pkl"

# Allow imports like: from static_analysis.feature_builder import FeatureBuilder
sys.path.append(str(PROJECT_ROOT))

from malwise.static_analysis.feature_builder import FeatureBuilder


class StaticPredictor:
    """
    Runtime static predictor for one PE file.
    """

    DROP_RAW_COLUMNS = [
        "file_path",
        "file_name",
        "label",
        "validation_errors",
        "file_extension",
    ]

    def __init__(self):
        print("[INFO] Loading static model...")
        self.model = joblib.load(MODEL_PATH)
        self.builder = FeatureBuilder()

    def extract_features(self, file_path: str) -> pd.DataFrame:
        """
        Build raw feature row for a single PE file.
        """
        features = self.builder.build_features(file_path=file_path, label=None)

        if not isinstance(features, dict):
            raise TypeError(f"Expected dict from FeatureBuilder, got {type(features)}")

        df = pd.DataFrame([features])

        if "is_valid" in df.columns and int(df.iloc[0]["is_valid"]) != 1:
            raise ValueError(
                f"Invalid PE file for static analysis. "
                f"validation_error_count={df.iloc[0].get('validation_error_count', 'NA')}"
            )

        return df

    def clean_features(self, feature_df: pd.DataFrame) -> pd.DataFrame:
        """
        Clean feature row exactly like prediction-time preprocessing.
        """
        df = feature_df.copy()

        for col in self.DROP_RAW_COLUMNS:
            if col in df.columns:
                df = df.drop(columns=col)

        # Convert boolean columns to int
        bool_cols = df.select_dtypes(include=["bool"]).columns.tolist()
        if bool_cols:
            df[bool_cols] = df[bool_cols].astype(int)

        # Keep only numeric columns
        numeric_cols = df.select_dtypes(include=["number"]).columns.tolist()
        df = df[numeric_cols].copy()

        # Handle NaN/Inf
        df = df.replace([float("inf"), float("-inf")], 0)
        df = df.fillna(0)

        return df

    def align_to_model(self, feature_df: pd.DataFrame) -> pd.DataFrame:
        """
        Align feature columns to training-time model columns.
        """
        if not hasattr(self.model, "feature_names_in_"):
            print("[WARNING] Model has no feature_names_in_. Using current feature order.")
            return feature_df

        expected_columns = list(self.model.feature_names_in_)

        for col in expected_columns:
            if col not in feature_df.columns:
                feature_df[col] = 0

        feature_df = feature_df[expected_columns]
        return feature_df

    def predict(self, feature_df: pd.DataFrame):
        """
        Predict probability and label.
        """
        prob = float(self.model.predict_proba(feature_df)[0][1])
        pred = int(self.model.predict(feature_df)[0])
        return prob, pred

    def analyze_file(self, file_path: str):
        """
        Full runtime static pipeline for one file.
        """
        raw_df = self.extract_features(file_path)
        clean_df = self.clean_features(raw_df)
        aligned_df = self.align_to_model(clean_df)
        prob, pred = self.predict(aligned_df)

        return {
            "probability": prob,
            "prediction": pred,
            "features": aligned_df,
        }


if __name__ == "__main__":
    predictor = StaticPredictor()

    test_file = "/home/cape/test_files/sample.exe"
    result = predictor.analyze_file(test_file)

    print("\n===== STATIC RESULT =====")
    print("Probability:", result["probability"])
    print("Prediction :", result["prediction"])
    print("Feature shape:", result["features"].shape)