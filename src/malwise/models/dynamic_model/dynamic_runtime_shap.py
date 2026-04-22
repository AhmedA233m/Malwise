from pathlib import Path
import joblib
import shap
import pandas as pd
import numpy as np

CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent.parent
MODEL_PATH = PROJECT_ROOT / "malwise" / "models" / "dynamic_model" / "dynamic_model.pkl"

class DynamicRuntimeShap:
    def __init__(self):
        self.model = joblib.load(MODEL_PATH)
        self.explainer = shap.TreeExplainer(self.model)

    def explain(self, feature_df: pd.DataFrame):
        shap_values = self.explainer.shap_values(feature_df)

        # Handle multiple SHAP output formats safely
        if isinstance(shap_values, list):
            # Old format: list per class
            shap_values_class1 = shap_values[1]

        elif isinstance(shap_values, np.ndarray):
            if shap_values.ndim == 3:
                # New format: (n_samples, n_features, n_classes)
                shap_values_class1 = shap_values[:, :, 1]
            elif shap_values.ndim == 2:
                # Already class-1 style
                shap_values_class1 = shap_values
            else:
                raise ValueError(f"Unexpected SHAP array shape: {shap_values.shape}")

        else:
            raise ValueError(f"Unsupported SHAP output type: {type(shap_values)}")

        shap_row = np.asarray(shap_values_class1[0]).reshape(-1)

        explanation = []
        for feature, value, shap_val in zip(feature_df.columns, feature_df.iloc[0].values, shap_row):
            explanation.append({
                "feature": feature,
                "value": float(value) if pd.notna(value) else 0.0,
                "shap_value": float(shap_val)
            })

        explanation = sorted(explanation, key=lambda x: abs(x["shap_value"]), reverse=True)

        return explanation[:10]