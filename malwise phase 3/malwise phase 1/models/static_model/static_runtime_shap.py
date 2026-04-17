import joblib
import shap
import pandas as pd

MODEL_PATH = "models/static_model/static_xgboost_model.pkl"

class StaticRuntimeShap:
    def __init__(self):
        self.model = joblib.load(MODEL_PATH)
        self.explainer = shap.TreeExplainer(self.model)

    def explain(self, feature_df: pd.DataFrame):
        shap_values = self.explainer.shap_values(feature_df)

        if isinstance(shap_values, list):
            shap_values = shap_values[1]

        shap_row = shap_values[0]

        explanation = []
        for feature, value, shap_val in zip(feature_df.columns, feature_df.iloc[0], shap_row):
            explanation.append({
                "feature": feature,
                "value": float(value),
                "shap_value": float(shap_val)
            })

        explanation = sorted(explanation, key=lambda x: abs(x["shap_value"]), reverse=True)

        return explanation[:10]  # Top 10 features