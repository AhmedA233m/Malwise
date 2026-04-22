"""
Main Explainability Engine for Malware Detection.

This module:
- Uses SHAP-based explanation (your partner’s work)
- Wraps it for Malwise pipeline integration (your work)
"""

import pandas as pd
import numpy as np

# SHAP + explanation modules
from malwise.explainability.shap_analyzer import create_explainer, compute_shap_values, extract_top_features
from malwise.explainability.feature_reason_mapper import get_feature_reason
from malwise.explainability.summary_generator import generate_detailed_report, get_suggestions_based_on_prediction


# =====================================================
# ORIGINAL CORE FUNCTION (UNCHANGED — KEEP THIS)
# =====================================================

def explain_sample(model, sample_df, feature_names=None, top_n=5):

    if not isinstance(sample_df, pd.DataFrame):
        raise ValueError("sample_df must be a pandas DataFrame")

    if len(sample_df) != 1:
        raise ValueError("sample_df must contain exactly one row")

    if feature_names is None:
        feature_names = list(sample_df.columns)

    if len(feature_names) != len(sample_df.columns):
        raise ValueError("feature_names length must match the number of columns in sample_df")

    # Prediction
    prediction = model.predict(sample_df)[0]
    prediction_proba = model.predict_proba(sample_df)[0]

    prediction_label = "malware" if prediction == 1 else "benign"
    confidence = float(max(prediction_proba))

    # SHAP
    explainer = create_explainer(model)
    shap_values = compute_shap_values(explainer, sample_df)

    top_features = extract_top_features(
        sample_df,
        shap_values,
        feature_names,
        top_n=top_n,
        predicted_class=1
    )

    for feature in top_features:
        feature["reason"] = get_feature_reason(feature["feature"])

    report = generate_detailed_report(prediction_label, confidence, top_features)
    suggestions = get_suggestions_based_on_prediction(prediction_label, confidence)

    return {
        "prediction": prediction_label,
        "confidence": float(confidence),
        "top_features": top_features,
        "feature_explanations": report["feature_explanations"],
        "summary": report["summary"],
        "suggestions": suggestions,
        "full_report": report["full_report"]
    }


# =====================================================
# 🚀 NEW: PIPELINE INTEGRATION ENGINE (YOUR PART)
# =====================================================

class ExplainabilityEngine:
    """
    Wrapper that connects explain_sample() with your Malwise pipeline
    """

    def __init__(self):
        pass

    def explain_static(self, static_result, model):
        return explain_sample(
            model=model,
            sample_df=static_result["features"],
            feature_names=static_result["features"].columns
        )

    def explain_dynamic(self, dynamic_result, model):
        return explain_sample(
            model=model,
            sample_df=dynamic_result["features"],
            feature_names=dynamic_result["features"].columns
        )

    def generate(self,
                 final_result,
                 static_result=None,
                 dynamic_result=None,
                 static_model=None,
                 dynamic_model=None):

        decision_source = final_result["final_decision"]["decision_source"]

        static_exp = None
        dynamic_exp = None

        # Generate static explanation if available
        if static_result is not None and static_model is not None:
            try:
                static_exp = self.explain_static(static_result, static_model)
            except Exception as e:
                print(f"[WARN] Static explainability failed: {e}")

        # Generate dynamic explanation if available
        if dynamic_result is not None and dynamic_model is not None:
            try:
                dynamic_exp = self.explain_dynamic(dynamic_result, dynamic_model)
            except Exception as e:
                print(f"[WARN] Dynamic explainability failed: {e}")

        # =====================================================
        # FINAL EXPLANATION LOGIC
        # =====================================================

        if decision_source == "static" and static_exp is not None:
            return {
                "decision_source": "static",
                "summary": static_exp["summary"],
                "confidence": static_exp["confidence"],
                "top_features": static_exp["top_features"],
                "feature_explanations": static_exp["feature_explanations"],
                "suggestions": static_exp["suggestions"]
            }

        elif decision_source == "dynamic" and dynamic_exp is not None:
            return {
                "decision_source": "dynamic",
                "summary": (
                    "Static analysis was uncertain, so dynamic analysis was used.\n\n"
                    + dynamic_exp["summary"]
                ),
                "confidence": dynamic_exp["confidence"],
                "top_features": dynamic_exp["top_features"],
                "feature_explanations": dynamic_exp["feature_explanations"],
                "suggestions": dynamic_exp["suggestions"]
            }

        return {
            "decision_source": "unknown",
            "summary": "Explainability could not be generated.",
            "confidence": None,
            "top_features": [],
            "feature_explanations": [],
            "suggestions": []
        }