"""
Main Explainability Engine for Malwise.

Fixes in this version:
  - Cache hit support: reconstructs feature DataFrame from feature_snapshot
    when dynamic_result["features"] is None (cache hit scenario)
  - static_fallback handled: falls back to static explanation cleanly
  - Confidence uses fused_score from decision_engine, not raw model output
  - Evasion analysis included in explanation context
  - decision_source passed to summary generator for richer summaries
"""

import pandas as pd
import numpy as np

from malwise.explainability.shap_analyzer import (
    create_explainer,
    compute_shap_values,
    extract_top_features,
)
from malwise.explainability.feature_reason_mapper import get_feature_reason
from malwise.explainability.summary_generator import (
    generate_detailed_report,
    get_suggestions_based_on_prediction,
)


# ─────────────────────────────────────────────────────────────────────────────
# CORE EXPLANATION FUNCTION  (unchanged public API)
# ─────────────────────────────────────────────────────────────────────────────
def explain_sample(model, sample_df, feature_names=None, top_n=5,
                   decision_source="unknown", fused_score=None):
    """
    Generate a full SHAP-based explanation for a single sample.

    Args:
        model:           Trained XGBoost model
        sample_df:       Single-row pandas DataFrame
        feature_names:   List of feature names (defaults to df columns)
        top_n:           Number of top features to include
        decision_source: "static", "dynamic", or "static_fallback"
        fused_score:     Fused risk score from decision_engine (if available)

    Returns:
        dict with prediction, confidence, top_features, summary, suggestions
    """
    if not isinstance(sample_df, pd.DataFrame):
        raise ValueError("sample_df must be a pandas DataFrame")
    if len(sample_df) != 1:
        raise ValueError("sample_df must contain exactly one row")

    if feature_names is None:
        feature_names = list(sample_df.columns)
    if len(feature_names) != len(sample_df.columns):
        raise ValueError("feature_names length must match number of columns in sample_df")

    # Prediction
    prediction       = model.predict(sample_df)[0]
    prediction_proba = model.predict_proba(sample_df)[0]
    prediction_label = "malware" if prediction == 1 else "benign"
    model_confidence = float(max(prediction_proba))

    # Use fused_score as confidence if available — it's the true risk score
    display_confidence = fused_score if fused_score is not None else model_confidence

    # SHAP
    explainer   = create_explainer(model)
    shap_values = compute_shap_values(explainer, sample_df)

    top_features = extract_top_features(
        sample_df,
        shap_values,
        feature_names,
        top_n=top_n,
        predicted_class=1,
    )

    for feature in top_features:
        feature["reason"] = get_feature_reason(feature["feature"])

    report = generate_detailed_report(
        prediction_label,
        display_confidence,
        top_features,
        decision_source=decision_source,
        fused_score=fused_score,
    )
    suggestions = get_suggestions_based_on_prediction(prediction_label, display_confidence)

    return {
        "prediction":           prediction_label,
        "confidence":           display_confidence,
        "model_confidence":     model_confidence,
        "top_features":         top_features,
        "feature_explanations": report["feature_explanations"],
        "summary":              report["summary"],
        "suggestions":          suggestions,
        "full_report":          report["full_report"],
    }


# ─────────────────────────────────────────────────────────────────────────────
# HELPER — Reconstruct features from snapshot (cache hit support)
# ─────────────────────────────────────────────────────────────────────────────
def _reconstruct_features(feature_snapshot: list,
                           expected_columns: list) -> pd.DataFrame:
    """
    Rebuild a feature DataFrame from a feature_snapshot list of
    {feature, value} dicts. Used when cache hits skip CAPE and
    dynamic_result["features"] is None.
    """
    row = {item["feature"]: item["value"] for item in feature_snapshot}
    df  = pd.DataFrame([row])
    for col in expected_columns:
        if col not in df.columns:
            df[col] = 0
    return df[expected_columns].fillna(0)


# ─────────────────────────────────────────────────────────────────────────────
# EXPLAINABILITY ENGINE CLASS
# ─────────────────────────────────────────────────────────────────────────────
class ExplainabilityEngine:
    """
    Connects SHAP-based explanation with the Malwise pipeline.
    Handles static, dynamic, cache-hit, and fallback scenarios.
    """

    def __init__(self):
        pass

    def explain_static(self, static_result: dict, model,
                        fused_score: float = None) -> dict:
        return explain_sample(
            model=model,
            sample_df=static_result["features"],
            feature_names=list(static_result["features"].columns),
            decision_source="static",
            fused_score=fused_score,
        )

    def explain_dynamic(self, dynamic_result: dict, model,
                         expected_columns: list = None,
                         fused_score: float = None) -> dict:
        """
        Generate SHAP explanation for the dynamic model result.
        Handles both normal results and cache hits where features=None.
        """
        features = dynamic_result.get("features")

        # Cache hit or missing features — reconstruct from snapshot
        if features is None or (hasattr(features, 'empty') and features.empty):
            snapshot = dynamic_result.get("feature_snapshot", [])
            if not snapshot:
                raise ValueError(
                    "Dynamic result has no features DataFrame and no feature_snapshot. "
                    "Cannot generate explanation."
                )
            if expected_columns is None:
                raise ValueError(
                    "expected_columns required to reconstruct features from snapshot."
                )
            features = _reconstruct_features(snapshot, expected_columns)

        return explain_sample(
            model=model,
            sample_df=features,
            feature_names=list(features.columns),
            decision_source="dynamic",
            fused_score=fused_score,
        )

    def generate(self,
                 final_result: dict,
                 static_result: dict = None,
                 dynamic_result: dict = None,
                 static_model=None,
                 dynamic_model=None) -> dict:
        """
        Generate the final explanation for the complete pipeline result.

        Handles all decision sources:
          - "static"         → confident malware from static model
          - "dynamic"        → behavioral analysis (normal or cache hit)
          - "static_fallback"→ dynamic unavailable, static used as fallback
        """
        final_decision  = final_result.get("final_decision", {})
        decision_source = final_decision.get("decision_source", "unknown")
        fused_score     = final_decision.get("fused_probability")
        risk_score      = final_decision.get("risk_score")

        # Use fused_score if available, otherwise risk_score
        confidence = fused_score if fused_score is not None else risk_score

        # Get expected feature columns from dynamic model if available
        expected_columns = None
        if dynamic_model is not None and hasattr(dynamic_model, "feature_names_in_"):
            expected_columns = list(dynamic_model.feature_names_in_)

        static_exp  = None
        dynamic_exp = None

        # ── Generate static explanation ───────────────────────────────────────
        if static_result is not None and static_model is not None:
            try:
                static_exp = self.explain_static(
                    static_result, static_model,
                    fused_score=confidence if decision_source == "static" else None
                )
            except Exception as e:
                print(f"[WARN] Static explainability failed: {e}")

        # ── Generate dynamic explanation ──────────────────────────────────────
        if dynamic_result is not None and dynamic_model is not None:
            try:
                dynamic_exp = self.explain_dynamic(
                    dynamic_result, dynamic_model,
                    expected_columns=expected_columns,
                    fused_score=confidence,
                )
            except Exception as e:
                print(f"[WARN] Dynamic explainability failed: {e}")

        # ── Select explanation based on decision source ───────────────────────

        # Case 1: Static confident malware
        if decision_source == "static" and static_exp is not None:
            return {
                "decision_source":    "static",
                "summary":            static_exp["summary"],
                "confidence":         static_exp["confidence"],
                "top_features":       static_exp["top_features"],
                "feature_explanations": static_exp["feature_explanations"],
                "suggestions":        static_exp["suggestions"],
                "full_report":        static_exp.get("full_report", ""),
            }

        # Case 2: Dynamic analysis (normal or cache hit)
        if decision_source == "dynamic" and dynamic_exp is not None:
            evasion_context = ""
            evasion = final_result.get("evasion_analysis", {})
            if evasion.get("executed"):
                ep    = evasion.get("probability", 0)
                epred = evasion.get("prediction", "unknown")
                evasion_context = (
                    f"\n\nEvasion Analysis: The evasion model scored this file at "
                    f"{ep:.1%} ({epred}). "
                )
                if epred == "evasive":
                    evasion_context += (
                        "This file is actively trying to hide its malicious behavior "
                        "from security analysis tools, which significantly increases "
                        "its threat level."
                    )
                else:
                    evasion_context += (
                        "The file does not appear to use active evasion techniques, "
                        "though its behavioral profile still indicates malicious activity."
                    )

            return {
                "decision_source":    "dynamic",
                "summary":            dynamic_exp["summary"] + evasion_context,
                "confidence":         dynamic_exp["confidence"],
                "top_features":       dynamic_exp["top_features"],
                "feature_explanations": dynamic_exp["feature_explanations"],
                "suggestions":        dynamic_exp["suggestions"],
                "full_report":        dynamic_exp.get("full_report", ""),
            }

        # Case 3: Static fallback (dynamic unavailable)
        if decision_source == "static_fallback" and static_exp is not None:
            fallback_note = (
                "\n\nNote: Dynamic sandbox analysis was unavailable for this scan. "
                "The verdict is based on static analysis only. For higher confidence, "
                "resubmit when the sandbox is available."
            )
            return {
                "decision_source":    "static_fallback",
                "summary":            static_exp["summary"] + fallback_note,
                "confidence":         static_exp["confidence"],
                "top_features":       static_exp["top_features"],
                "feature_explanations": static_exp["feature_explanations"],
                "suggestions":        static_exp["suggestions"],
                "full_report":        static_exp.get("full_report", ""),
            }

        # Case 4: Fallback — no explanation could be generated
        prediction = final_decision.get("prediction", "unknown")
        reason     = final_decision.get("reason", "")
        return {
            "decision_source":    decision_source,
            "summary":            (
                f"The file was classified as {prediction.upper()} "
                f"(risk score: {risk_score:.1%} if risk_score else 'N/A'). "
                f"Detailed feature-level explanation was not available for this scan. "
                f"Decision reason: {reason}"
            ),
            "confidence":         risk_score,
            "top_features":       [],
            "feature_explanations": [],
            "suggestions":        get_suggestions_based_on_prediction(
                                    prediction,
                                    risk_score or 0.5
                                  ),
            "full_report":        "",
        }