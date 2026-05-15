"""
Summary Generation Module for Malwise Explainability.

Converts technical SHAP feature contributions into clear, human-readable
security reports that are meaningful to both technical and non-technical users.
"""

from malwise.explainability.feature_reason_mapper import (
    get_feature_reason,
    get_feature_display_name,
)


# ─────────────────────────────────────────────────────────────────────────────
# CONFIDENCE LEVEL  (security-appropriate thresholds)
# ─────────────────────────────────────────────────────────────────────────────
def _confidence_label(confidence: float) -> str:
    """
    Map confidence to a security-appropriate label.
    Thresholds are stricter than general ML because false negatives
    (missed malware) have serious consequences.
    """
    if confidence >= 0.95:
        return "very high"
    elif confidence >= 0.80:
        return "high"
    elif confidence >= 0.65:
        return "moderate"
    elif confidence >= 0.50:
        return "low"
    else:
        return "very low"


def _risk_label(confidence: float, prediction: str) -> str:
    """Return a risk statement appropriate for a security audience."""
    if prediction.lower() == "malware":
        if confidence >= 0.95:
            return "This file poses a CRITICAL threat and should be quarantined immediately."
        elif confidence >= 0.80:
            return "This file poses a HIGH threat. Treat as malicious until proven otherwise."
        elif confidence >= 0.65:
            return "This file poses a MODERATE threat. Manual review is strongly recommended."
        else:
            return "This file poses a LOW-MODERATE threat. Flag for security analyst review."
    else:
        if confidence >= 0.80:
            return "This file appears SAFE with high confidence."
        elif confidence >= 0.65:
            return "This file appears likely safe, but monitoring is recommended."
        else:
            return "The model leaned benign, but confidence is low. Proceed with caution."


# ─────────────────────────────────────────────────────────────────────────────
# FEATURE DIRECTION
# ─────────────────────────────────────────────────────────────────────────────
def _direction_phrase(shap_value: float, prediction: str) -> str:
    """
    Generate a clear direction phrase that makes sense to non-technical users.
    """
    if prediction.lower() == "malware":
        if shap_value > 0:
            return "increased the malware score"
        else:
            return "reduced the malware score"
    else:
        if shap_value < 0:
            return "increased the benign confidence"
        else:
            return "reduced the benign confidence"


def _impact_label(abs_shap: float) -> str:
    """Classify the magnitude of a feature's SHAP contribution."""
    if abs_shap >= 1.5:
        return "dominant"
    elif abs_shap >= 0.8:
        return "strong"
    elif abs_shap >= 0.3:
        return "moderate"
    else:
        return "minor"


# ─────────────────────────────────────────────────────────────────────────────
# FEATURE SENTENCES
# ─────────────────────────────────────────────────────────────────────────────
def generate_feature_sentences(top_features: list, prediction: str = "malware") -> list:
    """
    Convert top SHAP features into readable, security-focused explanation sentences.

    Args:
        top_features: List of feature dicts (feature, value, shap_value, abs_shap)
        prediction:   "malware" or "benign"

    Returns:
        List of explanation strings, one per feature.
    """
    sentences = []

    for i, feat in enumerate(top_features, 1):
        name        = feat["feature"]
        value       = feat["value"]
        shap_val    = feat["shap_value"]
        abs_shap    = feat.get("abs_shap", abs(shap_val))

        display     = get_feature_display_name(name)
        reason      = get_feature_reason(name)
        direction   = _direction_phrase(shap_val, prediction)
        impact      = _impact_label(abs_shap)

        # Format value meaningfully
        if isinstance(value, float) and value == int(value):
            value_str = str(int(value))
        else:
            value_str = f"{value:.4f}" if abs(value) < 10 else f"{value:.2f}"

        sentence = (
            f"{i}. [{impact.upper()} IMPACT] {display} = {value_str}\n"
            f"   This feature {direction} (SHAP: {shap_val:+.4f}).\n"
            f"   {reason}"
        )
        sentences.append(sentence)

    return sentences


# ─────────────────────────────────────────────────────────────────────────────
# SUMMARY PARAGRAPH
# ─────────────────────────────────────────────────────────────────────────────
def generate_summary(prediction_label: str, confidence: float,
                     top_features: list, decision_source: str = "dynamic",
                     fused_score: float = None) -> str:
    """
    Generate a concise, human-readable summary of the detection decision.

    Args:
        prediction_label: "malware" or "benign"
        confidence:       Model confidence score
        top_features:     Top contributing features
        decision_source:  "static", "dynamic", or "static_fallback"
        fused_score:      Fused dynamic+evasion score if available

    Returns:
        A human-readable summary paragraph.
    """
    conf_label  = _confidence_label(confidence)
    risk_stmt   = _risk_label(confidence, prediction_label)
    pct         = confidence * 100

    # Source description
    if decision_source == "static":
        source_desc = "based on static analysis of the file's structure and characteristics"
    elif decision_source in ("dynamic", "dynamic_fusion"):
        source_desc = "based on behavioral analysis of the file running in a sandbox environment"
    else:
        source_desc = "based on static analysis (behavioral analysis was unavailable)"

    # Top feature display names
    names = [get_feature_display_name(f["feature"]) for f in top_features[:3]]
    if len(names) == 1:
        features_str = names[0]
    elif len(names) == 2:
        features_str = f"{names[0]} and {names[1]}"
    else:
        features_str = f"{names[0]}, {names[1]}, and {names[2]}"

    if prediction_label.lower() == "malware":
        summary = (
            f"Malwise classified this file as MALWARE with {conf_label} confidence "
            f"({pct:.1f}%), {source_desc}. "
            f"{risk_stmt} "
            f"The most influential indicators were {features_str}. "
        )
        if fused_score is not None:
            summary += (
                f"The combined behavioral and evasion risk score was "
                f"{fused_score:.1%}. "
            )
        if decision_source in ("dynamic", "dynamic_fusion"):
            summary += (
                "Note: The static pre-screen did not flag this file, demonstrating "
                "the value of behavioral sandbox analysis in detecting sophisticated threats "
                "that evade signature-based detection."
            )
    else:
        summary = (
            f"Malwise classified this file as BENIGN with {conf_label} confidence "
            f"({pct:.1f}%), {source_desc}. "
            f"{risk_stmt} "
            f"Key benign indicators include {features_str}. "
            f"These behaviors are consistent with normal application activity. "
            f"Continued monitoring is recommended as advanced malware increasingly "
            f"mimics legitimate software behavior."
        )

    return summary


# ─────────────────────────────────────────────────────────────────────────────
# FULL REPORT
# ─────────────────────────────────────────────────────────────────────────────
def generate_detailed_report(prediction_label: str, confidence: float,
                              top_features: list, decision_source: str = "dynamic",
                              fused_score: float = None) -> dict:
    """
    Generate a complete structured report.

    Returns:
        dict with keys:
          - feature_explanations: list of per-feature sentences
          - summary: concise summary paragraph
          - full_report: formatted text report
    """
    feature_sentences = generate_feature_sentences(top_features, prediction_label)
    summary = generate_summary(
        prediction_label, confidence, top_features,
        decision_source=decision_source, fused_score=fused_score
    )
    conf_label = _confidence_label(confidence)

    full_report  = "=" * 70 + "\n"
    full_report += "MALWISE THREAT ANALYSIS REPORT\n"
    full_report += "=" * 70 + "\n"
    full_report += f"Verdict    : {prediction_label.upper()}\n"
    full_report += f"Confidence : {confidence * 100:.1f}% ({conf_label})\n"
    full_report += f"Source     : {decision_source}\n"
    if fused_score is not None:
        full_report += f"Fused Score: {fused_score:.1%}\n"
    full_report += "=" * 70 + "\n\n"

    full_report += "TOP CONTRIBUTING INDICATORS\n"
    full_report += "-" * 70 + "\n"
    for sentence in feature_sentences:
        full_report += sentence + "\n\n"

    full_report += "-" * 70 + "\n"
    full_report += "SUMMARY\n"
    full_report += "-" * 70 + "\n"
    full_report += summary + "\n"
    full_report += "=" * 70 + "\n"

    return {
        "feature_explanations": feature_sentences,
        "summary":              summary,
        "full_report":          full_report,
    }


# ─────────────────────────────────────────────────────────────────────────────
# RECOMMENDATIONS
# ─────────────────────────────────────────────────────────────────────────────
def get_suggestions_based_on_prediction(prediction_label: str,
                                         confidence: float) -> list:
    """
    Generate prioritised, actionable recommendations based on verdict and confidence.
    """
    suggestions = []

    if prediction_label.lower() == "malware":
        suggestions.append(
            "[IMMEDIATE] Quarantine this file — move it to an isolated location "
            "and prevent further execution."
        )
        if confidence >= 0.95:
            suggestions.append(
                "[CRITICAL] Very high confidence detection. Do not execute under any "
                "circumstances. Treat as confirmed malware."
            )
        elif confidence >= 0.80:
            suggestions.append(
                "[HIGH] High confidence detection. Isolate the affected system and "
                "begin incident response procedures."
            )
        elif confidence >= 0.65:
            suggestions.append(
                "[MODERATE] Moderate confidence. Escalate to a security analyst for "
                "manual review before taking further action."
            )
        else:
            suggestions.append(
                "[CAUTION] Lower confidence detection. Treat with suspicion and submit "
                "for analyst review — do not run on production systems."
            )
        suggestions.append(
            "[VERIFY] Submit the file hash to VirusTotal or your threat intelligence "
            "platform for cross-validation."
        )
        suggestions.append(
            "[INVESTIGATE] Check if the file was executed previously. If so, initiate "
            "full forensic investigation of the affected system."
        )
        suggestions.append(
            "[REPORT] Log this detection for threat intelligence and update your "
            "indicators of compromise (IoC) database."
        )
    else:
        if confidence >= 0.80:
            suggestions.append(
                "[SAFE] File classified as benign with high confidence. Safe to allow."
            )
        elif confidence >= 0.65:
            suggestions.append(
                "[LIKELY SAFE] File appears benign but confidence is moderate. "
                "Allow with monitoring."
            )
        else:
            suggestions.append(
                "[UNCERTAIN] Low-confidence benign classification. Exercise caution "
                "and monitor closely if executed."
            )
        suggestions.append(
            "[MONITOR] Continue monitoring process behavior after execution for "
            "any anomalous activity."
        )
        suggestions.append(
            "[WHITELIST] If this file recurs frequently and is confirmed legitimate, "
            "consider adding it to your allowlist to reduce future scan overhead."
        )

    return suggestions