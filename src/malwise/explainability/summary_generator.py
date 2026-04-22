"""
Summary Generation Module for Explainability Output.

This module converts technical feature contributions into human-readable
explanations and final summary paragraphs.
"""

from malwise.explainability.feature_reason_mapper import get_feature_reason


def generate_feature_sentences(top_features):
    """
    Convert top contributing features into readable explanation sentences.
    
    Args:
        top_features (list): List of feature dictionaries from shap_analyzer.
                             Each dict has keys: feature, value, shap_value, abs_shap
        
    Returns:
        list: List of explanation sentences, one per feature
        
    Example output:
        [
            "The feature entropy (value: 7.5) had a high contribution toward the malware prediction. 
             High entropy may indicate that the file is packed or obfuscated, which is common in malware to evade detection.",
            ...
        ]
    """
    sentences = []
    
    for i, feature_data in enumerate(top_features, 1):
        feature_name = feature_data["feature"]
        feature_value = feature_data["value"]
        shap_value = feature_data["shap_value"]
        
        # Get the security explanation for this feature
        reason = get_feature_reason(feature_name)
        
        # Create a descriptive sentence
        direction = "towards malware" if shap_value > 0 else "towards benign"

        sentence = (
            f"{i}. The feature '{feature_name}' (value: {feature_value:.2f}) contributed "
            f"{direction} with SHAP value {shap_value:.4f}. {reason}"
        )
        
        sentences.append(sentence)
    
    return sentences


def generate_summary(prediction_label, confidence, top_features):
    """
    Generate a final summary paragraph explaining the prediction.
    
    Args:
        prediction_label (str): "malware" or "benign"
        confidence (float): Confidence score (0.0 to 1.0)
        top_features (list): List of top feature dictionaries
        
    Returns:
        str: A human-readable summary paragraph
        
    Example output:
        "The model classified this file as malware with high confidence (97%). 
         The main reasons include high entropy, suspicious API imports, and writable-executable sections, 
         all of which are common indicators of malicious PE files."
    """
    
    # Confidence level description
    if confidence >= 0.9:
        confidence_desc = "very high"
    elif confidence >= 0.75:
        confidence_desc = "high"
    elif confidence >= 0.6:
        confidence_desc = "moderate"
    elif confidence >= 0.4:
        confidence_desc = "low"
    else:
        confidence_desc = "very low"
    
    # Extract feature names for summary
    feature_names = [f["feature"] for f in top_features]
    
    # Format feature list with commas
    if len(feature_names) == 1:
        features_str = feature_names[0]
    elif len(feature_names) == 2:
        features_str = f"{feature_names[0]} and {feature_names[1]}"
    else:
        features_str = ", ".join(feature_names[:-1]) + f", and {feature_names[-1]}"
    
    # Create the appropriate summary based on prediction
    if prediction_label.lower() == "malware":
        summary = (
            f"The model classified this file as MALWARE with {confidence_desc} confidence ({confidence*100:.1f}%). "
            f"The main reasons include {features_str}, all of which are common indicators of malicious PE files "
            f"and suggest capabilities for obfuscation, code injection, persistence, or suspicious behavior."
        )
    else:  # benign
        summary = (
            f"The model classified this file as BENIGN with {confidence_desc} confidence ({confidence*100:.1f}%). "
            f"Key indicators include {features_str}, which contributed towards benign classification. "
            f"These behaviors are consistent with normal application activity. "
            f"However, continued monitoring is recommended as malware increasingly mimics benign behavior."
        )
    
    return summary


def generate_detailed_report(prediction_label, confidence, top_features):
    """
    Generate a detailed report with individual feature explanations + final summary.
    
    Args:
        prediction_label (str): "malware" or "benign"
        confidence (float): Confidence score
        top_features (list): List of top feature dictionaries
        
    Returns:
        dict: Dictionary containing:
              - "feature_explanations": list of detailed sentences
              - "summary": final summary paragraph
              - "full_report": combined formatted report
    """
    
    feature_sentences = generate_feature_sentences(top_features)
    summary = generate_summary(prediction_label, confidence, top_features)
    
    # Create a formatted report
    full_report = "=" * 70 + "\n"
    full_report += f"MALWARE DETECTION ANALYSIS REPORT\n"
    full_report += f"Prediction: {prediction_label.upper()}\n"
    full_report += f"Confidence: {confidence*100:.1f}%\n"
    full_report += "=" * 70 + "\n\n"
    
    full_report += "TOP CONTRIBUTING FEATURES:\n"
    full_report += "-" * 70 + "\n"
    for sentence in feature_sentences:
        full_report += sentence + "\n\n"
    
    full_report += "-" * 70 + "\n"
    full_report += "SUMMARY:\n"
    full_report += summary + "\n"
    full_report += "=" * 70 + "\n"
    
    return {
        "feature_explanations": feature_sentences,
        "summary": summary,
        "full_report": full_report
    }


def get_suggestions_based_on_prediction(prediction_label, confidence):
    """
    Generate recommended actions based on the detection result.
    
    Args:
        prediction_label (str): "malware" or "benign"
        confidence (float): Confidence score
        
    Returns:
        list: List of recommended actions
    """
    
    suggestions = []
    
    if prediction_label.lower() == "malware":
        suggestions.append("[!] QUARANTINE: Move the file to quarantine immediately.")
        
        if confidence >= 0.9:
            suggestions.append("[CRITICAL] HIGH CONFIDENCE: This is very likely malware. Take immediate action.")
        elif confidence >= 0.75:
            suggestions.append("[WARNING] MODERATE-HIGH CONFIDENCE: Treat as malware and isolate.")
        else:
            suggestions.append("[CAUTION] LOWER CONFIDENCE: Flag for manual review by security analyst.")
            
        suggestions.append("[*] SUBMIT: Consider submitting to VirusTotal or similar service for confirmation.")
        suggestions.append("[+] ANALYZE: Perform deeper dynamic analysis in a sandbox environment.")
        suggestions.append("[#] REPORT: Log the incident for threat intelligence tracking.")
        
    else:  # benign
        suggestions.append("[OK] ALLOW: File appears to be legitimate.")
        
        if confidence >= 0.9:
            suggestions.append("[+] HIGH CONFIDENCE: Safe to execute.")
        elif confidence >= 0.75:
            suggestions.append("[+] MODERATE-HIGH CONFIDENCE: Likely safe, but monitor for anomalies.")
        else:
            suggestions.append("[!] LOWER CONFIDENCE: Allow execution but monitor system behavior closely.")
            
        suggestions.append("[*] MONITOR: Continue monitoring the process for unusual behavior.")
        suggestions.append("[=] WHITELIST: Consider adding to trusted software list if recurring.")
    
    return suggestions
