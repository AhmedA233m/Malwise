"""
Main Explainability Engine for Malware Detection.

This is the primary interface module that orchestrates the entire explainability pipeline:
1. Accepts a trained model and one sample feature vector
2. Makes a prediction and gets confidence
3. Computes SHAP-based feature contributions
4. Maps features to security meanings
5. Generates human-readable explanations
6. Returns a structured explanation object

This module can be integrated with the detection models from Phase 1.
"""

import pandas as pd
import numpy as np

# Import all sub-modules
from shap_analyzer import create_explainer, compute_shap_values, extract_top_features
from feature_reason_mapper import get_feature_reason
from summary_generator import generate_detailed_report, get_suggestions_based_on_prediction


def explain_sample(model, sample_df, feature_names=None, top_n=5):
    """
    Main function to explain a single PE file prediction.
    
    This is the core function that should be called by the UI or external systems.
    
    Args:
        model: A trained tree-based model (RandomForest, XGBoost, etc.)
        sample_df: A pandas DataFrame containing ONE sample row with feature values
        feature_names: List of feature column names. If None, uses sample_df.columns
        top_n: Number of top features to include in explanation (default: 5)
        
    Returns:
        dict: Structured explanation object containing:
              {
                  "prediction": "malware" or "benign",
                  "confidence": float (0.0-1.0),
                  "top_features": [
                      {
                          "feature": "entropy",
                          "value": 7.5,
                          "shap_value": 0.42,
                          "reason": "High entropy may indicate..."
                      },
                      ...
                  ],
                  "feature_explanations": [
                      "1. The feature entropy (value: 7.5) contributed...",
                      ...
                  ],
                  "summary": "The model classified this file as malware...",
                  "suggestions": [
                      "⚠️ QUARANTINE: Move the file to quarantine immediately.",
                      ...
                  ],
                  "full_report": "formatted full report text"
              }
        
    Raises:
        ValueError: If input validation fails
    """
    
    # Input validation
    if not isinstance(sample_df, pd.DataFrame):
        raise ValueError("sample_df must be a pandas DataFrame")
    
    if len(sample_df) != 1:
        raise ValueError("sample_df must contain exactly one row")
    
    if feature_names is None:
        feature_names = list(sample_df.columns)
    
    if len(feature_names) != len(sample_df.columns):
        raise ValueError("feature_names length must match the number of columns in sample_df")
    
    # Step 1: Get prediction and confidence
    prediction = model.predict(sample_df)[0]
    prediction_proba = model.predict_proba(sample_df)[0]
    
    # Convert numeric prediction to label
    prediction_label = "malware" if prediction == 1 else "benign"
    
    # Get confidence (probability of the predicted class)
    confidence = prediction_proba[prediction]
    
    # Step 2: Create SHAP explainer and compute SHAP values
    explainer = create_explainer(model)
    shap_values = compute_shap_values(explainer, sample_df)
    
    # Step 3: Extract top features
    top_features = extract_top_features(sample_df, shap_values, feature_names, top_n=top_n)
    
    # Step 4: Add security reasons to each feature
    for feature in top_features:
        feature["reason"] = get_feature_reason(feature["feature"])
    
    # Step 5: Generate detailed explanations and summary
    report = generate_detailed_report(prediction_label, confidence, top_features)
    
    # Step 6: Get recommended actions
    suggestions = get_suggestions_based_on_prediction(prediction_label, confidence)
    
    # Step 7: Assemble final output
    explanation_result = {
        "prediction": prediction_label,
        "confidence": float(confidence),
        "top_features": top_features,
        "feature_explanations": report["feature_explanations"],
        "summary": report["summary"],
        "suggestions": suggestions,
        "full_report": report["full_report"]
    }
    
    return explanation_result


def explain_batch(model, samples_df, feature_names=None, top_n=5):
    """
    Explain multiple samples (batch mode).
    
    Args:
        model: A trained tree-based model
        samples_df: A pandas DataFrame with multiple samples
        feature_names: List of feature column names
        top_n: Number of top features per sample
        
    Returns:
        list: List of explanation dictionaries (one per sample)
    """
    
    if feature_names is None:
        feature_names = list(samples_df.columns)
    
    results = []
    
    for idx in range(len(samples_df)):
        sample = samples_df.iloc[[idx]]
        explanation = explain_sample(model, sample, feature_names, top_n)
        results.append(explanation)
    
    return results


def explain_sample_simple(model, sample_df, feature_names=None):
    """
    Lightweight version that returns only essential information.
    
    Useful for quick predictions without full explanation overhead.
    
    Args:
        model: A trained tree-based model
        sample_df: A single-row DataFrame
        feature_names: List of feature column names
        
    Returns:
        dict: Minimal explanation with:
              {
                  "prediction": "malware" or "benign",
                  "confidence": float,
                  "summary": "brief explanation text",
                  "suggestions": ["action1", "action2", ...]
              }
    """
    
    full_explanation = explain_sample(model, sample_df, feature_names, top_n=3)
    
    return {
        "prediction": full_explanation["prediction"],
        "confidence": full_explanation["confidence"],
        "summary": full_explanation["summary"],
        "suggestions": full_explanation["suggestions"]
    }


# Utility functions for integration

def get_explanation_as_json(explanation_dict):
    """
    Convert explanation dictionary to JSON-serializable format.
    
    Args:
        explanation_dict: Output from explain_sample()
        
    Returns:
        dict: JSON-serializable version (removes full_report if needed)
    """
    import json
    
    # Create a copy and convert numpy types to Python types
    result = {}
    for key, value in explanation_dict.items():
        if key == "full_report":
            # Skip full_report for JSON to keep size manageable
            continue
        elif isinstance(value, (np.floating, np.integer)):
            result[key] = float(value) if isinstance(value, np.floating) else int(value)
        elif isinstance(value, list):
            result[key] = [
                {k: (float(v) if isinstance(v, (np.floating, np.integer)) else v) 
                 for k, v in item.items()}
                if isinstance(item, dict) else item
                for item in value
            ]
        else:
            result[key] = value
    
    return result


def print_explanation(explanation_dict, include_full_report=True):
    """
    Pretty-print an explanation for console/log output.
    
    Args:
        explanation_dict: Output from explain_sample()
        include_full_report: Whether to include the full formatted report
    """
    
    if include_full_report:
        print(explanation_dict["full_report"])
    else:
        print(f"\nPrediction: {explanation_dict['prediction'].upper()}")
        print(f"Confidence: {explanation_dict['confidence']*100:.1f}%")
        print(f"\nSummary:\n{explanation_dict['summary']}")
        print("\nRecommended Actions:")
        for suggestion in explanation_dict["suggestions"]:
            print(f"  {suggestion}")
