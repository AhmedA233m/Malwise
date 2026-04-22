"""
Malwise-Explainability Integration Bridge.

This module bridges the Malwise detection system with the explainability engine,
enabling human-readable explanations for all predictions (static, dynamic, and final).

The bridge:
1. Takes Malwise raw outputs (predictions, features, SHAP values)
2. Feeds them into the explainability engine
3. Enriches results with security context
4. Returns unified explanations for API consumption
"""

import pandas as pd
import numpy as np
import sys
from pathlib import Path

# Add explainability modules to path
EXPLAINABILITY_PATH = Path(__file__).parent
if str(EXPLAINABILITY_PATH) not in sys.path:
    sys.path.insert(0, str(EXPLAINABILITY_PATH))

from malwise.explainability.explainability_engine import explain_sample
from malwise.explainability.feature_reason_mapper import get_feature_reason, FEATURE_REASON_MAP
from malwise.explainability.summary_generator import generate_feature_sentences, generate_summary, get_suggestions_based_on_prediction
from malwise.explainability.shap_analyzer import create_explainer, compute_shap_values, extract_top_features


class MalwiseExplainabilityBridge:
    """
    Bridge between Malwise detection and explainability engine.
    
    Usage:
        bridge = MalwiseExplainabilityBridge()
        explanation = bridge.explain_malwise_result(
            prediction="malware",
            probability=0.85,
            features_df=pre_processed_features,
            feature_names=feature_list,
            model=trained_model
        )
    """
    
    def __init__(self):
        """Initialize the bridge."""
        self.feature_reason_map = FEATURE_REASON_MAP
    
    def explain_malwise_result(
        self,
        prediction: str,
        probability: float,
        features_df: pd.DataFrame,
        feature_names: list = None,
        top_n: int = 5,
        model=None,
        analysis_type: str = "static"
    ) -> dict:
        """
        Explain a Malwise prediction with full security context.
        
        Args:
            prediction (str): "malware" or "benign"
            probability (float): Confidence (0.0-1.0)
            features_df (pd.DataFrame): Feature vector (one row)
            feature_names (list): Names of features. If None, uses features_df.columns
            top_n (int): Number of top features to explain
            model: Trained model for SHAP explainer (optional)
            analysis_type (str): "static", "dynamic", or "hybrid"
            
        Returns:
            dict: Unified explanation object with:
                - prediction, confidence
                - top_features with reasons
                - risk_assessment
                - actionable_suggestions
        """
        
        # Validate inputs
        if not isinstance(features_df, pd.DataFrame):
            raise ValueError("features_df must be a pandas DataFrame")
        
        if len(features_df) != 1:
            raise ValueError("features_df must contain exactly one row")
        
        if prediction not in ["malware", "benign"]:
            raise ValueError("prediction must be 'malware' or 'benign'")
        
        if not 0.0 <= probability <= 1.0:
            raise ValueError("probability must be between 0.0 and 1.0")
        
        if feature_names is None:
            feature_names = list(features_df.columns)
        
        # Extract top features
        if model is not None:
            try:
                top_features = extract_top_features(
                    sample_df=features_df,
                    shap_values=compute_shap_values(create_explainer(model), features_df),
                    feature_names=feature_names,
                    top_n=top_n
                )
            except Exception as e:
                print(f"[WARNING] Could not compute SHAP values: {e}")
                top_features = self._extract_top_features_fallback(
                    features_df, feature_names, top_n
                )
        else:
            top_features = self._extract_top_features_fallback(
                features_df, feature_names, top_n
            )
        
        # Enrich features with security context
        enriched_features = self._enrich_features(top_features)
        
        # Generate explanations
        feature_explanations = self._generate_feature_explanations(enriched_features)
        summary = self._generate_summary(prediction, probability, enriched_features)
        suggestions = self._generate_suggestions(prediction, probability, enriched_features, analysis_type)
        risk_assessment = self._assess_risk(prediction, probability, enriched_features)
        
        return {
            "prediction": prediction,
            "confidence": probability,
            "analysis_type": analysis_type,
            "risk_assessment": risk_assessment,
            "top_features": enriched_features,
            "feature_explanations": feature_explanations,
            "summary": summary,
            "suggestions": suggestions,
            "recommendation": self._get_recommendation(prediction, probability, enriched_features),
        }
    
    def _extract_top_features_fallback(self, features_df, feature_names, top_n):
        """Fallback when SHAP values aren't available."""
        feature_dict = features_df.iloc[0].to_dict()
        
        # Sort by absolute values
        sorted_features = sorted(
            [(name, feature_dict.get(name, 0)) for name in feature_names],
            key=lambda x: abs(x[1]),
            reverse=True
        )
        
        return [
            {
                "feature": name,
                "value": value,
                "shap_value": 0.0,  # Not available
                "abs_shap": abs(value)
            }
            for name, value in sorted_features[:top_n]
        ]
    
    def _enrich_features(self, top_features):
        """Add security context to each feature."""
        enriched = []
        
        for feature_data in top_features:
            feature_name = feature_data["feature"]
            
            enriched_feature = {
                **feature_data,
                "reason": get_feature_reason(feature_name),
                "is_suspicious": self._is_feature_suspicious(feature_name, feature_data.get("value", 0)),
            }
            
            enriched.append(enriched_feature)
        
        return enriched
    
    def _is_feature_suspicious(self, feature_name, value):
        """Determine if a feature value is suspicious."""
        suspicious_features = {
            "suspicious_api_count", "suspicious_imports", "suspicious_strings_count",
            "rwx_sections", "writable_sections", "entropy", "entry_point_anomaly",
            "imports_createprocess", "imports_writeprocessmemory", "imports_virtualalloc",
            "powershell_indicators", "cmd_indicators"
        }
        
        return feature_name in suspicious_features
    
    def _generate_feature_explanations(self, enriched_features):
        """Generate human-readable sentences for each feature."""
        sentences = []
        
        for i, feature_data in enumerate(enriched_features, 1):
            feature_name = feature_data["feature"]
            feature_value = feature_data["value"]
            reason = feature_data["reason"]
            
            sentence = (
                f"{i}. **{feature_name}** (value: {feature_value:.4f}): {reason}"
            )
            
            sentences.append(sentence)
        
        return sentences
    
    def _generate_summary(self, prediction, probability, enriched_features):
        """Generate overall summary."""
        confidence_desc = self._describe_confidence(probability)
        suspicious_count = sum(1 for f in enriched_features if f.get("is_suspicious", False))
        
        prediction_upper = prediction.upper()
        
        if prediction == "malware":
            summary = (
                f"This file is classified as {prediction_upper} with {confidence_desc} confidence "
                f"({probability:.1%}). "
                f"The model identified {len(enriched_features)} high-impact features, "
                f"with {suspicious_count} showing strong malicious indicators. "
                f"The combination of these factors suggests the file exhibits malware characteristics."
            )
        else:
            summary = (
                f"This file is classified as {prediction_upper} with {confidence_desc} confidence "
                f"({probability:.1%}). "
                f"The model identified {len(enriched_features)} high-impact features, "
                f"with only {suspicious_count} showing potential concerns. "
                f"Overall, the file exhibits benign characteristics with low risk of malicious intent."
            )
        
        return summary
    
    def _generate_suggestions(self, prediction, probability, enriched_features, analysis_type):
        """Generate actionable suggestions."""
        suggestions = []
        
        if prediction == "malware":
            if probability >= 0.9:
                suggestions.append("🚨 CRITICAL: Immediately quarantine and isolate this file.")
                suggestions.append("🚨 CRITICAL: Do not execute or open this file under any circumstances.")
            elif probability >= 0.7:
                suggestions.append("⚠️ HIGH RISK: Strongly recommended to quarantine this file.")
                suggestions.append("⚠️ HIGH RISK: Review with security team before taking any action.")
            else:
                suggestions.append("⚠️ MEDIUM RISK: Monitor this file closely. Manual review recommended.")
                suggestions.append("⚠️ MEDIUM RISK: Consider running additional dynamic analysis.")
            
            # Feature-based suggestions
            for feature in enriched_features[:2]:
                if "suspicious_api" in feature["feature"].lower():
                    suggestions.append("🔍 This file attempts to use suspicious system APIs commonly associated with malware.")
                elif "entropy" in feature["feature"].lower():
                    suggestions.append("🔍 The high entropy suggests the file may be packed or obfuscated.")
                elif "section" in feature["feature"].lower():
                    suggestions.append("🔍 Unusual PE section structure detected; typical of packed malware.")
        
        else:  # benign
            if probability >= 0.9:
                suggestions.append("✅ LOW RISK: File appears to be safe. Can be executed with confidence.")
            elif probability >= 0.7:
                suggestions.append("✅ LIKELY BENIGN: File exhibits mostly benign characteristics.")
                suggestions.append("✅ LIKELY BENIGN: Standard security practices still recommended.")
            else:
                suggestions.append("⚠️ UNCERTAIN: File is borderline. Additional analysis recommended.")
        
        return suggestions
    
    def _assess_risk(self, prediction, probability, enriched_features):
        """Assess risk level based on multiple factors."""
        if prediction == "malware":
            if probability >= 0.85:
                risk_level = "CRITICAL"
                risk_score = probability
            elif probability >= 0.70:
                risk_level = "HIGH"
                risk_score = probability
            else:
                risk_level = "MEDIUM"
                risk_score = probability
        else:
            if probability <= 0.15:
                risk_level = "MINIMAL"
            elif probability <= 0.30:
                risk_level = "LOW"
            else:
                risk_level = "MEDIUM"
            risk_score = probability
        
        suspicious_indicators = sum(1 for f in enriched_features if f.get("is_suspicious"))
        
        return {
            "level": risk_level,
            "score": risk_score,
            "suspicious_indicators": suspicious_indicators,
            "total_factors": len(enriched_features),
        }
    
    def _get_recommendation(self, prediction, probability, enriched_features):
        """Get final recommendation."""
        if prediction == "malware":
            if probability >= 0.85:
                return "BLOCK_EXECUTE"
            elif probability >= 0.70:
                return "QUARANTINE"
            else:
                return "MONITOR"
        else:
            if probability <= 0.20:
                return "ALLOW"
            elif probability <= 0.40:
                return "ALLOW_WITH_MONITORING"
            else:
                return "MONITOR"
    
    def _describe_confidence(self, probability):
        """Describe confidence level in words."""
        if probability >= 0.95:
            return "extremely high"
        elif probability >= 0.75:
            return "high"
        elif probability >= 0.60:
            return "moderate"
        elif probability >= 0.40:
            return "low"
        else:
            return "very low"
    
    def explain_final_decision(
        self,
        final_prediction: str,
        static_explanation: dict = None,
        dynamic_explanation: dict = None,
        decision_source: str = "static"
    ) -> dict:
        """
        Create final explanation combining static and/or dynamic analyses.
        
        Args:
            final_prediction (str): "malware" or "benign"
            static_explanation (dict): Output from explain_malwise_result (static)
            dynamic_explanation (dict): Output from explain_malwise_result (dynamic)
            decision_source (str): "static", "dynamic", or "hybrid"
            
        Returns:
            dict: Combined final explanation
        """
        
        if decision_source == "static":
            explanation = static_explanation or {}
        elif decision_source == "dynamic":
            explanation = dynamic_explanation or {}
        else:  # hybrid
            explanation = self._merge_explanations(static_explanation, dynamic_explanation)
        
        explanation["decision_source"] = decision_source
        explanation["final_prediction"] = final_prediction
        
        return explanation
    
    def _merge_explanations(self, static_exp, dynamic_exp):
        """Merge static and dynamic explanations."""
        merged = {}
        
        if static_exp and dynamic_exp:
            # Average confidence
            avg_confidence = (static_exp.get("confidence", 0.5) + dynamic_exp.get("confidence", 0.5)) / 2
            merged["confidence"] = avg_confidence
            
            # Combine top features
            static_features = static_exp.get("top_features", [])
            dynamic_features = dynamic_exp.get("top_features", [])
            
            # Deduplicate by feature name and average weights
            feature_dict = {}
            for feat in static_features + dynamic_features:
                fname = feat["feature"]
                if fname not in feature_dict:
                    feature_dict[fname] = feat
                else:
                    # Average values
                    feature_dict[fname]["value"] = (
                        feature_dict[fname].get("value", 0) + feat.get("value", 0)
                    ) / 2
            
            merged["top_features"] = list(feature_dict.values())
            
            # Merge summaries
            static_summary = static_exp.get("summary", "")
            dynamic_summary = dynamic_exp.get("summary", "")
            merged["summary"] = f"[Static] {static_summary}\n\n[Dynamic] {dynamic_summary}"
            
            # Merge suggestions
            merged["suggestions"] = list(set(
                static_exp.get("suggestions", []) + dynamic_exp.get("suggestions", [])
            ))
        
        elif static_exp:
            merged = static_exp
        elif dynamic_exp:
            merged = dynamic_exp
        
        return merged


# Convenience function for direct use
def explain_malwise_prediction(
    prediction: str,
    probability: float,
    features_df: pd.DataFrame,
    feature_names: list = None,
    top_n: int = 5,
    model=None,
    analysis_type: str = "static"
) -> dict:
    """
    Standalone function to explain a Malwise prediction.
    
    Usage:
        explanation = explain_malwise_prediction(
            prediction="malware",
            probability=0.85,
            features_df=features_df,
            model=trained_model
        )
    """
    bridge = MalwiseExplainabilityBridge()
    return bridge.explain_malwise_result(
        prediction=prediction,
        probability=probability,
        features_df=features_df,
        feature_names=feature_names,
        top_n=top_n,
        model=model,
        analysis_type=analysis_type
    )
