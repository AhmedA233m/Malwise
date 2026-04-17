"""
Enhanced Malwise Pipeline with Built-in Explainability.

This module wraps the original Malwise pipeline and automatically adds
explainability at every step.

Usage:
    pipeline = ExplainableMalwisePipeline()
    result = pipeline.analyze_file_with_explanations(file_path)
"""

import os
import sys
import json
from pathlib import Path
from typing import Optional, Dict, Any

# Setup paths
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent
MALWISE_ROOT = PROJECT_ROOT / "Malwise-main" / "Malwise-main"

sys.path.insert(0, str(MALWISE_ROOT))
sys.path.insert(0, str(PROJECT_ROOT))

# Import Malwise components
from models.static_model.static_predict import StaticPredictor
from core.decision_engine import DecisionEngine
from dynamic_analysis.dynamic_pipeline import DynamicPipeline
from models.static_model.static_runtime_shap import StaticRuntimeShap

# Import explainability bridge
from malwise_explainability_bridge import MalwiseExplainabilityBridge


class ExplainableMalwisePipeline:
    """
    Enhanced Malwise Pipeline with integrated explainability.
    
    This pipeline:
    1. Runs Malwise's detection (static + dynamic as needed)
    2. Automatically generates explanations for each prediction
    3. Returns unified, human-readable results
    """
    
    def __init__(self):
        """Initialize pipeline components."""
        print("[INIT] Initializing ExplainableMalwisePipeline...")
        
        # Malwise components
        self.static_pipeline = StaticPredictor()
        self.decision_engine = DecisionEngine()
        self.dynamic_pipeline = DynamicPipeline()
        self.static_shap = StaticRuntimeShap()
        
        # Explainability bridge
        self.explainability_bridge = MalwiseExplainabilityBridge()
        
        print("[INIT] Pipeline ready!")
    
    @staticmethod
    def _label_name(label: int) -> str:
        """Convert label to name."""
        return "malware" if int(label) == 1 else "benign"
    
    def _get_file_metadata(self, file_path: str) -> dict:
        """Extract file metadata."""
        path = Path(file_path)
        return {
            "file_name": path.name,
            "file_path": str(path),
            "file_size": path.stat().st_size if path.exists() else None,
            "file_extension": path.suffix.lower() if path.suffix else "",
        }
    
    def _get_static_confidence_zone(self, static_prob: float) -> str:
        """Determine static confidence zone."""
        if static_prob <= 0.30:
            return "confident_benign"
        elif static_prob >= 0.70:
            return "confident_malware"
        return "uncertain"
    
    def _get_risk_level(self, prob: float) -> str:
        """Determine risk level."""
        if prob < 0.30:
            return "LOW"
        elif prob < 0.60:
            return "MEDIUM"
        elif prob < 0.85:
            return "HIGH"
        return "CRITICAL"
    
    def analyze_file_with_explanations(self, file_path: str) -> dict:
        """
        Analyze file and generate complete explanation.
        
        Args:
            file_path (str): Path to PE file to analyze
            
        Returns:
            dict: Analysis result with integrated explanations
        """
        
        print(f"\n{'='*60}")
        print(f"MALWISE EXPLAINABLE ANALYSIS: {Path(file_path).name}")
        print(f"{'='*60}\n")
        
        file_metadata = self._get_file_metadata(file_path)
        
        # =====================================================================
        # STEP 1: STATIC ANALYSIS WITH EXPLANATION
        # =====================================================================
        print("[STEP 1] Running Static Analysis with Explainability...")
        
        static_result = self.static_pipeline.analyze_file(file_path)
        static_probability = float(static_result["probability"])
        static_prediction = int(static_result["prediction"])
        static_features_df = static_result["features"]
        static_label = self._label_name(static_prediction)
        
        # Get static SHAP explanations
        static_top_features = self.static_shap.explain(static_features_df)
        
        # Generate explainability for static analysis
        try:
            static_explanation = self.explainability_bridge.explain_malwise_result(
                prediction=static_label,
                probability=static_probability,
                features_df=static_features_df,
                model=self.static_pipeline.model if hasattr(self.static_pipeline, 'model') else None,
                analysis_type="static"
            )
            print(f"[STATIC] Generated explanation (confidence: {static_probability:.1%})")
        except Exception as e:
            print(f"[WARNING] Could not generate static explanation: {e}")
            static_explanation = {
                "prediction": static_label,
                "confidence": static_probability,
                "analysis_type": "static",
                "error": str(e)
            }
        
        static_confidence_zone = self._get_static_confidence_zone(static_probability)
        
        # =====================================================================
        # STEP 2: DECISION ENGINE
        # =====================================================================
        print("[STEP 2] Decision Engine (Confidence Check)...")
        
        decision = self.decision_engine.decide(
            static_probability=static_probability,
            dynamic_probability=None,
            dynamic_available=False
        )
        
        # =====================================================================
        # CASE 1: STATIC CONFIDENT → NO DYNAMIC NEEDED
        # =====================================================================
        if decision["decision_source"] == "static":
            print("[DECISION] Static model is confident. Skipping dynamic analysis.\n")
            
            final_result = {
                "scan_metadata": {
                    "file_metadata": file_metadata,
                    "analysis_source": "static_only",
                    "confidence_zone": static_confidence_zone,
                },
                
                "detection_result": {
                    "final_prediction": static_label,
                    "final_confidence": static_probability,
                    "decision_source": "static",
                    "risk_level": self._get_risk_level(static_probability),
                },
                
                "static_analysis": {
                    "prediction": static_label,
                    "confidence": static_probability,
                    "top_features": static_top_features,
                    "explanation": static_explanation,
                },
                
                "dynamic_analysis": {
                    "executed": False,
                    "reason": "Not needed - static analysis confident"
                },
                
                "unified_explanation": {
                    "prediction": static_label,
                    "confidence": static_probability,
                    "summary": static_explanation.get("summary", ""),
                    "top_factors": static_explanation.get("top_features", []),
                    "risk_assessment": static_explanation.get("risk_assessment", {}),
                    "recommendations": static_explanation.get("suggestions", []),
                    "recommendation_action": static_explanation.get("recommendation", "MONITOR"),
                }
            }
            
            self._print_report(final_result)
            return final_result
        
        # =====================================================================
        # CASE 2: STATIC UNCERTAIN → RUN DYNAMIC ANALYSIS
        # =====================================================================
        print("[DECISION] Static model uncertain. Running Dynamic Analysis...\n")
        print("[STEP 3] Running Dynamic Analysis with Explainability...")
        
        try:
            # Run dynamic analysis
            dynamic_server_result = self._run_dynamic_analysis_safe(file_path)
            
            if dynamic_server_result:
                dynamic_probability = float(
                    dynamic_server_result.get("dynamic_analysis", {}).get("probability", 0.5)
                )
                dynamic_label = (
                    dynamic_server_result.get("dynamic_analysis", {}).get("prediction", "benign")
                )
                dynamic_task_id = dynamic_server_result.get("task_id", None)
                dynamic_top_features = dynamic_server_result.get("dynamic_analysis", {}).get("top_features", [])
                
                # Generate explainability for dynamic analysis
                try:
                    dynamic_explanation = self.explainability_bridge.explain_malwise_result(
                        prediction=dynamic_label,
                        probability=dynamic_probability,
                        features_df=static_features_df,  # Using static features as proxy
                        analysis_type="dynamic"
                    )
                    print(f"[DYNAMIC] Generated explanation (confidence: {dynamic_probability:.1%})")
                except Exception as e:
                    print(f"[WARNING] Could not generate dynamic explanation: {e}")
                    dynamic_explanation = {
                        "prediction": dynamic_label,
                        "confidence": dynamic_probability,
                        "analysis_type": "dynamic",
                        "error": str(e)
                    }
                
                dynamic_available = True
            else:
                dynamic_probability = None
                dynamic_label = None
                dynamic_task_id = None
                dynamic_top_features = []
                dynamic_explanation = None
                dynamic_available = False
        
        except Exception as e:
            print(f"[ERROR] Dynamic analysis failed: {e}")
            dynamic_probability = None
            dynamic_label = None
            dynamic_task_id = None
            dynamic_top_features = []
            dynamic_explanation = None
            dynamic_available = False
        
        # =====================================================================
        # STEP 3: FINAL DECISION (WITH BOTH ANALYSES)
        # =====================================================================
        print("[STEP 4] Final Decision...")
        
        final_decision = self.decision_engine.decide(
            static_probability=static_probability,
            dynamic_probability=dynamic_probability if dynamic_available else None,
            dynamic_available=dynamic_available
        )
        
        final_prediction = final_decision["final_label"]
        final_confidence = (
            dynamic_probability if dynamic_available and final_decision["decision_source"] == "dynamic"
            else static_probability
        )
        
        # =====================================================================
        # COMPILE FINAL RESULT
        # =====================================================================
        final_result = {
            "scan_metadata": {
                "file_metadata": file_metadata,
                "analysis_source": "static_and_dynamic" if dynamic_available else "static_only",
                "confidence_zone": static_confidence_zone,
            },
            
            "detection_result": {
                "final_prediction": final_prediction,
                "final_confidence": final_confidence,
                "decision_source": final_decision["decision_source"],
                "risk_level": self._get_risk_level(final_confidence),
            },
            
            "static_analysis": {
                "prediction": static_label,
                "confidence": static_probability,
                "top_features": static_top_features,
                "explanation": static_explanation,
            },
            
            "dynamic_analysis": {
                "executed": dynamic_available,
                "task_id": dynamic_task_id,
                "prediction": dynamic_label if dynamic_available else None,
                "confidence": dynamic_probability if dynamic_available else None,
                "top_features": dynamic_top_features if dynamic_available else [],
                "explanation": dynamic_explanation if dynamic_available else None,
            },
            
            "unified_explanation": self._create_unified_explanation(
                final_prediction,
                final_confidence,
                static_explanation,
                dynamic_explanation if dynamic_available else None,
                final_decision.get("decision_source", "static")
            ),
        }
        
        self._print_report(final_result)
        return final_result
    
    def _run_dynamic_analysis_safe(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Safely run dynamic analysis with error handling."""
        try:
            from client.dynamic_client import run_dynamic_analysis
            return run_dynamic_analysis(file_path)
        except Exception as e:
            print(f"[WARNING] Dynamic analysis unavailable: {e}")
            return None
    
    def _create_unified_explanation(
        self,
        final_prediction: str,
        final_confidence: float,
        static_exp: dict,
        dynamic_exp: Optional[dict],
        decision_source: str
    ) -> dict:
        """Create unified explanation combining all analyses."""
        
        return self.explainability_bridge.explain_final_decision(
            final_prediction=final_prediction,
            static_explanation=static_exp,
            dynamic_explanation=dynamic_exp,
            decision_source=decision_source
        )
    
    def _print_report(self, result: dict):
        """Print human-readable report."""
        print(f"\n{'='*60}")
        print("MALWISE EXPLAINABLE ANALYSIS REPORT")
        print(f"{'='*60}\n")
        
        # File info
        fm = result["scan_metadata"]["file_metadata"]
        print(f"File: {fm['file_name']}")
        print(f"Size: {fm['file_size']} bytes")
        print(f"Path: {fm['file_path']}\n")
        
        # Detection result
        dr = result["detection_result"]
        print(f"FINAL VERDICT: {dr['final_prediction'].upper()}")
        print(f"Confidence: {dr['final_confidence']:.1%}")
        print(f"Risk Level: {dr['risk_level']}")
        print(f"Decision Source: {dr['decision_source']}\n")
        
        # Unified explanation
        ue = result["unified_explanation"]
        if "summary" in ue:
            print("EXPLANATION:")
            print(ue["summary"] + "\n")
        
        if "recommendations" in ue:
            print("RECOMMENDATIONS:")
            for rec in ue["recommendations"]:
                print(f"  {rec}")
            print()
        
        print(f"{'='*60}\n")


# Standalone usage function
def analyze_file_with_explanations(file_path: str) -> dict:
    """
    Standalone function to analyze a file with full explanations.
    
    Usage:
        result = analyze_file_with_explanations("path/to/file.exe")
    """
    pipeline = ExplainableMalwisePipeline()
    return pipeline.analyze_file_with_explanations(file_path)
