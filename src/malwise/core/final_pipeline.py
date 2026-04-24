import os
import sys
import json
import uuid
from pathlib import Path
from datetime import datetime

CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent.parent
sys.path.append(str(PROJECT_ROOT))


from malwise.models.static_model.static_predict import StaticPredictor
from malwise.dynamic_analysis.dynamic_pipeline import DynamicPipeline
from malwise.core.decision_engine import DecisionEngine
from malwise.models.static_model.static_runtime_shap import StaticRuntimeShap
from malwise.explainability.explainability_engine import ExplainabilityEngine


RESULTS_DIR = PROJECT_ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


class MalwisePipeline:
    def __init__(self):
        print("[INFO] Initializing Malwise Pipeline...")

        self.static_pipeline = StaticPredictor()
        self.decision_engine = DecisionEngine()
        self.dynamic_pipeline = DynamicPipeline()

        self.static_shap = StaticRuntimeShap()
        self.explainability_engine = ExplainabilityEngine()

    @staticmethod
    def _label_name(label: int) -> str:
        return "malware" if int(label) == 1 else "benign"

    @staticmethod
    def _get_file_metadata(file_path: str) -> dict:
        path = Path(file_path)
        return {
            "file_name": path.name,
            "file_path": str(path),
            "file_size": path.stat().st_size if path.exists() else None,
            "file_extension": path.suffix.lower() if path.suffix else "",
        }

    @staticmethod
    def _get_static_confidence_zone(static_prob: float) -> str:
        if static_prob <= 0.30:
            return "confident_benign"
        elif static_prob >= 0.70:
            return "confident_malware"
        return "uncertain"

    @staticmethod
    def _get_risk_level(prob: float) -> str:
        if prob < 0.30:
            return "LOW"
        elif prob < 0.60:
            return "MEDIUM"
        elif prob < 0.85:
            return "HIGH"
        return "CRITICAL"

    @staticmethod
    def _sanitize_for_json(obj):
        """
        Recursively convert numpy/pandas-friendly objects into JSON-safe types.
        """
        if isinstance(obj, dict):
            return {str(k): MalwisePipeline._sanitize_for_json(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [MalwisePipeline._sanitize_for_json(v) for v in obj]
        elif isinstance(obj, tuple):
            return [MalwisePipeline._sanitize_for_json(v) for v in obj]
        elif hasattr(obj, "item"):  # numpy scalar
            return obj.item()
        else:
            return obj

    def save_result_json(self, result_dict: dict) -> str:
        scan_id = result_dict["scan_id"]
        output_path = RESULTS_DIR / f"{scan_id}.json"

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(self._sanitize_for_json(result_dict), f, indent=4)

        return str(output_path)

    def generate_report(self, result_dict):
        print("\n====================================")
        print("FINAL MALWARE ANALYSIS REPORT")
        print("====================================")

        print(f"Scan ID: {result_dict['scan_id']}")
        print(f"File: {result_dict['file_metadata']['file_name']}")
        print(f"Final Verdict: {result_dict['final_decision']['prediction'].upper()}")
        print(f"Decision Source: {result_dict['final_decision']['decision_source']}")
        print(f"Risk Level: {result_dict['final_decision']['risk_level']}")
        print(f"Risk Score: {result_dict['final_decision']['risk_score']:.4f}")

        print("\n--- Static Analysis ---")
        print(f"Executed: {result_dict['static_analysis']['executed']}")
        print(f"Probability: {result_dict['static_analysis']['probability']:.4f}")
        print(f"Prediction: {result_dict['static_analysis']['prediction']}")
        print(f"Confidence Zone: {result_dict['static_analysis']['confidence_zone']}")

        print("\n--- Dynamic Analysis ---")
        print(f"Executed: {result_dict['dynamic_analysis']['executed']}")
        if result_dict["dynamic_analysis"]["executed"]:
            print(f"Task ID: {result_dict['dynamic_analysis']['task_id']}")
            print(f"Probability: {result_dict['dynamic_analysis']['probability']:.4f}")
            print(f"Prediction: {result_dict['dynamic_analysis']['prediction']}")

        print("\n--- Final Decision ---")
        print(f"Reason: {result_dict['final_decision']['reason']}")

        if result_dict["final_decision"]["decision_source"] == "static":
            top_feats = result_dict["static_analysis"]["top_features"]
            print("\nTop Static Contributing Features:")
        else:
            top_feats = result_dict["dynamic_analysis"]["top_features"]
            print("\nTop Dynamic Contributing Features:")

        for i, feat in enumerate(top_feats, start=1):
            print(
                f"{i}. {feat['feature']} "
                f"(value={feat['value']}, shap={feat['shap_value']:.4f})"
            )

        print("====================================\n")

    def analyze_file(self, file_path):
        scan_id = f"scan_{uuid.uuid4().hex[:8]}"
        started_at = datetime.now().isoformat()

        print("\n====================================")
        print("Starting Malware Analysis Pipeline")
        print("File:", file_path)
        print("Scan ID:", scan_id)
        print("====================================\n")

        file_metadata = self._get_file_metadata(file_path)

        # -------------------------------------------------
        # STEP 1 — STATIC ANALYSIS
        # -------------------------------------------------
        print("[STEP 1] Running Static Analysis...")
        static_result = self.static_pipeline.analyze_file(file_path)

        static_probability = float(static_result["probability"])
        static_prediction = int(static_result["prediction"])
        static_features_df = static_result["features"]

        static_top_features = self.static_shap.explain(static_features_df)
        static_confidence_zone = self._get_static_confidence_zone(static_probability)

        print(f"[STATIC] Probability: {static_probability:.4f}")
        print(f"[STATIC] Confidence Zone: {static_confidence_zone}")

        # -------------------------------------------------
        # STEP 2 — DECISION (STATIC FIRST)
        # -------------------------------------------------
        decision = self.decision_engine.decide(
            static_probability=static_probability,
            dynamic_probability=None,
            dynamic_available=False
        )

        # =================================================
        # CASE 1 — STATIC CONFIDENT
        # =================================================
        if decision["decision_source"] == "static":
            print("[DECISION] Static model confident. No dynamic analysis needed.")

            final_result = {
                "scan_id": scan_id,
                "timestamp": started_at,
                "file_metadata": file_metadata,

                "static_analysis": {
                    "executed": True,
                    "probability": static_probability,
                    "prediction": self._label_name(static_prediction),
                    "confidence_zone": static_confidence_zone,
                    "top_features": static_top_features,
                },

                "dynamic_analysis": {
                    "executed": False,
                    "task_id": None,
                    "probability": None,
                    "prediction": None,
                    "top_features": [],
                },

                "final_decision": {
                    "prediction": decision["final_label"],
                    "decision_source": "static",
                    "reason": decision["reason"],
                    "risk_score": static_probability,
                    "risk_level": self._get_risk_level(static_probability),
                }
            }
            explanation = self.explainability_engine.generate(
                final_result=final_result,
                static_result=static_result,
                dynamic_result=None,
                static_model=self.static_pipeline.model,
                dynamic_model=None
            )

            final_result["explainability"] = explanation

            json_path = self.save_result_json(final_result)
            final_result["result_json_path"] = json_path

            self.generate_report(final_result)
            return final_result

        # =================================================
        # CASE 2 — STATIC UNCERTAIN → RUN DYNAMIC (LOCAL CAPE)
        # =================================================
        print("[DECISION] Static uncertain. Running dynamic analysis locally...")

        dynamic_result = self.dynamic_pipeline.run(file_path)

        # Check if dynamic analysis was skipped
        if dynamic_result.get("skipped"):
            print(f"[WARN] Dynamic analysis skipped: {dynamic_result.get('skip_reason')}")
            print("[DECISION] Falling back to static analysis result...")
            
            # Use static result as final decision
            final_decision = self.decision_engine.decide(
                static_probability=static_probability,
                dynamic_probability=None,
                dynamic_available=False
            )

            final_result = {
                "scan_id": scan_id,
                "timestamp": started_at,
                "file_metadata": file_metadata,

                "static_analysis": {
                    "executed": True,
                    "probability": static_probability,
                    "prediction": self._label_name(static_prediction),
                    "confidence_zone": static_confidence_zone,
                    "top_features": static_top_features,
                },

                "dynamic_analysis": {
                    "executed": False,
                    "skipped": True,
                    "reason": dynamic_result.get("skip_reason"),
                    "probability": None,
                    "prediction": None,
                },

                "final_decision": {
                    "prediction": final_decision["final_label"],
                    "decision_source": "static",
                    "reason": f"Static analysis used (dynamic skipped: {dynamic_result.get('skip_reason')})",
                    "risk_score": static_probability,
                    "risk_level": self._get_risk_level(static_probability),
                }
            }

            explanation = self.explainability_engine.generate(
                final_result=final_result,
                static_result=static_result,
                dynamic_result=None,
                static_model=self.static_pipeline.model,
                dynamic_model=None
            )

            final_result["explainability"] = explanation

            json_path = self.save_result_json(final_result)
            final_result["result_json_path"] = json_path

            self.generate_report(final_result)
            return final_result

        # Dynamic analysis completed successfully
        dynamic_probability = float(dynamic_result["dynamic_probability"])
        dynamic_prediction = int(dynamic_result["dynamic_prediction"])
        dynamic_task_id = dynamic_result["task_id"]

        print(f"[DYNAMIC] Probability: {dynamic_probability:.4f}")

        # Final decision using dynamic
        final_decision = self.decision_engine.decide(
            static_probability=static_probability,
            dynamic_probability=dynamic_probability,
            dynamic_available=True
        )

        final_score = dynamic_probability
        final_label = final_decision["final_label"]

        final_result = {
            "scan_id": scan_id,
            "timestamp": started_at,
            "file_metadata": file_metadata,

            "static_analysis": {
                "executed": True,
                "probability": static_probability,
                "prediction": self._label_name(static_prediction),
                "confidence_zone": static_confidence_zone,
                "top_features": static_top_features,
            },

            "dynamic_analysis": {
                "executed": True,
                "task_id": dynamic_task_id,
                "probability": dynamic_probability,
                "prediction": self._label_name(dynamic_prediction),
                "analysis_path": dynamic_result.get("analysis_path"),
                "artifact_summary": dynamic_result.get("artifact_summary", {}),
                "feature_snapshot": dynamic_result.get("feature_snapshot", []),
                "top_features": dynamic_result.get("top_features", []),
            },

            "final_decision": {
                "prediction": final_label,
                "decision_source": "dynamic",
                "reason": final_decision["reason"],
                "risk_score": final_score,
                "risk_level": self._get_risk_level(final_score),
            }
        }

        explanation = self.explainability_engine.generate(
            final_result=final_result,
            static_result=static_result,
            dynamic_result=dynamic_result,
            static_model=self.static_pipeline.model,
            dynamic_model=self.dynamic_pipeline.model
        )
        final_result["explainability"] = explanation
        json_path = self.save_result_json(final_result)
        final_result["result_json_path"] = json_path

        self.generate_report(final_result)
        return final_result


if __name__ == "__main__":
    pipeline = MalwisePipeline()

    test_file = "/media/cape/windows/Users/Hp/Desktop/University/Malwise-FYP/raw/static_dataset/benign/47413_WinMerge32BitPluginProxy.exe"

    result = pipeline.analyze_file(test_file)

    print("Saved JSON result to:")
    print(result["result_json_path"])