"""
final_pipeline.py  —  Malwise Master Orchestration Pipeline
============================================================
Coordinates the full scan workflow:

  1. Static analysis   → static_probability + SHAP features
  2. Dynamic analysis  → dynamic_probability + SHAP features + evasion signals
                         (skipped gracefully if CAPE unavailable)
  3. Fusion decision   → weighted average (0.4 static + 0.6 dynamic)
  4. Result assembly   → structured dict consumed by api_server.py

Architecture notes
------------------
  - Dynamic pipeline is now a function (run_dynamic_pipeline), not a class.
  - Evasion classifier is dropped. Evasion signals come directly from
    cape_feature_extractor and are included in the dynamic model.
  - Decision engine uses simple weighted average via fuse() or DecisionEngine.
  - All paths are relative to PROJECT_ROOT, resolved from this file's location.

Result dict structure (consumed by api_server.py)
--------------------------------------------------
  {
    scan_id, timestamp, file_metadata,
    static_analysis:  { executed, probability, prediction, top_features },
    dynamic_analysis: { executed, probability, prediction, top_features,
                        evasion_signals, mode, skip_reason? },
    final_decision:   { prediction, confidence, fusion_score,
                        static_probability, dynamic_probability,
                        decision_source, risk_level, reason },
    explainability:   { summary, top_features, confidence, suggestions },
    result_json_path
  }
"""

import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from malwise.models.static_model.static_predict import StaticPredictor
from malwise.models.static_model.static_runtime_shap import StaticRuntimeShap
from malwise.dynamic_analysis.dynamic_pipeline import run_dynamic_pipeline
from malwise.core.decision_engine import DecisionEngine, get_risk_level
from malwise.explainability.explainability_engine import ExplainabilityEngine

RESULTS_DIR = PROJECT_ROOT / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


# =============================================================================
# HELPERS
# =============================================================================

def _label_name(prob: float, threshold: float = 0.50) -> str:
    return "malware" if prob >= threshold else "benign"


def _get_file_metadata(file_path: str) -> dict:
    path = Path(file_path)
    return {
        "file_name":      path.name,
        "file_path":      str(path),
        "file_size":      path.stat().st_size if path.exists() else None,
        "file_extension": path.suffix.lower(),
    }


def _sanitize_for_json(obj):
    """Recursively convert numpy scalars and other non-JSON types."""
    if isinstance(obj, dict):
        return {str(k): _sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_json(v) for v in obj]
    if hasattr(obj, "item"):   # numpy scalar
        return obj.item()
    return obj


def _build_explainability(
    static_top_features: list,
    dynamic_result: Optional[dict],
    verdict: str,
    confidence: float,
) -> dict:
    """
    Build the explainability block from static and dynamic SHAP features.
    Used by api_server.py to populate the unified_explanation field.
    """
    dynamic_features  = []
    evasion_signals   = {}

    if dynamic_result and not dynamic_result.get("skipped"):
        dynamic_features = dynamic_result.get("top_features", [])
        evasion_signals  = dynamic_result.get("evasion_signals", {})

    # Combine top features — dynamic first (higher weight), then static
    all_features = dynamic_features + static_top_features

    # Build human-readable summary
    if verdict == "malware":
        if confidence >= 0.90:
            summary = (f"HIGH CONFIDENCE malware detection (confidence {confidence:.1%}). "
                       f"Both static PE analysis and dynamic sandbox behavior "
                       f"indicate malicious activity.")
        else:
            summary = (f"Malware detected with {confidence:.1%} confidence. "
                       f"Behavioral analysis confirmed suspicious activity.")
    else:
        summary = (f"File assessed as benign with {confidence:.1%} confidence. "
                   f"No significant malicious indicators found.")

    suggestions = []
    if verdict == "malware":
        suggestions = [
            "Quarantine the file immediately and prevent execution.",
            "Check for lateral movement if the file was already run.",
            "Report hash to threat intelligence platform.",
        ]
        if evasion_signals.get("evade_score", 0) >= 4:
            suggestions.append(
                "High evasion score — file actively tries to avoid detection. "
                "Treat as sophisticated threat."
            )
    else:
        suggestions = ["No immediate action required."]

    return {
        "summary":        summary,
        "confidence":     confidence,
        "top_features":   all_features,
        "evasion_signals": evasion_signals,
        "suggestions":    suggestions,
        "verdict":        verdict,
    }


# =============================================================================
# MAIN PIPELINE CLASS
# =============================================================================

class MalwisePipeline:
    """
    Master orchestrator for Malwise scans.

    Instantiate once at server startup; call analyze_file() per scan.
    Heavy models (static predictor, SHAP explainer) are loaded once
    in __init__ and reused for every call.
    """

    def __init__(self):
        print("[INIT] Loading Malwise Pipeline...")

        self.static_predictor = StaticPredictor()
        self.static_shap      = StaticRuntimeShap()
        self.decision_engine  = DecisionEngine()
        self.explainability   = ExplainabilityEngine()

        # dynamic_pipeline is a module-level function — no class to instantiate.
        # Model is loaded fresh per call (fast — pickle load <100ms).
        # If this becomes a bottleneck, wrap in a singleton like StaticPredictor.

        print("[INIT] Malwise Pipeline ready.")

    # ── Utilities ──────────────────────────────────────────────────────────────

    def save_result_json(self, result: dict) -> str:
        scan_id     = result["scan_id"]
        output_path = RESULTS_DIR / f"scan_{scan_id}.json"
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(_sanitize_for_json(result), f, indent=2)
        return str(output_path)

    def _print_report(self, result: dict):
        fd = result["final_decision"]
        sa = result["static_analysis"]
        da = result["dynamic_analysis"]

        print("\n" + "=" * 55)
        print("  MALWISE SCAN RESULT")
        print("=" * 55)
        print(f"  Scan ID     : {result['scan_id']}")
        print(f"  File        : {result['file_metadata']['file_name']}")
        print(f"  Verdict     : {fd['prediction'].upper()}")
        print(f"  Confidence  : {fd['confidence']:.4f}")
        print(f"  Risk level  : {fd['risk_level']}")
        print(f"  Mode        : {fd['decision_source']}")

        print(f"\n  Static  prob: {sa['probability']:.4f}  "
              f"({sa['prediction']})")

        if da["executed"]:
            print(f"  Dynamic prob: {da['probability']:.4f}  "
                  f"({da['prediction']})")
            if fd.get("fusion_score") is not None:
                print(f"  Fusion score: {fd['fusion_score']:.4f}")

            # Print active evasion signals
            evasion = da.get("evasion_signals", {})
            active  = {k: v for k, v in evasion.items()
                       if v and v != 0 and k != "evade_score"}
            if active:
                print(f"\n  Active evasion signals:")
                for name, val in list(active.items())[:6]:
                    print(f"    {name:<35} {val}")
        else:
            skip = da.get("skip_reason", "CAPE unavailable")
            print(f"  Dynamic     : skipped ({skip})")

        print(f"\n  Top features:")
        exp = result.get("explainability", {})
        for feat in exp.get("top_features", [])[:5]:
            impact = feat.get("impact", feat.get("shap_value", 0))
            print(f"    [{impact:+.3f}] {feat.get('feature', ''):<30} "
                  f"{feat.get('reason', '')}")

        print("=" * 55 + "\n")

    # ── Main entry point ───────────────────────────────────────────────────────

    def analyze_file(
        self,
        file_path: str,
        run_dynamic: bool = True,
        dynamic_timeout: int = 600,
    ) -> dict:
        """
        Full analysis pipeline for one PE file.

        Parameters
        ----------
        file_path       : absolute path to the PE file
        run_dynamic     : if False, skip CAPE entirely (static-only mode)
        dynamic_timeout : seconds to wait for CAPE (default 600)

        Returns
        -------
        Complete result dict — see module docstring for structure.
        """
        scan_id    = str(uuid.uuid4())[:8]
        started_at = datetime.now().isoformat()

        print(f"\n[SCAN {scan_id}] Starting analysis: {Path(file_path).name}")

        file_metadata = _get_file_metadata(file_path)

        # ── STEP 1: Static analysis ───────────────────────────────────────────
        print(f"[SCAN {scan_id}] Step 1: Static analysis...")
        try:
            # analyze_file() runs the full static pipeline:
            # extract_features → clean → align → predict
            # Returns {"probability": float, "prediction": int, "features": df}
            static_result = self.static_predictor.analyze_file(file_path)
        except Exception as e:
            print(f"[ERROR] Static analysis failed: {e}")
            return self._error_result(scan_id, started_at, file_metadata, str(e))

        static_probability = float(static_result.get("probability",
                                   static_result.get("malware_probability", 0.5)))
        static_prediction  = _label_name(static_probability)

        # Get static SHAP top features
        # Pass the aligned features DataFrame from static_result so StaticRuntimeShap
        # doesn't need to re-extract features from the file
        static_top_features = []
        try:
            static_features_df = static_result.get("features")
            if static_features_df is not None:
                # StaticRuntimeShap.explain() takes only feature_df, returns top 10
                # Slice to top 5 here
                all_static_features = self.static_shap.explain(static_features_df)
                static_top_features = all_static_features[:5]
        except Exception as e:
            print(f"[WARN] Static SHAP failed: {e}")

        print(f"[SCAN {scan_id}] Static prob={static_probability:.4f} "
              f"({static_prediction})")

        # ── STEP 2: Dynamic analysis ──────────────────────────────────────────
        dynamic_result   = None
        dynamic_executed = False

        if run_dynamic:
            print(f"[SCAN {scan_id}] Step 2: Dynamic analysis (CAPE)...")
            try:
                dynamic_result = run_dynamic_pipeline(
                    file_path,
                    timeout=dynamic_timeout,
                    top_n_features=5,
                )
                dynamic_executed = not dynamic_result.get("skipped", True)
            except Exception as e:
                print(f"[WARN] Dynamic pipeline raised: {e}")
                dynamic_result = {
                    "skipped":             True,
                    "skip_reason":         str(e),
                    "dynamic_probability": None,
                    "top_features":        [],
                    "evasion_signals":     {},
                    "mode":                "skipped",
                }
        else:
            print(f"[SCAN {scan_id}] Dynamic analysis skipped (run_dynamic=False)")
            dynamic_result = {
                "skipped":             True,
                "skip_reason":         "dynamic analysis disabled",
                "dynamic_probability": None,
                "top_features":        [],
                "evasion_signals":     {},
                "mode":                "skipped",
            }

        # ── STEP 3: Fusion decision ───────────────────────────────────────────
        print(f"[SCAN {scan_id}] Step 3: Fusion decision...")
        dynamic_prob = (
            float(dynamic_result["dynamic_probability"])
            if dynamic_executed and dynamic_result.get("dynamic_probability") is not None
            else None
        )

        decision = self.decision_engine.decide(
            static_probability=static_probability,
            dynamic_probability=dynamic_prob,
            dynamic_available=dynamic_executed,
        )

        verdict    = decision["verdict"]
        confidence = decision["confidence"]
        risk_level = get_risk_level(
            decision["fusion_score"] if decision["fusion_score"] is not None
            else static_probability
        )

        # ── Evasion warning (Option 2) ────────────────────────────────────────
        # If the model says benign but evasion signals are high, add a warning.
        # This does NOT change the verdict — it surfaces the signal for the analyst.
        # Threshold: evade_score >= 5 (6 signals fired on our test sample)
        # Safe because we are only adding information, not overriding the model.
        evasion_warning     = False
        evasion_warning_msg = None
        EVASION_WARN_THRESHOLD = 4

        if dynamic_executed and dynamic_result:
            evade_signals = dynamic_result.get("evasion_signals", {})
            evade_score   = evade_signals.get("evade_score", 0)

            if evade_score >= EVASION_WARN_THRESHOLD:
                evasion_warning = True
                # Build specific signal list for the message
                active_signals = [
                    k for k, v in evade_signals.items()
                    if v and v != 0 and k != "evade_score"
                    and k not in ("evade_sleep_total_ms", "evade_memory_protect",
                                  "evade_virtual_alloc", "evade_nop_sled")
                ]
                evasion_warning_msg = (
                    f"This sample triggered {evade_score}/13 evasion signals "
                    f"({', '.join(active_signals[:4])}). "
                    f"It may have detected the sandbox and suppressed its behavior. "
                    f"Manual review or re-analysis in a different environment is recommended."
                )
                if verdict == "benign":
                    print(f"[SCAN {scan_id}] ⚠️  EVASION WARNING: evade_score={evade_score} "
                          f"— verdict is benign but sample shows sandbox evasion behavior.")

        print(f"[SCAN {scan_id}] Verdict={verdict.upper()}  "
              f"confidence={confidence:.4f}  mode={decision['mode']}")

        # ── STEP 4: Assemble result ───────────────────────────────────────────
        dynamic_prob_val = dynamic_result.get("dynamic_probability")

        final_result: Dict[str, Any] = {
            "scan_id":   scan_id,
            "timestamp": started_at,
            "file_metadata": file_metadata,

            "static_analysis": {
                "executed":        True,
                "probability":     static_probability,
                "prediction":      static_prediction,
                "confidence_zone": (
                    "confident_malware" if static_probability >= 0.70
                    else "confident_benign" if static_probability <= 0.10
                    else "uncertain"
                ),
                "top_features":    static_top_features,
            },

            "dynamic_analysis": {
                "executed":        dynamic_executed,
                "skipped":         dynamic_result.get("skipped", not dynamic_executed),
                "skip_reason":     dynamic_result.get("skip_reason"),
                "probability":     dynamic_prob_val,
                "prediction":      (
                    _label_name(float(dynamic_prob_val))
                    if dynamic_prob_val is not None else None
                ),
                "top_features":    dynamic_result.get("top_features", []),
                "evasion_signals": dynamic_result.get("evasion_signals", {}),
                "mode":            dynamic_result.get("mode", "skipped"),
                "scan_time_ms":    dynamic_result.get("scan_time_ms"),
            },

            # Evasion analysis block kept for API backward compatibility
            # but populated from dynamic feature extraction, not a separate model
            "evasion_analysis": {
                "executed":    dynamic_executed,
                "probability": None,   # no separate evasion model
                "prediction":  None,
                "signals":     dynamic_result.get("evasion_signals", {}),
                "evade_score": dynamic_result.get(
                    "evasion_signals", {}
                ).get("evade_score", 0),
            },

            "final_decision": {
                "prediction":        verdict,
                "confidence":        confidence,
                "fusion_score":      decision["fusion_score"],
                "static_probability":  decision["static_probability"],
                "dynamic_probability": decision["dynamic_probability"],
                "decision_source":   decision["mode"],
                "reason":            decision["reason"],
                "risk_level":        risk_level,
                "risk_score":        (
                    decision["fusion_score"]
                    if decision["fusion_score"] is not None
                    else static_probability
                ),
                # Legacy field names used by api_server.py
                "fused_probability": decision["fusion_score"],
                # Evasion warning — does NOT change verdict, only surfaces signal
                "evasion_warning":     evasion_warning,
                "evasion_warning_msg": evasion_warning_msg,
            },
        }

        # ── STEP 5: Explainability ────────────────────────────────────────────
        explainability = _build_explainability(
            static_top_features=static_top_features,
            dynamic_result=dynamic_result if dynamic_executed else None,
            verdict=verdict,
            confidence=confidence,
        )
        final_result["explainability"] = explainability

        # ── STEP 6: Save JSON ─────────────────────────────────────────────────
        final_result["result_json_path"] = self.save_result_json(final_result)

        self._print_report(final_result)
        return final_result

    # ── Error fallback ─────────────────────────────────────────────────────────

    def _error_result(
        self,
        scan_id: str,
        started_at: str,
        file_metadata: dict,
        error_msg: str,
    ) -> dict:
        return {
            "scan_id":   scan_id,
            "timestamp": started_at,
            "file_metadata": file_metadata,
            "error":     error_msg,
            "static_analysis":  {"executed": False},
            "dynamic_analysis": {"executed": False, "skipped": True},
            "evasion_analysis": {"executed": False},
            "final_decision": {
                "prediction":    "unknown",
                "confidence":    0.0,
                "fusion_score":  None,
                "decision_source": "error",
                "reason":        f"Analysis failed: {error_msg}",
                "risk_level":    "UNKNOWN",
                "risk_score":    0.0,
                "fused_probability": None,
            },
            "explainability": {
                "summary": f"Analysis failed: {error_msg}",
                "confidence": 0.0,
                "top_features": [],
                "suggestions": [],
            },
            "result_json_path": None,
        }


# =============================================================================
# CLI TEST
# =============================================================================
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python final_pipeline.py <path/to/file.exe>")
        print("       python final_pipeline.py <path/to/file.exe> --static-only")
        sys.exit(1)

    file_path    = sys.argv[1]
    static_only  = "--static-only" in sys.argv

    pipeline = MalwisePipeline()
    result   = pipeline.analyze_file(
        file_path,
        run_dynamic=not static_only,
    )

    print(f"\nResult saved to: {result.get('result_json_path')}")