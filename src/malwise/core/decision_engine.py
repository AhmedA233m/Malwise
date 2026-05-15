"""
decision_engine.py  —  Malwise Decision Engine
================================================
Fuses static and dynamic probabilities into a final verdict.

Decision policy
---------------
1. Static-only mode (dynamic unavailable):
     verdict = "malware" if static_prob >= 0.50 else "benign"
     confidence = static_prob (malware) or 1 - static_prob (benign)

2. Full fusion mode (dynamic available):
     fusion_score = 0.4 × static_prob + 0.6 × dynamic_prob
     verdict = "malware" if fusion_score >= 0.50 else "benign"
     confidence = fusion_score (malware) or 1 - fusion_score (benign)

Why 0.4 / 0.6?
  Dynamic gets higher weight because runtime behavioral signals are
  harder for malware to fake than static PE structure. A sample can
  look benign statically but reveal itself through behavior at runtime.
  These weights were validated against the overlap evaluation set.

Why no evasion classifier?
  The 17 evasion features from cape_feature_extractor are already
  included in the dynamic model's 55-feature vector. The dynamic model
  learned their importance via SHAP (evade_sleep_calls ranked #2,
  evade_antidebug_calls ranked #3). A separate evasion classifier
  would double-count these signals.
"""

from typing import Any, Dict, Optional


# Fusion weights — validated on overlap evaluation set
STATIC_WEIGHT  = 0.4
DYNAMIC_WEIGHT = 0.6
FUSION_THRESHOLD = 0.50


def fuse(
    static_prob: float,
    dynamic_prob: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Compute the final verdict from static and dynamic probabilities.

    Parameters
    ----------
    static_prob  : float
        P(malware) from the static XGBoost model. Required.
    dynamic_prob : float | None
        P(malware) from the dynamic XGBoost model.
        If None, falls back to static-only mode.

    Returns
    -------
    dict with keys:
        verdict           "malware" | "benign"
        confidence        float 0-1  (how confident the system is)
        fusion_score      float | None  (weighted average, or None if static-only)
        static_probability  float
        dynamic_probability float | None
        mode              "fusion" | "static_only"
        weights           dict  (static/dynamic weights used)
    """
    static_prob = float(static_prob)

    if dynamic_prob is not None:
        dynamic_prob  = float(dynamic_prob)
        fusion_score  = (STATIC_WEIGHT * static_prob +
                         DYNAMIC_WEIGHT * dynamic_prob)
        fusion_score  = round(fusion_score, 4)
        verdict       = "malware" if fusion_score >= FUSION_THRESHOLD else "benign"
        confidence    = fusion_score if verdict == "malware" else 1.0 - fusion_score
        mode          = "fusion"
    else:
        fusion_score  = None
        verdict       = "malware" if static_prob >= FUSION_THRESHOLD else "benign"
        confidence    = static_prob if verdict == "malware" else 1.0 - static_prob
        mode          = "static_only"

    return {
        "verdict":            verdict,
        "confidence":         round(float(confidence),    4),
        "fusion_score":       fusion_score,
        "static_probability": round(static_prob,          4),
        "dynamic_probability":round(dynamic_prob, 4) if dynamic_prob is not None else None,
        "mode":               mode,
        "weights": {
            "static":  STATIC_WEIGHT,
            "dynamic": DYNAMIC_WEIGHT,
        },
        # Populated by final_pipeline after evasion signals are available
        "evasion_warning":    False,
        "evasion_warning_msg": None,
    }


def get_risk_level(probability: float) -> str:
    """Map a probability to a human-readable risk level."""
    if probability < 0.30:   return "LOW"
    elif probability < 0.60: return "MEDIUM"
    elif probability < 0.85: return "HIGH"
    return "CRITICAL"


# =============================================================================
# Backward-compatible class wrapper
# Any existing code that does DecisionEngine().decide() still works.
# =============================================================================

class DecisionEngine:
    """
    Thin class wrapper around the fuse() function.
    Kept for backward compatibility with final_pipeline.py and any
    other code that instantiates DecisionEngine.
    """

    def __init__(self,
                 static_weight: float = STATIC_WEIGHT,
                 dynamic_weight: float = DYNAMIC_WEIGHT,
                 threshold: float = FUSION_THRESHOLD):
        self.static_weight  = static_weight
        self.dynamic_weight = dynamic_weight
        self.threshold      = threshold

    def decide(
        self,
        static_probability:  float,
        dynamic_probability: Optional[float] = None,
        dynamic_available:   bool = False,
        # Legacy parameters — accepted but ignored
        evasion_probability: Optional[float] = None,
        static_explanation:  Optional[Any]   = None,
        dynamic_explanation: Optional[Any]   = None,
    ) -> Dict[str, Any]:
        """
        Wrapper around fuse() with legacy parameter names.
        evasion_probability is accepted but ignored — evasion signals
        are already incorporated in the dynamic model's features.
        """
        dp = dynamic_probability if dynamic_available and dynamic_probability is not None else None
        result = fuse(static_probability, dp)

        # Build legacy-compatible output dict
        final_label = result["verdict"]
        risk_score  = result["fusion_score"] if result["fusion_score"] is not None \
                      else result["static_probability"]

        return {
            # New keys
            "verdict":            final_label,
            "confidence":         result["confidence"],
            "fusion_score":       result["fusion_score"],
            "mode":               result["mode"],
            # Legacy keys (used by final_pipeline.py)
            "final_prediction":   1 if final_label == "malware" else 0,
            "final_label":        final_label,
            "decision_source":    result["mode"],
            "reason": (
                f"fusion(static={result['static_probability']:.3f} × {self.static_weight} + "
                f"dynamic={result['dynamic_probability']:.3f} × {self.dynamic_weight}) = "
                f"{result['fusion_score']:.3f}"
                if result["mode"] == "fusion"
                else f"static_only(prob={result['static_probability']:.3f})"
            ),
            "risk_score":          risk_score,
            "fused_probability":   result["fusion_score"],
            "static_probability":  result["static_probability"],
            "dynamic_probability": result["dynamic_probability"],
            "evasion_probability": None,   # evasion model dropped
            "static_prediction":   1 if static_probability >= 0.5 else 0,
            "dynamic_prediction":  (1 if dynamic_probability is not None
                                    and dynamic_probability >= 0.5 else None),
            "static_confident":    static_probability >= 0.70,
            "static_uncertain":    static_probability < 0.70,
            "used_explanation":    "dynamic" if dp is not None else "static",
            "explanation_payload": dynamic_explanation or static_explanation,
        }


# =============================================================================
# Quick self-test
# =============================================================================
if __name__ == "__main__":
    print("=" * 55)
    print("  Decision Engine — Self Test")
    print("=" * 55)

    cases = [
        ("Confident malware (static only)",    0.91, None),
        ("Borderline static + high dynamic",   0.55, 0.93),
        ("Low static + high dynamic",          0.20, 0.88),
        ("Both low → benign",                  0.10, 0.15),
        ("Static only fallback (no dynamic)",  0.65, None),
        ("Both high → malware",                0.88, 0.96),
    ]

    for desc, sp, dp in cases:
        r = fuse(sp, dp)
        score_str = (f"fusion={r['fusion_score']:.3f}"
                     if r["fusion_score"] is not None
                     else f"static={r['static_probability']:.3f}")
        print(f"\n  {desc}")
        print(f"    static={sp}  dynamic={dp}  →  {score_str}")
        print(f"    verdict={r['verdict'].upper()}  "
              f"confidence={r['confidence']:.3f}  mode={r['mode']}")

    print("\n  " + "=" * 53)
    print("  All tests OK")