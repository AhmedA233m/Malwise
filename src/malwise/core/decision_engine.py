from typing import Any, Dict, Optional


class DecisionEngine:
    """
    Safer hybrid decision engine.

    Policy:
    - If static model is confidently malware, trust static and stop.
    - Otherwise, prefer dynamic analysis if available.
    - If dynamic is unavailable, fall back to static result.

    Why:
    - Confident static malware is useful.
    - Confident static benign can still hide false negatives.
    - Dynamic analysis is safer for benign / uncertain cases.
    """

    def __init__(
        self,
        static_benign_threshold: float = 0.30,
        static_malware_threshold: float = 0.70,
        dynamic_threshold: float = 0.50,
    ) -> None:
        if not 0.0 <= static_benign_threshold <= 1.0:
            raise ValueError("static_benign_threshold must be between 0 and 1")
        if not 0.0 <= static_malware_threshold <= 1.0:
            raise ValueError("static_malware_threshold must be between 0 and 1")
        if not 0.0 <= dynamic_threshold <= 1.0:
            raise ValueError("dynamic_threshold must be between 0 and 1")
        if static_benign_threshold >= static_malware_threshold:
            raise ValueError("static_benign_threshold must be less than static_malware_threshold")

        self.static_benign_threshold = static_benign_threshold
        self.static_malware_threshold = static_malware_threshold
        self.dynamic_threshold = dynamic_threshold

    @staticmethod
    def _label_from_probability(probability: float, threshold: float = 0.50) -> int:
        return 1 if probability >= threshold else 0

    @staticmethod
    def _label_name(label: int) -> str:
        return "malware" if int(label) == 1 else "benign"

    def decide(
        self,
        static_probability: float,
        dynamic_probability: Optional[float] = None,
        dynamic_available: bool = False,
        static_explanation: Optional[Any] = None,
        dynamic_explanation: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Returns final decision dictionary.

        final_prediction:
            0 -> benign
            1 -> malware

        decision_source:
            "static"
            "dynamic"
            "static_fallback"
        """
        if not 0.0 <= static_probability <= 1.0:
            raise ValueError("static_probability must be between 0 and 1")

        if dynamic_probability is not None and not 0.0 <= dynamic_probability <= 1.0:
            raise ValueError("dynamic_probability must be between 0 and 1")

        static_prediction = self._label_from_probability(static_probability, 0.50)
        static_confident_malware = static_probability >= self.static_malware_threshold
        static_confident_benign = static_probability <= self.static_benign_threshold
        static_uncertain = not (static_confident_malware or static_confident_benign)

        dynamic_prediction = (
            None if dynamic_probability is None
            else self._label_from_probability(dynamic_probability, self.dynamic_threshold)
        )

        # Case 1: Static confident malware -> trust static
        if static_confident_malware:
            final_prediction = 1
            return {
                "final_prediction": final_prediction,
                "final_label": self._label_name(final_prediction),
                "decision_source": "static",
                "reason": (
                    f"Static model confident malware: "
                    f"{static_probability:.4f} >= {self.static_malware_threshold:.2f}"
                ),
                "static_probability": static_probability,
                "dynamic_probability": dynamic_probability,
                "static_prediction": static_prediction,
                "dynamic_prediction": dynamic_prediction,
                "static_confident": True,
                "static_uncertain": False,
                "used_explanation": "static",
                "explanation_payload": static_explanation,
            }

        # Case 2: Everything except confident static malware -> prefer dynamic if available
        if dynamic_available and dynamic_probability is not None:
            final_prediction = dynamic_prediction
            if static_confident_benign:
                reason = (
                    f"Static predicted confident benign ({static_probability:.4f} <= "
                    f"{self.static_benign_threshold:.2f}), but dynamic verification was required; "
                    f"used dynamic result with threshold {self.dynamic_threshold:.2f}"
                )
            else:
                reason = (
                    f"Static not confidently malware "
                    f"({static_probability:.4f} < {self.static_malware_threshold:.2f}); "
                    f"used dynamic result with threshold {self.dynamic_threshold:.2f}"
                )

            return {
                "final_prediction": final_prediction,
                "final_label": self._label_name(final_prediction),
                "decision_source": "dynamic",
                "reason": reason,
                "static_probability": static_probability,
                "dynamic_probability": dynamic_probability,
                "static_prediction": static_prediction,
                "dynamic_prediction": dynamic_prediction,
                "static_confident": static_confident_malware,
                "static_uncertain": static_uncertain,
                "used_explanation": "dynamic",
                "explanation_payload": dynamic_explanation,
            }

        # Case 3: Dynamic unavailable -> fallback to static
        final_prediction = static_prediction

        if static_confident_benign:
            fallback_reason = (
                "Static predicted confident benign, but dynamic verification was unavailable; "
                "used static fallback decision"
            )
        elif static_uncertain:
            fallback_reason = (
                "Static model uncertain and dynamic result unavailable; "
                "used static fallback decision at 0.50 threshold"
            )
        else:
            fallback_reason = (
                "Dynamic result unavailable; used static fallback decision"
            )

        return {
            "final_prediction": final_prediction,
            "final_label": self._label_name(final_prediction),
            "decision_source": "static_fallback",
            "reason": fallback_reason,
            "static_probability": static_probability,
            "dynamic_probability": dynamic_probability,
            "static_prediction": static_prediction,
            "dynamic_prediction": dynamic_prediction,
            "static_confident": static_confident_malware,
            "static_uncertain": static_uncertain,
            "used_explanation": "static",
            "explanation_payload": static_explanation,
        }


if __name__ == "__main__":
    engine = DecisionEngine()

    examples = [
        {"static_probability": 0.91, "dynamic_probability": None, "dynamic_available": False},
        {"static_probability": 0.12, "dynamic_probability": None, "dynamic_available": False},
        {"static_probability": 0.55, "dynamic_probability": 0.89, "dynamic_available": True},
        {"static_probability": 0.48, "dynamic_probability": None, "dynamic_available": False},
        {"static_probability": 0.02, "dynamic_probability": 0.93, "dynamic_available": True},
    ]

    for i, example in enumerate(examples, start=1):
        result = engine.decide(**example)
        print(f"\nExample {i}")
        for key, value in result.items():
            if key == "explanation_payload":
                continue
            print(f"{key}: {value}")