import os
from datetime import datetime
from typing import Dict, Any, List, Optional


class ReportGenerator:
    """
    Generates analyst-style static malware analysis reports.
    """

    def __init__(self, output_dir: str = "logs/reports"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def _get_risk_level(self, malware_probability: float, verdict: str) -> str:
        if verdict == "malware":
            if malware_probability >= 0.90:
                return "CRITICAL"
            elif malware_probability >= 0.75:
                return "HIGH"
            else:
                return "MEDIUM"

        elif verdict == "uncertain":
            return "MODERATE"

        elif verdict == "benign":
            if malware_probability < 0.10:
                return "LOW"
            else:
                return "MINIMAL"

        return "UNKNOWN"

    def _get_confidence_level(self, benign_probability: float, malware_probability: float) -> str:
        confidence_score = max(benign_probability, malware_probability)

        if confidence_score >= 0.90:
            return "VERY HIGH"
        elif confidence_score >= 0.75:
            return "HIGH"
        elif confidence_score >= 0.60:
            return "MEDIUM"
        else:
            return "LOW"

    def _get_recommendation(self, verdict: str) -> str:
        if verdict == "malware":
            return "Quarantine the file immediately and block execution."
        elif verdict == "uncertain":
            return "Forward this file to dynamic analysis for deeper behavioral inspection."
        elif verdict == "benign":
            return "No immediate action required. File appears safe under static analysis."
        elif verdict == "unsupported":
            return "File could not be processed as a valid supported PE file."
        else:
            return "Further manual inspection may be required."

    def _format_top_features(self, top_features: Optional[List[Dict[str, Any]]]) -> List[str]:
        """
        Format SHAP top features for report display.
        Expected structure:
        [
            {
                "feature": "file_entropy",
                "feature_value": 7.12,
                "shap_value": 0.44,
                "direction": "malware"
            },
            ...
        ]
        """
        if not top_features:
            return ["  No SHAP feature explanation available."]

        lines = []
        for item in top_features:
            feature = item.get("feature", "unknown_feature")
            feature_value = item.get("feature_value", "N/A")
            shap_value = item.get("shap_value", 0.0)
            direction = item.get("direction", "neutral").upper()

            if isinstance(feature_value, float):
                feature_value = round(feature_value, 6)

            lines.append(
                f"  - {feature} | value={feature_value} | shap={shap_value:.6f} | pushes toward {direction}"
            )

        return lines

    def generate_report_text(
        self,
        result: Dict[str, Any],
        top_features: Optional[List[Dict[str, Any]]] = None
    ) -> str:
        """
        Generate a formatted text report from decision engine output.
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        file_path = result.get("file_path", "Unknown")
        is_valid = result.get("is_valid", False)
        verdict = result.get("verdict", "unknown")
        benign_probability = result.get("benign_probability", None)
        malware_probability = result.get("malware_probability", None)
        benign_threshold = result.get("benign_threshold", None)
        malware_threshold = result.get("malware_threshold", None)
        send_to_dynamic = result.get("send_to_dynamic_analysis", False)
        error = result.get("error", None)

        if not is_valid:
            report_lines = [
                "===== MALWISE STATIC ANALYSIS REPORT =====",
                f"Generated on: {timestamp}",
                "",
                f"File Path: {file_path}",
                "File Status: INVALID / UNSUPPORTED",
                f"Verdict: {verdict.upper()}",
                f"Error: {error if error else 'Unsupported or invalid file.'}",
                "",
                "Recommendation:",
                self._get_recommendation(verdict),
                "=========================================="
            ]
            return "\n".join(report_lines)

        risk_level = self._get_risk_level(malware_probability, verdict)
        confidence_level = self._get_confidence_level(benign_probability, malware_probability)
        recommendation = self._get_recommendation(verdict)
        feature_lines = self._format_top_features(top_features)

        report_lines = [
            "===== MALWISE STATIC ANALYSIS REPORT =====",
            f"Generated on: {timestamp}",
            "",
            f"File Path: {file_path}",
            "File Status: VALID PE FILE",
            "",
            "Prediction Probabilities:",
            f"  Benign Probability : {benign_probability:.6f}",
            f"  Malware Probability: {malware_probability:.6f}",
            f"  Model Confidence   : {confidence_level}",
            "",
            "Threshold Policy:",
            f"  Benign   <= {benign_threshold}",
            f"  Uncertain = between {benign_threshold} and {malware_threshold}",
            f"  Malware  >= {malware_threshold}",
            "",
            f"Final Verdict         : {verdict.upper()}",
            f"Risk Level            : {risk_level}",
            f"Send to Dynamic Stage : {'YES' if send_to_dynamic else 'NO'}",
            "",
            "Top Contributing Features:",
            *feature_lines,
            "",
            "Recommendation:",
            recommendation,
            "=========================================="
        ]

        return "\n".join(report_lines)

    def save_report(self, report_text: str, file_name: str = None) -> str:
        if file_name is None:
            file_name = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

        output_path = os.path.join(self.output_dir, file_name)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report_text)

        return output_path