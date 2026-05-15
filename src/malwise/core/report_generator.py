"""
report_generator.py  —  Malwise Report Generator
==================================================
Generates formatted text reports from final_pipeline.py result dicts.
Supports both static-only and full fusion (static + dynamic) results.
"""

import os
from datetime import datetime
from typing import Any, Dict, List, Optional


class ReportGenerator:
    """Generates analyst-style malware analysis reports."""

    def __init__(self, output_dir: str = "logs/reports"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    # ── Risk / confidence helpers ──────────────────────────────────────────────

    def _get_risk_level(self, probability: float, verdict: str) -> str:
        if verdict == "malware":
            if probability >= 0.90: return "CRITICAL"
            if probability >= 0.75: return "HIGH"
            return "MEDIUM"
        if probability < 0.10: return "LOW"
        return "MINIMAL"

    def _get_confidence_label(self, confidence: float) -> str:
        if confidence >= 0.90: return "VERY HIGH"
        if confidence >= 0.75: return "HIGH"
        if confidence >= 0.60: return "MEDIUM"
        return "LOW"

    def _get_recommendation(self, verdict: str, evade_score: int = 0) -> str:
        if verdict == "malware":
            base = "Quarantine the file immediately and block execution."
            if evade_score >= 4:
                base += (
                    f" High evasion score ({evade_score}/13) — this sample "
                    f"actively attempts to avoid detection. Treat as sophisticated threat."
                )
            return base
        if verdict == "benign":
            return "No immediate action required. File appears safe."
        return "Further manual inspection recommended."

    # ── Feature formatting ─────────────────────────────────────────────────────

    def _format_features(self, features: Optional[List[Dict[str, Any]]]) -> List[str]:
        if not features:
            return ["  No feature explanation available."]
        lines = []
        for item in features:
            feature = item.get("feature", "unknown")
            value   = item.get("value",   item.get("feature_value", "N/A"))
            impact  = item.get("impact",  item.get("shap_value", 0.0))
            reason  = item.get("reason",  "")
            if isinstance(value, float):
                value = round(value, 4)
            if isinstance(impact, float):
                direction = "→ malware" if impact > 0 else "→ benign"
                impact_str = f"{impact:+.4f} {direction}"
            else:
                impact_str = str(impact)
            lines.append(
                f"  • {feature:<35} value={value}  shap={impact_str}"
            )
            if reason:
                lines.append(f"    {reason}")
        return lines

    def _format_evasion_signals(self, signals: Dict[str, Any]) -> List[str]:
        if not signals:
            return ["  No evasion signals detected."]
        lines = []
        active = {k: v for k, v in signals.items()
                  if v and v != 0 and k != "evade_score"}
        if not active:
            return ["  No active evasion signals."]
        for name, val in active.items():
            lines.append(f"  • {name:<38} {val}")
        return lines

    # ── Main report generator ──────────────────────────────────────────────────

    def generate_report_text(self, result: Dict[str, Any]) -> str:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        file_metadata    = result.get("file_metadata", {})
        static_analysis  = result.get("static_analysis",  {})
        dynamic_analysis = result.get("dynamic_analysis", {})
        evasion_analysis = result.get("evasion_analysis", {})
        final_decision   = result.get("final_decision",   {})
        explainability   = result.get("explainability",   {})

        verdict     = final_decision.get("prediction", "unknown")
        confidence  = final_decision.get("confidence", 0.0)
        risk_level  = final_decision.get("risk_level", "UNKNOWN")
        evade_score = evasion_analysis.get("evade_score", 0)

        confidence_label = self._get_confidence_label(confidence)
        recommendation   = self._get_recommendation(verdict, evade_score)

        # Static features — prefer explainability top_features, fall back to static
        top_features = (
            explainability.get("top_features")
            or static_analysis.get("top_features")
            or []
        )

        # Split into static and dynamic for display
        static_features  = [f for f in top_features
                            if not f.get("feature", "").startswith("evade_")
                            and f.get("feature", "") not in (
                                "malscore", "cape_payload_count", "sig_count",
                                "ttp_count", "suricata_alert_count",
                                "net_domain_count", "net_http_count",
                                "net_dns_count", "net_udp_count", "net_tcp_count"
                            )]
        dynamic_features = dynamic_analysis.get("top_features", [])
        evasion_signals  = dynamic_analysis.get("evasion_signals", {})

        lines = [
            "=" * 60,
            "  MALWISE MALWARE ANALYSIS REPORT",
            "=" * 60,
            f"  Generated : {timestamp}",
            f"  Scan ID   : {result.get('scan_id', 'N/A')}",
            "",
            "── FILE INFORMATION ─────────────────────────────────────",
            f"  File      : {file_metadata.get('file_name', 'Unknown')}",
            f"  Path      : {file_metadata.get('file_path', 'Unknown')}",
            f"  Size      : {file_metadata.get('file_size', 'N/A')} bytes",
            "",
            "── VERDICT ──────────────────────────────────────────────",
            f"  Verdict    : {verdict.upper()}",
            f"  Confidence : {confidence:.4f} ({confidence_label})",
            f"  Risk Level : {risk_level}",
            f"  Mode       : {final_decision.get('decision_source', 'N/A')}",
            "",
            "── PROBABILITY SCORES ───────────────────────────────────",
            f"  Static  probability  : {static_analysis.get('probability', 'N/A')}",
            f"  Dynamic probability  : {dynamic_analysis.get('probability', 'N/A')}",
            f"  Fusion  score        : {final_decision.get('fusion_score', 'N/A')}",
            f"  Decision reason      : {final_decision.get('reason', '')}",
            "",
        ]

        # Static analysis section
        lines += [
            "── STATIC ANALYSIS ──────────────────────────────────────",
            f"  Executed    : {static_analysis.get('executed', False)}",
            f"  Prediction  : {static_analysis.get('prediction', 'N/A')}",
            f"  Probability : {static_analysis.get('probability', 'N/A')}",
            f"  Confidence zone: {static_analysis.get('confidence_zone', 'N/A')}",
        ]
        if static_features:
            lines.append("  Top contributing features:")
            lines.extend(self._format_features(static_features[:5]))
        lines.append("")

        # Dynamic analysis section
        lines += [
            "── DYNAMIC ANALYSIS (CAPE Sandbox) ──────────────────────",
            f"  Executed    : {dynamic_analysis.get('executed', False)}",
        ]
        if dynamic_analysis.get("skipped"):
            lines.append(
                f"  Skipped     : {dynamic_analysis.get('skip_reason', 'unavailable')}"
            )
        else:
            lines += [
                f"  Prediction  : {dynamic_analysis.get('prediction', 'N/A')}",
                f"  Probability : {dynamic_analysis.get('probability', 'N/A')}",
                f"  Mode        : {dynamic_analysis.get('mode', 'N/A')}",
            ]
            if dynamic_features:
                lines.append("  Top behavioral features:")
                lines.extend(self._format_features(dynamic_features[:5]))

            lines += [
                "",
                "── EVASION SIGNALS ──────────────────────────────────────",
                f"  Evasion score : {evade_score}/13",
            ]
            lines.extend(self._format_evasion_signals(evasion_signals))
        lines.append("")

        # Summary and recommendation
        lines += [
            "── SUMMARY ──────────────────────────────────────────────",
            "",
        ]
        summary = explainability.get("summary", "")
        if summary:
            # Word-wrap at 58 chars
            words, current = summary.split(), ""
            for word in words:
                if len(current) + len(word) + 1 > 58:
                    lines.append(f"  {current.strip()}")
                    current = word + " "
                else:
                    current += word + " "
            if current.strip():
                lines.append(f"  {current.strip()}")
            lines.append("")

        lines += [
            "── RECOMMENDATION ───────────────────────────────────────",
            "",
        ]
        rec_words, current = recommendation.split(), ""
        for word in rec_words:
            if len(current) + len(word) + 1 > 58:
                lines.append(f"  {current.strip()}")
                current = word + " "
            else:
                current += word + " "
        if current.strip():
            lines.append(f"  {current.strip()}")
        lines.append("")
        lines.append("=" * 60)

        return "\n".join(lines)

    def save_report(self, report_text: str, file_name: str = None) -> str:
        if file_name is None:
            file_name = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        output_path = os.path.join(self.output_dir, file_name)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(report_text)
        return output_path

    def generate_and_save(self, result: Dict[str, Any], file_name: str = None) -> str:
        """Convenience method: generate report text and save in one call."""
        text = self.generate_report_text(result)
        path = self.save_report(text, file_name)
        return path