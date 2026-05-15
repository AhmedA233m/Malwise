"""
dynamic_runtime_shap.py  —  Malwise Dynamic SHAP Runtime Explainer
===================================================================
Computes SHAP values for the dynamic XGBoost model at runtime and
formats them into human-readable feature explanations for the UI.

Called by dynamic_pipeline.py for every scan.

Design
------
  - TreeExplainer is initialised once when the class is instantiated
    and reused for every call. Initialising it is expensive (~1-2s);
    per-call explanation is fast (<100ms).
  - Returns top N features ranked by absolute SHAP value with a
    human-readable reason string for each feature.
  - Safe: never raises — returns empty list on any failure so the
    rest of the pipeline is not affected.
"""

import pickle
import sys
from pathlib import Path

import numpy as np
import shap

# ── Paths ─────────────────────────────────────────────────────────────────────
THIS_FILE    = Path(__file__).resolve()
MODEL_DIR    = THIS_FILE.parent
MODEL_PKL    = MODEL_DIR / "dynamic_model.pkl"
FEATURES_JSON = MODEL_DIR / "dynamic_feature_columns.json"

# ── Human-readable reasons for each feature ──────────────────────────────────
FEATURE_REASONS = {
    # Behavioral
    "proc_count":             "multiple processes spawned during execution",
    "proc_max_depth":         "deep process tree — child processes spawned",
    "proc_unique_names":      "many unique process names observed",
    "proc_lolbin_count":      "LOLBin processes (cmd, powershell) spawned",
    "api_total_calls":        "high volume of API calls observed",
    "api_unique_calls":       "wide variety of API functions used",
    "cat_registry":           "heavy registry access activity",
    "cat_process":            "heavy process manipulation activity",
    "cat_filesystem":         "heavy filesystem access activity",
    "cat_system":             "heavy system-level API usage",
    "cat_network":            "network API calls observed",
    "cat_misc":               "miscellaneous API activity",
    "cat_threading":          "threading API calls observed",
    "cat_synchronization":    "synchronization primitives used",
    "cat_com":                "COM object interaction observed",
    "fs_files_written":       "files written to disk during execution",
    "fs_files_deleted":       "files deleted during execution",
    "fs_files_read":          "files read during execution",
    "reg_keys_written":       "registry keys written",
    "reg_keys_deleted":       "registry keys deleted",
    "cmd_executed_count":     "shell commands executed",
    "mutexes_created":        "mutexes created — process coordination",
    "services_created":       "Windows services created for persistence",
    "services_started":       "Windows services started",
    "dropped_files_count":    "files dropped to disk during execution",
    "procdump_count":         "process memory dumps captured by CAPE",
    # Evasion
    "evade_sleep_calls":          "sleep calls — sandbox timeout evasion",
    "evade_sleep_total_ms":       "long total sleep time — evading analysis",
    "evade_cpuid_calls":          "CPUID instructions — VM fingerprinting",
    "evade_debugger_check":       "IsDebuggerPresent calls — anti-debug",
    "evade_antidebug_calls":      "advanced anti-debugging techniques",
    "evade_proc_enum":            "process enumeration — checking environment",
    "evade_username_check":       "username API calls — host fingerprinting",
    "evade_computername_check":   "computer name calls — host fingerprinting",
    "evade_vm_artifact_strings":  "VM artifact strings — sandbox awareness",
    "evade_lolbin_count":         "LOLBin processes used for evasion",
    "evade_process_hollowing":    "process hollowing — injected into legit process",
    "evade_injection_apis":       "process injection APIs detected",
    "evade_timing_apis":          "timing APIs — detecting analysis environment",
    "evade_nop_sled":             "NtTestAlert pattern — sandbox detection",
    "evade_memory_protect":       "memory protection changes — shellcode staging",
    "evade_virtual_alloc":        "virtual memory allocation — injection staging",
    "evade_score":                "composite evasion score across all signals",
    # CAPE artifacts
    "malscore":               "CAPE assigned high malicious score",
    "cape_payload_count":     "payloads extracted by CAPE",
    "sig_count":              "CAPE behavioral signatures triggered",
    "ttp_count":              "MITRE ATT&CK techniques detected",
    "suricata_alert_count":   "Suricata network IDS alerts triggered",
    "suricata_http_count":    "Suricata HTTP log entries",
    "suricata_dns_count":     "Suricata DNS log entries",
    "net_domain_count":       "unique domains contacted",
    "net_http_count":         "HTTP requests made",
    "net_dns_count":          "DNS queries made",
    "net_udp_count":          "UDP connections observed",
    "net_tcp_count":          "TCP connections observed",
}


class DynamicRuntimeShap:
    """
    Wraps shap.TreeExplainer for the dynamic XGBoost model.

    Instantiate once; call explain() per sample.

    Parameters
    ----------
    model_path : Path, optional
        Override path to dynamic_model.pkl.
    feature_names : list[str], optional
        Override feature name list. If None, loaded from
        dynamic_feature_columns.json.
    """

    def __init__(self, model_path: Path = None, feature_names: list = None):
        import json

        mp = model_path or MODEL_PKL
        if not mp.exists():
            raise FileNotFoundError(f"Dynamic model not found: {mp}")

        with open(mp, "rb") as f:
            self.model = pickle.load(f)

        if feature_names is not None:
            self.feature_names = feature_names
        else:
            fj = FEATURES_JSON
            if not fj.exists():
                raise FileNotFoundError(f"Feature columns not found: {fj}")
            with open(fj) as f:
                self.feature_names = json.load(f)

        # Initialise explainer once — reused for all calls
        self.explainer = shap.TreeExplainer(self.model)
        # XGBoost 3.x returns expected_value as array — extract scalar safely
        ev = self.explainer.expected_value
        import numpy as np
        if hasattr(ev, '__len__'):
            self._expected_value = float(np.asarray(ev).flatten()[0])
        else:
            self._expected_value = float(ev)

    def explain(
        self,
        X: np.ndarray,
        top_n: int = 5,
    ) -> list[dict]:
        """
        Compute SHAP values for one sample and return top N features.

        Parameters
        ----------
        X : np.ndarray
            Feature vector, shape (1, n_features) or (n_features,).
        top_n : int
            Number of top features to return.

        Returns
        -------
        list[dict] with keys: feature, impact, value, reason
        """
        try:
            X = np.array(X, dtype=np.float32)
            if X.ndim == 1:
                X = X.reshape(1, -1)

            shap_values = self.explainer.shap_values(X)   # shape (1, n_features)
            # Handle both old (list) and new (ndarray) SHAP output formats
            if isinstance(shap_values, list):
                shap_values = shap_values[1] if len(shap_values) > 1 else shap_values[0]
            shap_flat   = np.asarray(shap_values).flatten()

            top_idx = np.argsort(np.abs(shap_flat))[::-1][:top_n]

            result = []
            x_flat = np.asarray(X).flatten()
            for idx in top_idx:
                name   = (self.feature_names[idx]
                          if idx < len(self.feature_names)
                          else f"feature_{idx}")
                impact = float(np.asarray(shap_flat[idx]).item())
                value  = float(np.asarray(x_flat[idx]).item())
                reason = FEATURE_REASONS.get(
                    name, f"{name} contributed to prediction"
                )
                result.append({
                    "feature": name,
                    "impact":  round(impact, 4),
                    "value":   round(value,  4),
                    "reason":  reason,
                })
            return result

        except Exception as e:
            print(f"[SHAP] explain() failed: {e}")
            return []

    def explain_full(self, X: np.ndarray) -> dict:
        """
        Return full SHAP explanation including all features and base value.
        Used for detailed report generation.

        Returns
        -------
        dict with keys:
            base_value    float
            shap_values   list[float]
            feature_names list[str]
            feature_values list[float]
        """
        try:
            X = np.array(X, dtype=np.float32)
            if X.ndim == 1:
                X = X.reshape(1, -1)

            shap_values = self.explainer.shap_values(X).flatten()
            return {
                "base_value":    self._expected_value,
                "shap_values":   [round(float(v), 6) for v in shap_values],
                "feature_names": self.feature_names,
                "feature_values": [round(float(v), 4) for v in X.flatten()],
            }
        except Exception as e:
            print(f"[SHAP] explain_full() failed: {e}")
            return {}


# =============================================================================
# Quick self-test
# =============================================================================
if __name__ == "__main__":
    import json
    import sys

    print("Testing DynamicRuntimeShap...")
    try:
        explainer = DynamicRuntimeShap()
        print(f"  Model loaded: {MODEL_PKL}")
        print(f"  Features    : {len(explainer.feature_names)}")
        print(f"  Base value  : {explainer._expected_value:.4f}")

        # Test with a zero vector
        X_test = np.zeros((1, len(explainer.feature_names)), dtype=np.float32)
        result = explainer.explain(X_test, top_n=5)
        print(f"  explain() returned {len(result)} features")
        for r in result:
            print(f"    [{r['impact']:+.4f}] {r['feature']}: {r['reason']}")
        print("  OK")
    except Exception as e:
        print(f"  FAILED: {e}")
        sys.exit(1)