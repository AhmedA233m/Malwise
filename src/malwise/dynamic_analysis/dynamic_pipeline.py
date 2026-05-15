"""
dynamic_pipeline.py  —  Malwise Dynamic Analysis Runtime Pipeline
==================================================================
Runtime entry point for dynamic analysis. Submits a PE file to the
local CAPEv2 sandbox, waits for completion, generates report.json,
extracts all 55 features using cape_feature_extractor.py, runs the
trained XGBoost model via DynamicRuntimeShap, and returns a clean
result dict that final_pipeline.py and api_server.py consume.

Architecture note
-----------------
  This file contains ZERO feature extraction logic.
  All feature logic lives in cape_feature_extractor.py exclusively.
  Training (train_dynamic_model.py) and inference (this file) both
  call the same extractor, so feature drift is impossible.

Output dict
-----------
  {
    "dynamic_probability": float,          # 0.0 – 1.0
    "top_features":        list[dict],     # top SHAP features with reasons
    "evasion_signals":     dict,           # raw evasion feature values
    "scan_time_ms":        int,
    "mode":                str,            # "dynamic" | "cached" | "skipped"
    "skipped":             bool,
    "skip_reason":         str             # only present if skipped=True
  }

Static-only fallback
--------------------
  If CAPE is unavailable or analysis fails, returns skipped=True with
  dynamic_probability=None. final_pipeline.py handles this gracefully
  by using static-only mode.

Cache
-----
  Results are cached by SHA256 of the PE file. Scanning the same
  binary twice skips CAPE entirely and returns in <1s.

Cleanup
-------
  Analysis folder (including memory.dmp) is always deleted after
  feature extraction to keep disk usage flat.
"""

import hashlib
import json
import os
import pickle
import re
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

import numpy as np
import shap as shap_lib

# =============================================================================
# PATHS
# =============================================================================
THIS_FILE    = Path(__file__).resolve()
# src/malwise/dynamic_analysis/dynamic_pipeline.py
# parent  = dynamic_analysis/
# parent² = malwise/
# parent³ = src/
SRC_ROOT     = THIS_FILE.parent.parent.parent
MALWISE_ROOT = THIS_FILE.parent.parent

MODEL_DIR     = MALWISE_ROOT / "models" / "dynamic_model"
MODEL_PKL     = MODEL_DIR / "dynamic_model.pkl"
FEATURES_JSON = MODEL_DIR / "dynamic_feature_columns.json"

CACHE_DIR  = SRC_ROOT.parent / "cache"
CACHE_FILE = CACHE_DIR / "dynamic_cache.json"

CAPE_ROOT    = Path("/home/cape/CAPEv2")
CAPE_PYTHON  = CAPE_ROOT / "venv" / "bin" / "python3"
CAPE_SUBMIT  = CAPE_ROOT / "utils" / "submit.py"
CAPE_PROCESS = CAPE_ROOT / "utils" / "process.py"
CAPE_STORAGE = CAPE_ROOT / "storage" / "analyses"

# =============================================================================
# IMPORTS — shared extractor + SHAP wrapper
# =============================================================================
# Add dynamic_analysis/ to sys.path so imports work from any cwd
sys.path.insert(0, str(THIS_FILE.parent))
# Add models/dynamic_model/ for DynamicRuntimeShap
sys.path.insert(0, str(MODEL_DIR))

from cape_feature_extractor import extract_features, FEATURE_NAMES
from dynamic_runtime_shap import DynamicRuntimeShap

# =============================================================================
# EVASION SIGNAL NAMES — returned raw to fusion layer
# =============================================================================
EVASION_FEATURE_NAMES = [
    "evade_sleep_calls",
    "evade_sleep_total_ms",
    "evade_cpuid_calls",
    "evade_debugger_check",
    "evade_antidebug_calls",
    "evade_proc_enum",
    "evade_username_check",
    "evade_computername_check",
    "evade_vm_artifact_strings",
    "evade_lolbin_count",
    "evade_process_hollowing",
    "evade_injection_apis",
    "evade_timing_apis",
    "evade_nop_sled",
    "evade_memory_protect",
    "evade_virtual_alloc",
    "evade_score",
]

# =============================================================================
# CACHE
# =============================================================================

def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_cache() -> dict:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if CACHE_FILE.exists():
        try:
            with open(CACHE_FILE) as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _save_cache(cache: dict):
    """Atomic write — tmp + rename prevents corruption on kill."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CACHE_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(cache, f, indent=2)
    tmp.replace(CACHE_FILE)


# =============================================================================
# CAPE INTERACTION
# =============================================================================

def _submit_to_cape(file_path: str) -> int:
    """Submit PE to CAPE and return assigned task_id."""
    result = subprocess.run(
        [str(CAPE_PYTHON), str(CAPE_SUBMIT), str(file_path)],
        capture_output=True, text=True, cwd=str(CAPE_ROOT),
    )
    stdout = result.stdout.strip()
    if result.returncode != 0:
        raise RuntimeError(
            f"CAPE submit failed (rc={result.returncode}):\n"
            f"{stdout}\n{result.stderr.strip()}"
        )

    for pattern in [
        r"added as task with ID\s+(\d+)",
        r"Task added with ID\s+(\d+)",
        r"task[_ ]id[: ]+(\d+)",
    ]:
        m = re.search(pattern, stdout, re.IGNORECASE)
        if m:
            return int(m.group(1))

    nums = re.findall(r"\b\d+\b", stdout)
    if nums:
        return int(nums[-1])

    raise RuntimeError(f"Could not parse task_id from CAPE output:\n{stdout}")


def _wait_for_analysis(
    task_id: int,
    timeout: int = 600,
    poll_interval: int = 10,
    settle_checks: int = 3,
) -> Path:
    """
    Poll CAPE storage until analysis is size-stable.

    Uses folder SIZE (not just file count) to detect when memory.dmp
    has finished writing — a 4GB file takes time and declaring done
    while it's still being written causes incomplete reports.
    """
    analysis_path = CAPE_STORAGE / str(task_id)
    stable_rounds = 0
    last_size     = -1
    waited        = 0

    while waited < timeout:
        if not analysis_path.exists():
            time.sleep(poll_interval)
            waited += poll_interval
            continue

        bson_files   = list(analysis_path.rglob("*.bson"))
        analysis_log = analysis_path / "analysis.log"
        folder_size  = sum(
            p.stat().st_size
            for p in analysis_path.rglob("*")
            if p.is_file()
        )

        ready   = analysis_log.exists() and len(bson_files) > 0
        crashed = (analysis_log.exists()
                   and len(bson_files) == 0
                   and folder_size > 0)

        if ready or crashed:
            if folder_size == last_size:
                stable_rounds += 1
            else:
                stable_rounds = 0   # still writing — reset

            if stable_rounds >= settle_checks:
                if crashed:
                    print(f"[TASK {task_id}] No BSON — sample crashed or evaded.")
                else:
                    print(f"[TASK {task_id}] Analysis stable "
                          f"({folder_size // (1024**2)}MB).")
                return analysis_path

        last_size = folder_size
        time.sleep(poll_interval)
        waited += poll_interval

    raise TimeoutError(
        f"Analysis timed out after {timeout}s (task={task_id})"
    )


def _run_processor(task_id: int) -> Path:
    """Run CAPE processor to generate report.json."""
    print(f"[TASK {task_id}] Running CAPE processor...")
    subprocess.run(
        [str(CAPE_PYTHON), str(CAPE_PROCESS), "-r", str(task_id)],
        capture_output=True, text=True,
        cwd=str(CAPE_ROOT), timeout=300,
    )
    report_path = CAPE_STORAGE / str(task_id) / "reports" / "report.json"
    if not report_path.exists():
        raise RuntimeError(
            f"report.json missing after processor ran (task={task_id})"
        )
    print(f"[TASK {task_id}] report.json ready "
          f"({report_path.stat().st_size // 1024} KB)")
    return report_path


def _cleanup_analysis(task_id: int):
    """
    Delete entire analysis folder to reclaim disk space.
    Deletes memory.dmp first (4GB+) then the rest.
    Uses sudo rm -rf as fallback if Python shutil fails on permissions.
    """
    path = CAPE_STORAGE / str(task_id)
    if not path.exists():
        return

    # Step 1: delete memory dump first — biggest file
    memdump = path / "memory.dmp"
    if memdump.exists():
        try:
            memdump.unlink()
        except Exception:
            subprocess.run(
                ["sudo", "rm", "-f", str(memdump)],
                capture_output=True,
            )

    # Step 2: delete everything else
    try:
        shutil.rmtree(path, ignore_errors=False)
        print(f"[TASK {task_id}] Analysis folder deleted.")
    except Exception:
        result = subprocess.run(
            ["sudo", "rm", "-rf", str(path)],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            print(f"[TASK {task_id}] Analysis folder deleted (via sudo).")
        else:
            print(f"[TASK {task_id}] WARNING: Could not delete analysis folder.")


# =============================================================================
# FEATURE ALIGNMENT
# =============================================================================

def _align_features(
    features: dict,
    model_feature_names: list[str],
) -> np.ndarray:
    """
    Convert feature dict → numpy array in model column order.
    Missing features default to 0. Extra features are ignored.
    Returns shape (1, n_features).
    """
    row = np.array(
        [float(features.get(name, 0)) for name in model_feature_names],
        dtype=np.float32,
    )
    return row.reshape(1, -1)


# =============================================================================
# MAIN PIPELINE FUNCTION
# =============================================================================

def run_dynamic_pipeline(
    file_path: str,
    timeout: int = 600,
    top_n_features: int = 5,
) -> dict:
    """
    Full dynamic analysis pipeline for one PE file.

    Steps:
      0. Hash file → check cache
      1. Submit to CAPE
      2. Wait for analysis (size-stable)
      3. Run CAPE processor → report.json
      4. extract_features() from cape_feature_extractor
      5. Align to model feature order
      6. XGBoost predict_proba
      7. SHAP explanation via DynamicRuntimeShap
      8. Build evasion signals dict
      9. Cache result
      10. Cleanup analysis folder

    Parameters
    ----------
    file_path      : absolute path to PE file
    timeout        : seconds to wait for CAPE (default 600)
    top_n_features : number of top SHAP features to return (default 5)

    Returns
    -------
    dict — see module docstring for key definitions
    """
    t_start = time.time()

    # ── CAPE availability ─────────────────────────────────────────────────────
    if not CAPE_PYTHON.exists():
        return _skipped("CAPE not available on this machine.", t_start)

    # ── Model availability ────────────────────────────────────────────────────
    if not MODEL_PKL.exists():
        return _skipped(f"Dynamic model not found: {MODEL_PKL}", t_start)

    if not FEATURES_JSON.exists():
        return _skipped(f"Feature columns not found: {FEATURES_JSON}", t_start)

    # ── Load model + feature list ─────────────────────────────────────────────
    try:
        with open(MODEL_PKL, "rb") as f:
            model = pickle.load(f)
        with open(FEATURES_JSON) as f:
            model_feature_names = json.load(f)
    except Exception as e:
        return _skipped(f"Could not load model: {e}", t_start)

    # ── Cache check ───────────────────────────────────────────────────────────
    file_hash = None
    try:
        file_hash = _sha256_file(file_path)
        cache     = _load_cache()
        if file_hash in cache:
            print(f"[CACHE] Hit for {Path(file_path).name} — skipping CAPE")
            result = cache[file_hash].copy()
            result["scan_time_ms"] = int((time.time() - t_start) * 1000)
            result["mode"]         = "cached"
            return result
    except Exception as e:
        print(f"[WARN] Cache check failed: {e}")

    # ── CAPE pipeline ─────────────────────────────────────────────────────────
    task_id = None
    try:
        # Step 1: Submit
        task_id = _submit_to_cape(file_path)
        print(f"[TASK {task_id}] Submitted: {Path(file_path).name}")

        # Step 2: Wait
        _wait_for_analysis(task_id, timeout=timeout)

        # Step 3: Generate report
        report_path = _run_processor(task_id)

        # Step 4: Extract features
        with open(report_path, errors="replace") as f:
            report = json.load(f)

        features = extract_features(report)   # dict[str, float] — 55 features

        # Quick sanity: warn if sample produced no API calls
        if features.get("api_total_calls", 0) == 0:
            print(f"[WARN] Task {task_id}: Zero API calls — "
                  f"sample may have crashed or evaded execution.")

        # Step 5: Align to model feature order
        X = _align_features(features, model_feature_names)

        # Step 6: Predict
        dynamic_prob = float(model.predict_proba(X)[0][1])
        print(f"[TASK {task_id}] Dynamic probability: {dynamic_prob:.4f}")

        # Step 7: SHAP explanation
        top_features = []
        try:
            explainer    = DynamicRuntimeShap(
                model_path=MODEL_PKL,
                feature_names=model_feature_names,
            )
            top_features = explainer.explain(X, top_n=top_n_features)
        except Exception as e:
            print(f"[WARN] SHAP explanation failed: {e}")

        # Step 8: Evasion signals — raw feature values from extractor
        evasion_signals = {
            name: features.get(name, 0)
            for name in EVASION_FEATURE_NAMES
        }

        # Step 9: Build result
        result = {
            "dynamic_probability": round(dynamic_prob, 4),
            "top_features":        top_features,
            "evasion_signals":     evasion_signals,
            "scan_time_ms":        int((time.time() - t_start) * 1000),
            "mode":                "dynamic",
            "skipped":             False,
        }

        # Step 9b: Cache (exclude scan_time_ms — it changes each run)
        if file_hash:
            try:
                cacheable = {k: v for k, v in result.items()
                             if k != "scan_time_ms"}
                cache[file_hash] = cacheable
                _save_cache(cache)
                print(f"[CACHE] Result saved for {Path(file_path).name}")
            except Exception as e:
                print(f"[WARN] Cache save failed: {e}")

        # Step 10: Cleanup
        _cleanup_analysis(task_id)

        return result

    except TimeoutError as e:
        print(f"[TIMEOUT] {Path(file_path).name}: {e}")
        if task_id:
            _cleanup_analysis(task_id)
        return _skipped(str(e), t_start)

    except Exception as e:
        print(f"[ERROR] Dynamic pipeline failed for {Path(file_path).name}: {e}")
        traceback.print_exc()
        # Keep analysis folder on unexpected error for debugging
        if task_id:
            print(f"[INFO] Analysis folder kept: {CAPE_STORAGE / str(task_id)}")
        return _skipped(str(e), t_start)


# =============================================================================
# CONVENIENCE: score an existing report.json without CAPE
# =============================================================================

def run_from_report(
    report_path: str,
    top_n_features: int = 5,
) -> dict:
    """
    Run prediction on an already-existing report.json.
    No CAPE submission needed — useful for testing and debugging.

    Parameters
    ----------
    report_path    : path to report.json
    top_n_features : number of top SHAP features to return
    """
    t_start = time.time()

    if not MODEL_PKL.exists():
        return _skipped(f"Model not found: {MODEL_PKL}", t_start)

    try:
        with open(MODEL_PKL, "rb") as f:
            model = pickle.load(f)
        with open(FEATURES_JSON) as f:
            model_feature_names = json.load(f)
    except Exception as e:
        return _skipped(f"Could not load model: {e}", t_start)

    with open(report_path, errors="replace") as f:
        report = json.load(f)

    features     = extract_features(report)
    X            = _align_features(features, model_feature_names)
    dynamic_prob = float(model.predict_proba(X)[0][1])

    top_features = []
    try:
        explainer    = DynamicRuntimeShap(
            model_path=MODEL_PKL,
            feature_names=model_feature_names,
        )
        top_features = explainer.explain(X, top_n=top_n_features)
    except Exception as e:
        print(f"[WARN] SHAP failed: {e}")

    evasion_signals = {
        name: features.get(name, 0)
        for name in EVASION_FEATURE_NAMES
    }

    return {
        "dynamic_probability": round(dynamic_prob, 4),
        "top_features":        top_features,
        "evasion_signals":     evasion_signals,
        "scan_time_ms":        int((time.time() - t_start) * 1000),
        "mode":                "from_report",
        "skipped":             False,
    }


# =============================================================================
# HELPERS
# =============================================================================

def _skipped(reason: str, t_start: float = None) -> dict:
    elapsed = int((time.time() - (t_start or time.time())) * 1000)
    return {
        "dynamic_probability": None,
        "top_features":        [],
        "evasion_signals":     {},
        "scan_time_ms":        elapsed,
        "mode":                "skipped",
        "skipped":             True,
        "skip_reason":         reason,
    }


# =============================================================================
# CLI TEST
# =============================================================================

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage:")
        print("  # Full pipeline (needs CAPE running)")
        print("  python dynamic_pipeline.py <path/to/file.exe>")
        print()
        print("  # Test on existing report (no CAPE needed)")
        print("  python dynamic_pipeline.py --report <path/to/report.json>")
        sys.exit(1)

    if sys.argv[1] == "--report":
        if len(sys.argv) < 3:
            print("Usage: python dynamic_pipeline.py --report <report.json>")
            sys.exit(1)
        print(f"Testing on existing report: {sys.argv[2]}")
        result = run_from_report(sys.argv[2])
    else:
        print(f"Running full dynamic pipeline: {sys.argv[1]}")
        result = run_dynamic_pipeline(sys.argv[1])

    # ── Print result ──────────────────────────────────────────────────────────
    print()
    print("=" * 55)
    print("  DYNAMIC PIPELINE RESULT")
    print("=" * 55)
    print(f"  Mode      : {result['mode']}")

    if result["skipped"]:
        print(f"  SKIPPED   : {result.get('skip_reason', '')}")
    else:
        prob    = result["dynamic_probability"]
        verdict = "MALWARE" if prob >= 0.5 else "BENIGN"
        conf    = prob if verdict == "MALWARE" else 1 - prob

        print(f"  Verdict   : {verdict}")
        print(f"  Prob      : {prob:.4f}  (confidence {conf:.1%})")
        print(f"  Scan time : {result['scan_time_ms']}ms")

        print(f"\n  Top {len(result['top_features'])} features:")
        for feat in result["top_features"]:
            direction = "↑ malware" if feat["impact"] > 0 else "↓ benign"
            print(f"    [{feat['impact']:+.3f}] {feat['feature']:<30} "
                  f"{direction}  —  {feat['reason']}")

        print(f"\n  Evasion signals:")
        active = {k: v for k, v in result["evasion_signals"].items()
                  if v and v != 0}
        if active:
            for name, val in active.items():
                print(f"    {name:<35} {val}")
        else:
            print("    (none detected)")

    print("=" * 55)