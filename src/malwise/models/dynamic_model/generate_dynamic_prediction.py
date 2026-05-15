"""
generate_dynamic_prediction.py  —  Malwise Dynamic Prediction CLI
==================================================================
Standalone script for generating predictions on existing report.json
files without needing CAPE running. Useful for:

  - Testing the model on already-collected reports
  - Batch-scoring reports from curator_output/
  - Debugging feature extraction issues
  - Verifying model performance on specific samples

Usage
-----
  # Score a single report
  python generate_dynamic_prediction.py report.json

  # Score all reports in curator output
  python generate_dynamic_prediction.py --all

  # Score all and save to CSV
  python generate_dynamic_prediction.py --all --output predictions.csv

  # Verbose: show all feature values
  python generate_dynamic_prediction.py report.json --verbose
"""

import argparse
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd

# ── Paths ─────────────────────────────────────────────────────────────────────
THIS_FILE    = Path(__file__).resolve()
MODEL_DIR    = THIS_FILE.parent
PROJECT_ROOT = MODEL_DIR.parent.parent.parent   # src/

MODEL_PKL     = MODEL_DIR / "dynamic_model.pkl"
FEATURES_JSON = MODEL_DIR / "dynamic_feature_columns.json"

REPORTS_BENIGN  = PROJECT_ROOT / "data" / "curator_output" / "reports" / "benign"
REPORTS_MALWARE = PROJECT_ROOT / "data" / "curator_output" / "reports" / "malware"

# ── Import shared extractor ───────────────────────────────────────────────────
sys.path.insert(0, str(PROJECT_ROOT / "malwise" / "dynamic_analysis"))
from cape_feature_extractor import extract_features, FEATURE_NAMES


# =============================================================================
# CORE PREDICTION FUNCTION
# =============================================================================

def predict_from_report(
    report_path: str | Path,
    model,
    feature_names: list[str],
    threshold: float = 0.50,
    verbose: bool = False,
) -> dict:
    """
    Extract features from report.json and generate a prediction.

    Parameters
    ----------
    report_path : str | Path
    model       : loaded XGBoost model
    feature_names : list of feature names in model order
    threshold   : decision threshold
    verbose     : if True, print all non-zero feature values

    Returns
    -------
    dict with prediction results
    """
    report_path = Path(report_path)

    with open(report_path, errors="replace") as f:
        report = json.load(f)

    features = extract_features(report)

    # Align to model feature order
    X = np.array(
        [float(features.get(name, 0)) for name in feature_names],
        dtype=np.float32,
    ).reshape(1, -1)

    prob = float(model.predict_proba(X)[0][1])
    pred = int(prob >= threshold)

    if verbose:
        print(f"\n  Non-zero features:")
        for i, name in enumerate(feature_names):
            val = X[0, i]
            if val != 0:
                print(f"    {name:<35} {val:.4f}")

    return {
        "report":      report_path.name,
        "sha256":      report_path.stem,
        "probability": round(prob, 4),
        "prediction":  pred,
        "verdict":     "malware" if pred == 1 else "benign",
    }


# =============================================================================
# BATCH SCORING
# =============================================================================

def score_all_reports(
    model,
    feature_names: list[str],
    threshold: float = 0.50,
) -> pd.DataFrame:
    """
    Score all accepted reports from curator output.
    Returns DataFrame with predictions and true labels.
    """
    rows = []

    for label_str, label_int, reports_dir in [
        ("benign",  0, REPORTS_BENIGN),
        ("malware", 1, REPORTS_MALWARE),
    ]:
        if not reports_dir.exists():
            print(f"  [WARN] {reports_dir} not found — skipping {label_str}")
            continue

        reports = list(reports_dir.glob("*.json"))
        print(f"  Scoring {len(reports)} {label_str} reports...")

        for rp in reports:
            try:
                result = predict_from_report(rp, model, feature_names, threshold)
                result["true_label"]     = label_int
                result["true_label_str"] = label_str
                result["correct"]        = int(result["prediction"] == label_int)
                rows.append(result)
            except Exception as e:
                print(f"    [SKIP] {rp.name}: {e}")

    return pd.DataFrame(rows)


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Generate dynamic model predictions on report.json files."
    )
    parser.add_argument(
        "report", nargs="?",
        help="Path to a single report.json file."
    )
    parser.add_argument(
        "--all", action="store_true",
        help="Score all reports in curator_output/reports/"
    )
    parser.add_argument(
        "--output", type=str, default=None,
        help="Save batch results to this CSV path."
    )
    parser.add_argument(
        "--threshold", type=float, default=0.50,
        help="Decision threshold (default: 0.50)"
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Print all non-zero feature values."
    )
    args = parser.parse_args()

    if not args.report and not args.all:
        parser.print_help()
        sys.exit(1)

    # ── Load model ─────────────────────────────────────────────────────────────
    if not MODEL_PKL.exists():
        print(f"[ERROR] Model not found: {MODEL_PKL}")
        print("  Run train_dynamic_model.py first.")
        sys.exit(1)

    print(f"[INFO] Loading model from {MODEL_PKL}...")
    with open(MODEL_PKL, "rb") as f:
        model = pickle.load(f)

    with open(FEATURES_JSON) as f:
        feature_names = json.load(f)

    print(f"[INFO] Model loaded. Features: {len(feature_names)}")
    print(f"[INFO] Threshold: {args.threshold}")
    print()

    # ── Single report ──────────────────────────────────────────────────────────
    if args.report:
        rp = Path(args.report)
        if not rp.exists():
            print(f"[ERROR] File not found: {rp}")
            sys.exit(1)

        result = predict_from_report(
            rp, model, feature_names,
            threshold=args.threshold,
            verbose=args.verbose,
        )

        print("=" * 55)
        print("  PREDICTION RESULT")
        print("=" * 55)
        print(f"  Report      : {result['report']}")
        print(f"  Probability : {result['probability']:.4f}")
        print(f"  Verdict     : {result['verdict'].upper()}")
        print("=" * 55)
        return

    # ── Batch scoring ──────────────────────────────────────────────────────────
    if args.all:
        print("Scoring all reports in curator output...")
        df = score_all_reports(model, feature_names, args.threshold)

        if df.empty:
            print("[ERROR] No reports found.")
            sys.exit(1)

        # Summary
        total   = len(df)
        correct = df["correct"].sum()
        acc     = correct / total

        mal_rows = df[df["true_label"] == 1]
        ben_rows = df[df["true_label"] == 0]

        mal_recall = (
            mal_rows["correct"].sum() / len(mal_rows)
            if len(mal_rows) > 0 else 0
        )
        ben_recall = (
            ben_rows["correct"].sum() / len(ben_rows)
            if len(ben_rows) > 0 else 0
        )

        print()
        print("=" * 55)
        print("  BATCH SCORING RESULTS")
        print("=" * 55)
        print(f"  Total samples   : {total}")
        print(f"  Correct         : {correct} ({acc:.1%})")
        print(f"  Malware recall  : {mal_recall:.4f}")
        print(f"  Benign  recall  : {ben_recall:.4f}")
        print()

        # Show misclassified samples
        wrong = df[df["correct"] == 0]
        if len(wrong) > 0:
            print(f"  Misclassified ({len(wrong)}):")
            for _, row in wrong.iterrows():
                print(f"    {row['sha256'][:20]}...  "
                      f"true={row['true_label_str']}  "
                      f"pred={row['verdict']}  "
                      f"prob={row['probability']:.3f}")
        else:
            print("  No misclassifications.")

        print("=" * 55)

        if args.output:
            out_path = Path(args.output)
            df.to_csv(out_path, index=False)
            print(f"\n[SAVED] {out_path}")


if __name__ == "__main__":
    main()