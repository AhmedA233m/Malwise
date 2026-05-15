"""
build_dynamic_dataset.py  —  Malwise Dynamic Dataset Builder
=============================================================
Reads all accepted report.json files from the curator output directory,
extracts 55 behavioral features from each using cape_feature_extractor.py,
and writes the final training CSV to data/processed/dynamic_dataset.csv.

This script is run ONCE after batch_curator.py finishes collecting reports.
It is NOT part of the runtime pipeline.

Input layout (produced by batch_curator.py)
-------------------------------------------
  data/curator_output/
      reports/
          benign/   <sha256>.json   ← accepted benign reports
          malware/  <sha256>.json   ← accepted malware reports

Output
------
  data/processed/dynamic_dataset.csv
      columns: sha256, label, + 55 feature columns
      label:   0 = benign, 1 = malware

Usage
-----
  python build_dynamic_dataset.py

  Optional flags:
    --reports-dir  PATH   override curator output reports directory
    --output       PATH   override output CSV path
    --verify              print summary statistics after building
"""

import argparse
import json
import sys
import traceback
from pathlib import Path

import pandas as pd

# ---------------------------------------------------------------------------
# Path setup — resolve relative to this file's location
# ---------------------------------------------------------------------------
THIS_FILE   = Path(__file__).resolve()
# src/malwise/dynamic_analysis/build_dynamic_dataset.py
# → src/malwise/ → src/ → project root
PROJECT_ROOT = THIS_FILE.parent.parent.parent

# Default paths
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "data" / "curator_output" / "reports"
DEFAULT_OUTPUT_CSV  = PROJECT_ROOT / "data" / "processed" / "dynamic_dataset.csv"

# ---------------------------------------------------------------------------
# Import the shared feature extractor
# ---------------------------------------------------------------------------
try:
    from cape_feature_extractor import (
        extract_features,
        FEATURE_NAMES,
    )
except ImportError:
    # Allow running from project root too
    sys.path.insert(0, str(THIS_FILE.parent))
    from cape_feature_extractor import extract_features, FEATURE_NAMES


# ---------------------------------------------------------------------------
# Core builder
# ---------------------------------------------------------------------------

def build_dataset(
    reports_dir: Path,
    output_csv: Path,
    verify: bool = True,
) -> pd.DataFrame:
    """
    Extract features from all reports and write dynamic_dataset.csv.

    Parameters
    ----------
    reports_dir : Path
        Directory containing benign/ and malware/ subdirectories.
    output_csv : Path
        Destination CSV path.
    verify : bool
        Print summary statistics after building.

    Returns
    -------
    pd.DataFrame
        The assembled dataset.
    """
    benign_dir  = reports_dir / "benign"
    malware_dir = reports_dir / "malware"

    # ── Validate ──────────────────────────────────────────────────────────────
    if not reports_dir.exists():
        print(f"[ERROR] Reports directory not found: {reports_dir}")
        print("  Run batch_curator.py first to collect reports.")
        sys.exit(1)

    benign_reports  = sorted(benign_dir.glob("*.json"))  if benign_dir.exists()  else []
    malware_reports = sorted(malware_dir.glob("*.json")) if malware_dir.exists() else []

    if not benign_reports and not malware_reports:
        print(f"[ERROR] No .json reports found in {reports_dir}")
        sys.exit(1)

    print(f"[INFO] Reports found:")
    print(f"  Benign  : {len(benign_reports)}")
    print(f"  Malware : {len(malware_reports)}")
    print(f"  Total   : {len(benign_reports) + len(malware_reports)}")
    print()

    # ── Process each report ───────────────────────────────────────────────────
    rows          = []
    errors        = []
    total         = len(benign_reports) + len(malware_reports)
    processed     = 0

    all_reports = (
        [(p, "benign",  0) for p in benign_reports] +
        [(p, "malware", 1) for p in malware_reports]
    )

    for report_path, label_str, label_int in all_reports:
        processed += 1
        sha256 = report_path.stem   # filename is the sha256 hash

        try:
            with open(report_path, errors="replace") as f:
                report = json.load(f)
        except json.JSONDecodeError as e:
            print(f"  [SKIP] {sha256[:16]}... — JSON parse error: {e}")
            errors.append((sha256, str(e)))
            continue
        except Exception as e:
            print(f"  [SKIP] {sha256[:16]}... — read error: {e}")
            errors.append((sha256, str(e)))
            continue

        try:
            features = extract_features(report)
        except Exception as e:
            print(f"  [SKIP] {sha256[:16]}... — feature extraction failed: {e}")
            print(f"         {traceback.format_exc()}")
            errors.append((sha256, str(e)))
            continue

        row = {
            "sha256": sha256,
            "label":  label_int,
            **features,
        }
        rows.append(row)

        # Progress indicator every 50 samples
        if processed % 50 == 0 or processed == total:
            b_done = sum(1 for r in rows if r["label"] == 0)
            m_done = sum(1 for r in rows if r["label"] == 1)
            print(f"  [{processed}/{total}] benign={b_done}  malware={m_done}  "
                  f"errors={len(errors)}")

    if not rows:
        print("[ERROR] No rows extracted — all reports failed.")
        sys.exit(1)

    # ── Assemble DataFrame ────────────────────────────────────────────────────
    # Column order: sha256, label, then features in canonical order
    col_order = ["sha256", "label"] + FEATURE_NAMES
    df = pd.DataFrame(rows, columns=col_order)

    # Sanity: all feature columns should be numeric
    for col in FEATURE_NAMES:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    # ── Save ──────────────────────────────────────────────────────────────────
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_csv, index=False)
    print(f"\n[SAVED] {output_csv}")
    print(f"        Shape: {df.shape[0]} rows × {df.shape[1]} columns")

    # ── Verify ────────────────────────────────────────────────────────────────
    if verify:
        _print_verification(df, errors)

    return df


def _print_verification(df: pd.DataFrame, errors: list):
    """Print dataset summary statistics for quick sanity checking."""
    benign  = df[df["label"] == 0]
    malware = df[df["label"] == 1]

    print("\n" + "=" * 60)
    print("  DATASET VERIFICATION")
    print("=" * 60)

    print(f"\n  Label distribution:")
    print(f"    Benign  (0): {len(benign):>5}  ({100*len(benign)/len(df):.1f}%)")
    print(f"    Malware (1): {len(malware):>5}  ({100*len(malware)/len(df):.1f}%)")
    print(f"    Total      : {len(df):>5}")
    print(f"    Errors     : {len(errors):>5}  (skipped)")

    print(f"\n  Missing values: {df[FEATURE_NAMES].isnull().sum().sum()}")
    print(f"  Feature columns: {len(FEATURE_NAMES)}")

    print(f"\n  Key feature means by class:")
    key_features = [
        "api_total_calls", "api_unique_calls", "proc_count",
        "proc_max_depth", "evade_score", "evade_injection_apis",
        "evade_sleep_calls", "malscore", "sig_count", "net_dns_count",
    ]
    print(f"    {'Feature':<30} {'Benign':>10} {'Malware':>10}")
    print(f"    {'-'*50}")
    for feat in key_features:
        if feat in df.columns:
            b_mean = benign[feat].mean()
            m_mean = malware[feat].mean()
            print(f"    {feat:<30} {b_mean:>10.2f} {m_mean:>10.2f}")

    print(f"\n  Evasion score distribution:")
    for label_str, subset in [("Benign", benign), ("Malware", malware)]:
        counts = subset["evade_score"].value_counts().sort_index()
        top5   = counts.head(6)
        print(f"    {label_str}:")
        for score, count in top5.items():
            bar = "█" * min(int(count / max(len(subset), 1) * 40), 40)
            print(f"      evade_score={int(score):>2}: {count:>4}  {bar}")

    print(f"\n  Samples with zero API calls (dead reports):")
    dead_b = (benign["api_total_calls"] == 0).sum()
    dead_m = (malware["api_total_calls"] == 0).sum()
    print(f"    Benign  dead: {dead_b}")
    print(f"    Malware dead: {dead_m}")
    if dead_b + dead_m > 0:
        print(f"    WARNING: {dead_b + dead_m} dead reports slipped through the gate.")
        print(f"             These should be removed before training.")

    print("\n" + "=" * 60)

    # Warn about class imbalance
    ratio = len(malware) / max(len(benign), 1)
    if ratio > 3:
        print(f"\n  WARNING: Class ratio is {ratio:.1f}:1 (malware:benign).")
        print(f"           Consider SMOTE or higher scale_pos_weight in training.")
    else:
        print(f"\n  Class ratio: {ratio:.1f}:1 — manageable with class weighting.")

    print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Build dynamic_dataset.csv from accepted CAPE reports."
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=DEFAULT_REPORTS_DIR,
        help=f"Directory containing benign/ and malware/ subdirs "
             f"(default: {DEFAULT_REPORTS_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_CSV,
        help=f"Output CSV path (default: {DEFAULT_OUTPUT_CSV})",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        default=True,
        help="Print verification statistics after building (default: True)",
    )
    args = parser.parse_args()

    print("=" * 60)
    print("  Malwise Dynamic Dataset Builder")
    print("=" * 60)
    print(f"  Reports dir : {args.reports_dir}")
    print(f"  Output CSV  : {args.output}")
    print("=" * 60)
    print()

    build_dataset(
        reports_dir=args.reports_dir,
        output_csv=args.output,
        verify=args.verify,
    )

    print("  Next step → run train_dynamic_model.py")
    print()


if __name__ == "__main__":
    main()