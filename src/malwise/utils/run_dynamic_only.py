#!/usr/bin/env python3
"""
run_dynamic_only.py

Demo runner for dynamic analysis only.

Usage:
    python run_dynamic_only.py <analysis_folder> [--project-root PATH] [--sample-name NAME]

Example:
    python run_dynamic_only.py "/home/cape/CAPEv2/storage/analyses/1000" --project-root .
    python run_dynamic_only.py "data/raw/dynamic_dataset/malware/sample_0001" --project-root .
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(description="Run dynamic analysis only on an existing CAPE/sample folder.")
    parser.add_argument("analysis_folder", help="Path to existing CAPE analysis folder or exported sample folder.")
    parser.add_argument("--project-root", default=".", help="Path to Malwise project root. Default: current directory")
    parser.add_argument("--sample-name", default="runtime_sample", help="Sample name for reporting.")
    parser.add_argument("--save-dir", default="results", help="Directory where JSON result will be saved.")
    return parser.parse_args()


def main():
    args = parse_args()

    project_root = Path(args.project_root).resolve()
    analysis_folder = Path(args.analysis_folder).resolve()
    save_dir = (project_root / args.save_dir).resolve()

    if not project_root.exists():
        raise FileNotFoundError(f"Project root not found: {project_root}")

    if not analysis_folder.exists() or not analysis_folder.is_dir():
        raise FileNotFoundError(f"Analysis folder not found or not a directory: {analysis_folder}")

    sys.path.insert(0, str(project_root))

    try:
        from malwise.dynamic_analysis.dynamic_pipeline import DynamicPipeline
    except Exception as e:
        raise ImportError(
            "Could not import dynamic_analysis.dynamic_pipeline.DynamicPipeline.\n"
            "Make sure this script is placed/run with the correct project root.\n"
            f"Original error: {e}"
        ) from e

    shap_explanation = None

    pipeline = DynamicPipeline()
    result = pipeline.analyze_existing_analysis(str(analysis_folder), sample_name=args.sample_name)

    try:
        from malwise.models.dynamic_model.dynamic_runtime_shap import DynamicRuntimeShap
        explainer = DynamicRuntimeShap()
        shap_explanation = explainer.explain(result["features"])
    except Exception as e:
        shap_explanation = {
            "warning": "Runtime SHAP could not be generated.",
            "details": str(e),
        }

    probability = float(result["dynamic_probability"])
    prediction_int = int(result["dynamic_prediction"])
    prediction_label = "malware" if prediction_int == 1 else "benign"

    feature_row = result["features"].iloc[0].to_dict()
    feature_row = {k: float(v) if hasattr(v, "__float__") else v for k, v in feature_row.items()}

    payload = {
        "analysis_type": "dynamic_only",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "analysis_path": str(analysis_folder),
        "sample_name": args.sample_name,
        "dynamic_prediction": prediction_int,
        "dynamic_label": prediction_label,
        "dynamic_probability": probability,
        "top_runtime_shap": shap_explanation,
        "features_used_for_model": feature_row,
    }

    save_dir.mkdir(parents=True, exist_ok=True)
    safe_name = args.sample_name.replace(" ", "_")
    out_path = save_dir / f"dynamic_only_{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print("=" * 60)
    print("DYNAMIC ANALYSIS RESULT")
    print("=" * 60)
    print(f"Analysis folder      : {analysis_folder}")
    print(f"Sample name          : {args.sample_name}")
    print(f"Prediction label     : {prediction_label}")
    print(f"Malware probability  : {probability:.6f}")
    print(f"Saved JSON result    : {out_path}")
    print("=" * 60)

    if isinstance(shap_explanation, list):
        print("\nTop runtime SHAP features:")
        for i, item in enumerate(shap_explanation[:10], start=1):
            feature = item.get("feature", "unknown")
            value = item.get("value", 0)
            shap_value = item.get("shap_value", 0)
            print(f"{i:02d}. {feature} | value={value} | shap={shap_value}")
    else:
        print("\nRuntime SHAP note:")
        print(shap_explanation)


if __name__ == "__main__":
    main()
