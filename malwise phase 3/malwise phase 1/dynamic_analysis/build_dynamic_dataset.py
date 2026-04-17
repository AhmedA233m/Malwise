import os
import csv
from pathlib import Path
from collections import Counter

import pandas as pd

try:
    from bson import decode_file_iter
except ImportError:
    print("[ERROR] Missing bson package.")
    print("Install inside venv with: pip install pymongo")
    raise

# =========================================================
# PATHS
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent

DATASET_ROOT = PROJECT_ROOT / "data" / "raw" / "dynamic_dataset"
BENIGN_DIR = DATASET_ROOT / "benign"
MALWARE_DIR = DATASET_ROOT / "malware"

ARTIFACT_CSV = PROJECT_ROOT / "logs" / "dynamic_feature_dataset.csv"

OUTPUT_DIR = PROJECT_ROOT / "data" / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_CSV = OUTPUT_DIR / "dynamic_behavior_features.csv"
SUMMARY_TXT = PROJECT_ROOT / "logs" / "dynamic_behavior_features_summary.txt"

# =========================================================
# CATEGORIES DISCOVERED FROM YOUR BSON LOGS
# =========================================================
DISCOVERED_CATEGORIES = [
    "system",
    "process",
    "registry",
    "filesystem",
    "misc",
    "threading",
    "__notification__",
    "synchronization",
    "device",
    "hooking",
    "network",
    "crypto",
    "com",
    "windows",
    "services",
]

# safer column names
CATEGORY_TO_COLUMN = {
    "system": "cat_system",
    "process": "cat_process",
    "registry": "cat_registry",
    "filesystem": "cat_filesystem",
    "misc": "cat_misc",
    "threading": "cat_threading",
    "__notification__": "cat_notification",
    "synchronization": "cat_synchronization",
    "device": "cat_device",
    "hooking": "cat_hooking",
    "network": "cat_network",
    "crypto": "cat_crypto",
    "com": "cat_com",
    "windows": "cat_windows",
    "services": "cat_services",
}

# =========================================================
# HELPERS
# =========================================================
def find_bson_files(sample_path: Path):
    matches = []
    for root, _, files in os.walk(sample_path):
        for file in files:
            if file.lower().endswith(".bson"):
                matches.append(Path(root) / file)
    return sorted(matches)


def extract_category_counts_from_sample(sample_path: Path):
    """
    Parse all .bson files in one sample and count category field occurrences.
    """
    category_counts = Counter()
    total_bson_docs = 0
    bson_file_count = 0
    bad_bson_files = 0

    bson_files = find_bson_files(sample_path)

    for bson_path in bson_files:
        bson_file_count += 1
        try:
            with open(bson_path, "rb") as f:
                for doc in decode_file_iter(f):
                    total_bson_docs += 1
                    category = doc.get("category")
                    if category is not None:
                        category_counts[str(category)] += 1
        except Exception:
            bad_bson_files += 1

    return {
        "bson_file_count_parsed": bson_file_count,
        "total_bson_docs": total_bson_docs,
        "bad_bson_files": bad_bson_files,
        "category_counts": category_counts,
    }


def collect_sample_dirs(class_dir: Path):
    if not class_dir.exists():
        return []
    return sorted([x for x in class_dir.iterdir() if x.is_dir()], key=lambda x: x.name)


# =========================================================
# MAIN
# =========================================================
def main():
    print("[INFO] Loading artifact feature dataset...")
    artifact_df = pd.read_csv(ARTIFACT_CSV)

    # Use sample_name as key
    artifact_map = {}
    for _, row in artifact_df.iterrows():
        artifact_map[row["sample_name"]] = row.to_dict()

    print(f"[INFO] Artifact rows loaded: {len(artifact_map)}")

    all_rows = []

    total_samples = 0
    samples_with_bson = 0
    total_bson_docs_global = 0
    total_bad_bson_files = 0
    global_category_counter = Counter()

    for class_label, class_dir in [("benign", BENIGN_DIR), ("malware", MALWARE_DIR)]:
        sample_dirs = collect_sample_dirs(class_dir)
        print(f"[INFO] Found {len(sample_dirs)} {class_label} samples")

        for idx, sample_dir in enumerate(sample_dirs, start=1):
            total_samples += 1
            sample_name = sample_dir.name

            parsed = extract_category_counts_from_sample(sample_dir)
            category_counts = parsed["category_counts"]

            if parsed["bson_file_count_parsed"] > 0:
                samples_with_bson += 1

            total_bson_docs_global += parsed["total_bson_docs"]
            total_bad_bson_files += parsed["bad_bson_files"]
            global_category_counter.update(category_counts)

            # start with identifiers
            row = {
                "sample_name": sample_name,
                "class": class_label,
                "has_behavior_log": 1 if parsed["bson_file_count_parsed"] > 0 else 0,
                "bson_file_count_parsed": parsed["bson_file_count_parsed"],
                "total_bson_docs": parsed["total_bson_docs"],
                "bad_bson_files": parsed["bad_bson_files"],
            }

            # add discovered category counts
            for category in DISCOVERED_CATEGORIES:
                col = CATEGORY_TO_COLUMN[category]
                row[col] = category_counts.get(category, 0)

            # add "other category" count in case unseen categories exist
            known_total = sum(category_counts.get(cat, 0) for cat in DISCOVERED_CATEGORIES)
            row["cat_other"] = sum(category_counts.values()) - known_total

            # merge selected artifact features from previous CSV if available
            artifact_row = artifact_map.get(sample_name)
            if artifact_row is not None:
                artifact_columns_to_keep = [
                    "total_recursive_files",
                    "aux_file_count",
                    "CAPE_file_count",
                    "debugger_file_count",
                    "files_file_count",
                    "logs_file_count",
                    "procdump_file_count",
                    "count_.bson",
                    "count_.json",
                    "count_.log",
                    "count_[no_ext]",
                    "has_file_analysis_log",
                    "has_file_cuckoo_log",
                    "has_file_files_json",
                ]

                for col in artifact_columns_to_keep:
                    row[col] = artifact_row.get(col, 0)
            else:
                # fallback zeros if missing
                fallback_cols = [
                    "total_recursive_files",
                    "aux_file_count",
                    "CAPE_file_count",
                    "debugger_file_count",
                    "files_file_count",
                    "logs_file_count",
                    "procdump_file_count",
                    "count_.bson",
                    "count_.json",
                    "count_.log",
                    "count_[no_ext]",
                    "has_file_analysis_log",
                    "has_file_cuckoo_log",
                    "has_file_files_json",
                ]
                for col in fallback_cols:
                    row[col] = 0

            all_rows.append(row)

            if idx % 100 == 0:
                print(f"[INFO] Processed {idx} {class_label} samples...")

    # =========================================================
    # SAVE DATASET
    # =========================================================
    df = pd.DataFrame(all_rows)

    # Put columns in clean order
    ordered_cols = [
        "sample_name",
        "class",
        "has_behavior_log",
        "bson_file_count_parsed",
        "total_bson_docs",
        "bad_bson_files",
        "cat_system",
        "cat_process",
        "cat_registry",
        "cat_filesystem",
        "cat_misc",
        "cat_threading",
        "cat_notification",
        "cat_synchronization",
        "cat_device",
        "cat_hooking",
        "cat_network",
        "cat_crypto",
        "cat_com",
        "cat_windows",
        "cat_services",
        "cat_other",
        "total_recursive_files",
        "aux_file_count",
        "CAPE_file_count",
        "debugger_file_count",
        "files_file_count",
        "logs_file_count",
        "procdump_file_count",
        "count_.bson",
        "count_.json",
        "count_.log",
        "count_[no_ext]",
        "has_file_analysis_log",
        "has_file_cuckoo_log",
        "has_file_files_json",
    ]

    df = df[ordered_cols]
    df.to_csv(OUTPUT_CSV, index=False)

    # =========================================================
    # SAVE SUMMARY
    # =========================================================
    benign_count = (df["class"] == "benign").sum()
    malware_count = (df["class"] == "malware").sum()

    with open(SUMMARY_TXT, "w", encoding="utf-8") as f:
        f.write("=====================================================\n")
        f.write("DYNAMIC BEHAVIOR FEATURE DATASET SUMMARY\n")
        f.write("=====================================================\n\n")

        f.write(f"Total samples: {total_samples}\n")
        f.write(f"Benign samples: {benign_count}\n")
        f.write(f"Malware samples: {malware_count}\n")
        f.write(f"Samples with BSON/behavior logs: {samples_with_bson}\n")
        f.write(f"Total BSON documents parsed: {total_bson_docs_global}\n")
        f.write(f"Total bad BSON files: {total_bad_bson_files}\n\n")

        f.write("---------- CATEGORY TOTAL COUNTS ----------\n")
        for cat, count in global_category_counter.most_common():
            f.write(f"{cat}: {count}\n")

        f.write("\n---------- DATASET COLUMNS ----------\n")
        for col in df.columns:
            f.write(f"{col}\n")

        f.write("\n---------- NON-ZERO SAMPLE COUNTS PER CATEGORY COLUMN ----------\n")
        category_cols = [CATEGORY_TO_COLUMN[c] for c in DISCOVERED_CATEGORIES] + ["cat_other"]
        for col in category_cols:
            nonzero = int((df[col] > 0).sum())
            f.write(f"{col}: {nonzero}/{total_samples}\n")

        f.write("\n---------- AVERAGE VALUES OF MAIN FEATURES ----------\n")
        main_numeric_cols = [
            "bson_file_count_parsed",
            "total_bson_docs",
            "cat_system",
            "cat_process",
            "cat_registry",
            "cat_filesystem",
            "cat_network",
            "cat_services",
            "files_file_count",
            "logs_file_count",
            "procdump_file_count",
            "CAPE_file_count",
        ]
        for col in main_numeric_cols:
            f.write(f"{col}: {df[col].mean():.4f}\n")

    print("\n[DONE] Dynamic behavior feature dataset created successfully.")
    print(f"[SAVED] Dataset: {OUTPUT_CSV}")
    print(f"[SAVED] Summary: {SUMMARY_TXT}")


if __name__ == "__main__":
    main()