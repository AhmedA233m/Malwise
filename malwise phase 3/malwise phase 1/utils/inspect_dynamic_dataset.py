import os
import csv
from pathlib import Path
from collections import Counter, defaultdict

# =========================================================
# PATH SETUP
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent   # dynamic_analysis -> Malwise

DATASET_ROOT = PROJECT_ROOT / "data" / "raw" / "dynamic_dataset"
BENIGN_DIR = DATASET_ROOT / "benign"
MALWARE_DIR = DATASET_ROOT / "malware"

OUTPUT_DIR = PROJECT_ROOT / "logs"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

CSV_OUTPUT = OUTPUT_DIR / "dynamic_feature_dataset.csv"
SUMMARY_OUTPUT = OUTPUT_DIR / "dynamic_feature_dataset_summary.txt"

# =========================================================
# IMPORTANT FOLDERS TO TRACK EXPLICITLY
# =========================================================
KNOWN_TOP_LEVEL_FOLDERS = [
    "aux",
    "binary",
    "browser",
    "CAPE",
    "curtain",
    "debugger",
    "evtx",
    "files",
    "htmldump",
    "logs",
    "memory",
    "procdump",
    "scripts",
    "shots",
    "sysmon",
    "tlsdump",
    "tracee",
]

KNOWN_TOP_LEVEL_FILES = [
    "analysis.log",
    "cuckoo.log",
    "files.json",
]

# =========================================================
# HELPERS
# =========================================================
def normalize_extension(filename: str) -> str:
    """
    Returns normalized file extension.
    Examples:
      a.exe   -> .exe
      a.JSON  -> .json
      noext   -> [no_ext]
      .gitignore -> [no_ext] or .gitignore? We keep suffix logic.
    """
    suffix = Path(filename).suffix.lower().strip()
    if suffix == "":
        return "[no_ext]"
    return suffix


def recursive_file_scan(sample_path: Path):
    """
    Recursively scans one sample and returns:
      - extension_counts: count of file extensions across all files in sample
      - folder_file_counts: count of files inside each top-level folder
      - top_level_folder_presence: whether top-level folder exists
      - top_level_file_presence: whether top-level file exists
      - total_recursive_files
    """
    extension_counts = Counter()
    folder_file_counts = {}
    top_level_folder_presence = {}
    top_level_file_presence = {}

    total_recursive_files = 0

    # Check known top-level folders
    for folder_name in KNOWN_TOP_LEVEL_FOLDERS:
        folder_path = sample_path / folder_name
        exists = folder_path.exists() and folder_path.is_dir()
        top_level_folder_presence[f"has_folder_{folder_name}"] = int(exists)

        if exists:
            count = 0
            for root, _, files in os.walk(folder_path):
                count += len(files)
            folder_file_counts[f"{folder_name}_file_count"] = count
        else:
            folder_file_counts[f"{folder_name}_file_count"] = 0

    # Check known top-level files
    for file_name in KNOWN_TOP_LEVEL_FILES:
        file_path = sample_path / file_name
        top_level_file_presence[f"has_file_{file_name.replace('.', '_')}"] = int(
            file_path.exists() and file_path.is_file()
        )

    # Scan all files recursively in sample
    for root, _, files in os.walk(sample_path):
        for file in files:
            total_recursive_files += 1
            ext = normalize_extension(file)
            extension_counts[ext] += 1

    return (
        extension_counts,
        folder_file_counts,
        top_level_folder_presence,
        top_level_file_presence,
        total_recursive_files,
    )


def collect_sample_dirs(class_dir: Path, class_label: str):
    if not class_dir.exists():
        print(f"[WARNING] Folder not found: {class_dir}")
        return []

    samples = [x for x in class_dir.iterdir() if x.is_dir()]
    samples = sorted(samples, key=lambda x: x.name)
    print(f"[INFO] Found {len(samples)} samples in {class_label}: {class_dir}")
    return samples


# =========================================================
# MAIN
# =========================================================
def main():
    print(f"[INFO] Project root: {PROJECT_ROOT}")
    print(f"[INFO] Dataset root: {DATASET_ROOT}")
    print(f"[INFO] Benign dir:   {BENIGN_DIR}")
    print(f"[INFO] Malware dir:  {MALWARE_DIR}")
    print()

    all_rows = []
    all_extensions_found = set()

    # Global summaries
    extension_presence_across_samples = Counter()
    extension_total_counts = Counter()
    folder_presence_across_samples = Counter()
    folder_nonempty_across_samples = Counter()
    folder_total_file_counts = defaultdict(list)

    class_dirs = [
        ("benign", BENIGN_DIR),
        ("malware", MALWARE_DIR),
    ]

    total_samples = 0

    for class_label, class_dir in class_dirs:
        sample_dirs = collect_sample_dirs(class_dir, class_label)

        for idx, sample_dir in enumerate(sample_dirs, start=1):
            (
                extension_counts,
                folder_file_counts,
                top_level_folder_presence,
                top_level_file_presence,
                total_recursive_files,
            ) = recursive_file_scan(sample_dir)

            row = {
                "class": class_label,
                "sample_name": sample_dir.name,
                "sample_path": str(sample_dir),
                "total_recursive_files": total_recursive_files,
            }

            # Add fixed folder presence + counts
            row.update(top_level_folder_presence)
            row.update(folder_file_counts)
            row.update(top_level_file_presence)

            # Add dynamic extension columns
            for ext, count in extension_counts.items():
                col_name = f"count_{ext}"
                row[col_name] = count
                all_extensions_found.add(ext)
                extension_total_counts[ext] += count

            # Track presence of ext across samples
            for ext in extension_counts.keys():
                extension_presence_across_samples[ext] += 1

            # Track folder summaries
            for folder_name in KNOWN_TOP_LEVEL_FOLDERS:
                has_col = f"has_folder_{folder_name}"
                count_col = f"{folder_name}_file_count"

                if row[has_col] == 1:
                    folder_presence_across_samples[folder_name] += 1

                if row[count_col] > 0:
                    folder_nonempty_across_samples[folder_name] += 1

                folder_total_file_counts[folder_name].append(row[count_col])

            all_rows.append(row)
            total_samples += 1

            if idx % 100 == 0:
                print(f"[INFO] Processed {idx} {class_label} samples...")

    if not all_rows:
        print("[ERROR] No samples found. Check your dataset paths.")
        return

    # Build final headers
    fixed_headers = [
        "class",
        "sample_name",
        "sample_path",
        "total_recursive_files",
    ]

    folder_presence_headers = [f"has_folder_{name}" for name in KNOWN_TOP_LEVEL_FOLDERS]
    folder_count_headers = [f"{name}_file_count" for name in KNOWN_TOP_LEVEL_FOLDERS]
    top_file_headers = [f"has_file_{name.replace('.', '_')}" for name in KNOWN_TOP_LEVEL_FILES]

    extension_headers = [f"count_{ext}" for ext in sorted(all_extensions_found)]

    headers = (
        fixed_headers
        + folder_presence_headers
        + folder_count_headers
        + top_file_headers
        + extension_headers
    )

    # Fill missing extension columns with 0
    for row in all_rows:
        for col in extension_headers:
            if col not in row:
                row[col] = 0

    # Save CSV
    with open(CSV_OUTPUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(all_rows)

    benign_count = sum(1 for r in all_rows if r["class"] == "benign")
    malware_count = sum(1 for r in all_rows if r["class"] == "malware")

    # Save summary report
    with open(SUMMARY_OUTPUT, "w", encoding="utf-8") as f:
        f.write("=====================================================\n")
        f.write("DYNAMIC FEATURE DATASET SUMMARY\n")
        f.write("=====================================================\n\n")
        f.write(f"Total samples: {total_samples}\n")
        f.write(f"Benign samples: {benign_count}\n")
        f.write(f"Malware samples: {malware_count}\n\n")

        f.write("---------- TOP-LEVEL FOLDER PRESENCE ----------\n")
        for folder_name in KNOWN_TOP_LEVEL_FOLDERS:
            f.write(
                f"{folder_name}: present in {folder_presence_across_samples[folder_name]}/{total_samples} samples\n"
            )

        f.write("\n---------- TOP-LEVEL FOLDER NON-EMPTY COUNTS ----------\n")
        for folder_name in KNOWN_TOP_LEVEL_FOLDERS:
            f.write(
                f"{folder_name}: non-empty in {folder_nonempty_across_samples[folder_name]}/{total_samples} samples\n"
            )

        f.write("\n---------- AVERAGE FILE COUNT PER TOP-LEVEL FOLDER ----------\n")
        for folder_name in KNOWN_TOP_LEVEL_FOLDERS:
            values = folder_total_file_counts[folder_name]
            avg_val = sum(values) / len(values) if values else 0
            min_val = min(values) if values else 0
            max_val = max(values) if values else 0
            f.write(
                f"{folder_name}: min={min_val}, max={max_val}, avg={avg_val:.2f}\n"
            )

        f.write("\n---------- FILE TYPE PRESENCE ACROSS SAMPLES ----------\n")
        for ext, sample_count in sorted(
            extension_presence_across_samples.items(),
            key=lambda x: (-x[1], x[0])
        ):
            f.write(f"{ext}: present in {sample_count}/{total_samples} samples\n")

        f.write("\n---------- TOTAL FILE TYPE COUNTS ----------\n")
        for ext, total_count in sorted(
            extension_total_counts.items(),
            key=lambda x: (-x[1], x[0])
        ):
            f.write(f"{ext}: total files = {total_count}\n")

        f.write("\n---------- CSV EXTENSION COLUMNS ----------\n")
        for ext in sorted(all_extensions_found):
            f.write(f"count_{ext}\n")

    print("\n[DONE] Dynamic feature dataset created successfully.")
    print(f"[SAVED] CSV:     {CSV_OUTPUT}")
    print(f"[SAVED] SUMMARY: {SUMMARY_OUTPUT}")


if __name__ == "__main__":
    main()