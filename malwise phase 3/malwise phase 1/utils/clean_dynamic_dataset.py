import shutil
from pathlib import Path

# =========================================================
# PATH SETUP
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent
DATASET_ROOT = PROJECT_ROOT / "data" / "raw" / "dynamic_dataset"

BENIGN_DIR = DATASET_ROOT / "benign"
MALWARE_DIR = DATASET_ROOT / "malware"

# =========================================================
# FOLDERS TO DELETE
# =========================================================
FOLDERS_TO_DELETE = [
    "memory",
    "shots",
    "sysmon",
    "tlsdump",
    "tracee",
    "browser",
    "evtx",
    "scripts",
    "curtain",
    "htmldump",
    "binary",
]

# =========================================================
# MAIN CLEANING FUNCTION
# =========================================================
def clean_samples(class_dir, class_name):
    if not class_dir.exists():
        print(f"[WARNING] Missing folder: {class_dir}")
        return

    samples = [x for x in class_dir.iterdir() if x.is_dir()]
    print(f"[INFO] Cleaning {len(samples)} samples in {class_name}")

    for i, sample in enumerate(samples, start=1):
        for folder in FOLDERS_TO_DELETE:
            folder_path = sample / folder
            if folder_path.exists() and folder_path.is_dir():
                try:
                    shutil.rmtree(folder_path)
                except Exception as e:
                    print(f"[ERROR] Could not delete {folder_path}: {e}")

        if i % 100 == 0:
            print(f"[INFO] Cleaned {i} samples in {class_name}")

    print(f"[DONE] Finished cleaning {class_name}")


def main():
    print("[START] Cleaning dynamic dataset...")
    clean_samples(BENIGN_DIR, "benign")
    clean_samples(MALWARE_DIR, "malware")
    print("[DONE] Dataset cleaning complete.")


if __name__ == "__main__":
    main()