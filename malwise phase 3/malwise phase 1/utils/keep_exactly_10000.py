import os
import random
import shutil
from pathlib import Path

# ======================================================
# CONFIG
# ======================================================
BASE_DIR = Path(r"C:\Users\Hp\Desktop\University\Malwise-FYP\Malwise\data\raw")

USEFUL_BENIGN = BASE_DIR / "useful_benigns"
USEFUL_MALWARE = BASE_DIR / "useful_malwares"

BENIGN_EXTRA = BASE_DIR / "useful_benigns_extra"
MALWARE_EXTRA = BASE_DIR / "useful_malwares_extra"

KEEP_COUNT = 1000   # Number of files to keep

# ======================================================
# FUNCTION
# ======================================================
def keep_only_n_files(source_folder, extra_folder, keep_count):
    extra_folder.mkdir(parents=True, exist_ok=True)

    files = [f for f in source_folder.iterdir() if f.is_file()]
    total_files = len(files)

    print(f"\nProcessing folder: {source_folder}")
    print(f"Total files found: {total_files}")

    if total_files <= keep_count:
        print("Not enough files to move. Nothing to do.")
        return

    random.shuffle(files)

    files_to_keep = files[:keep_count]
    files_to_move = files[keep_count:]

    print(f"Keeping: {len(files_to_keep)} files")
    print(f"Moving : {len(files_to_move)} files")

    for file_path in files_to_move:
        destination = extra_folder / file_path.name

        # Handle duplicate names
        if destination.exists():
            stem = file_path.stem
            suffix = file_path.suffix
            counter = 1
            while True:
                new_dest = extra_folder / f"{stem}_{counter}{suffix}"
                if not new_dest.exists():
                    destination = new_dest
                    break
                counter += 1

        shutil.move(str(file_path), str(destination))

    print("Done.\n")

# ======================================================
# MAIN
# ======================================================
def main():
    keep_only_n_files(USEFUL_BENIGN, BENIGN_EXTRA, KEEP_COUNT)
    keep_only_n_files(USEFUL_MALWARE, MALWARE_EXTRA, KEEP_COUNT)

    print("All done.")
    print("Final dataset:")
    print(f"Useful benigns kept : {KEEP_COUNT}")
    print(f"Useful malwares kept: {KEEP_COUNT}")

if __name__ == "__main__":
    main()