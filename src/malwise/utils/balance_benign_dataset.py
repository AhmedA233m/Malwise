import os
import shutil
import random


def get_files(folder):
    return [
        os.path.join(folder, f)
        for f in os.listdir(folder)
        if os.path.isfile(os.path.join(folder, f))
    ]


def balance_benign_with_malware(malware_folder, benign_folder):
    malware_files = get_files(malware_folder)
    benign_files = get_files(benign_folder)

    malware_count = len(malware_files)
    benign_count = len(benign_files)

    print(f"Malware PE files: {malware_count}")
    print(f"Benign PE files: {benign_count}")

    if benign_count <= malware_count:
        print("Benign files are already less than or equal to malware files. No need to move.")
        return

    # Randomly select benign files to KEEP
    benign_keep = set(random.sample(benign_files, malware_count))

    # Folder to move extra benign files
    extra_folder = os.path.join(os.path.dirname(benign_folder), "benign_extra")
    os.makedirs(extra_folder, exist_ok=True)

    moved = 0

    for file_path in benign_files:
        if file_path not in benign_keep:
            file_name = os.path.basename(file_path)
            dest_path = os.path.join(extra_folder, file_name)
            shutil.move(file_path, dest_path)
            moved += 1

    print("\n===== BENIGN DATASET BALANCING REPORT =====")
    print(f"Malware count: {malware_count}")
    print(f"Benign kept: {malware_count}")
    print(f"Benign moved to benign_extra: {moved}")


if __name__ == "__main__":
    malware_folder = "data/raw/malware"
    benign_folder = "data/raw/benign"

    balance_benign_with_malware(malware_folder, benign_folder)