import os
import shutil
import random

random.seed(42)  # reproducible selection

def select_subset(source_folder, dest_folder, num_samples):
    if not os.path.exists(source_folder):
        raise FileNotFoundError(f"Source folder not found: {source_folder}")

    os.makedirs(dest_folder, exist_ok=True)

    files = [
        f for f in os.listdir(source_folder)
        if os.path.isfile(os.path.join(source_folder, f))
    ]

    if len(files) < num_samples:
        raise ValueError(
            f"Not enough files in {source_folder}. Found {len(files)}, need {num_samples}."
        )

    selected = random.sample(files, num_samples)

    for file_name in selected:
        src = os.path.join(source_folder, file_name)
        dst = os.path.join(dest_folder, file_name)
        shutil.copy2(src, dst)

    print(f"Copied {num_samples} files from {source_folder} to {dest_folder}")


if __name__ == "__main__":
    select_subset("data/raw/malware", "data/dynamic_subset/malware", 1000)
    select_subset("data/raw/benign", "data/dynamic_subset/benign", 1000)