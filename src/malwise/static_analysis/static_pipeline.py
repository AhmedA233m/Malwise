import random
from pathlib import Path
from typing import List, Optional
from multiprocessing import Pool

import pandas as pd
from tqdm import tqdm

from malwise.static_analysis.feature_builder import FeatureBuilder


def process_single_file(args) -> dict:
    """
    Worker function for multiprocessing.
    Each process creates its own FeatureBuilder instance.
    """
    file_path, label = args
    builder = FeatureBuilder()
    return builder.build_features(file_path=file_path, label=label)


class StaticAnalysisPipeline:
    """
    Runs the full static feature extraction pipeline on malware and benign PE files
    and saves the resulting dataset to CSV.
    """

    def __init__(self, random_seed: int = 42, num_workers: int = 8):
        self.random_seed = random_seed
        self.num_workers = num_workers
        random.seed(self.random_seed)

    def _collect_files(self, folder_path: str, extensions: Optional[List[str]] = None) -> List[str]:
        """
        Recursively collect files from a folder, optionally filtering by extension.
        """
        folder = Path(folder_path)

        if not folder.exists():
            print(f"[StaticAnalysisPipeline] Folder not found: {folder_path}")
            return []

        allowed_exts = {ext.lower() for ext in extensions} if extensions else None

        all_files = []
        for file_path in folder.rglob("*"):
            if file_path.is_file():
                if allowed_exts:
                    if file_path.suffix.lower() in allowed_exts:
                        all_files.append(str(file_path))
                else:
                    all_files.append(str(file_path))

        return all_files

    def _sample_files(self, files: List[str], max_count: Optional[int] = None) -> List[str]:
        """
        Randomly sample files up to max_count.
        If max_count is None or larger than available files, return all files.
        """
        if max_count is None or max_count >= len(files):
            return files

        return random.sample(files, max_count)

    def _process_files(self, files: List[str], label: int) -> List[dict]:
        """
        Process a list of files using multiprocessing and return extracted feature rows.
        Shows progress bar with ETA.
        """
        rows = []

        label_name = "malware" if label == 1 else "benign"
        print(f"\nProcessing {len(files)} {label_name} files using {self.num_workers} workers...")

        task_args = [(file_path, label) for file_path in files]

        with Pool(processes=self.num_workers) as pool:
            progress_bar = tqdm(
                pool.imap(process_single_file, task_args, chunksize=20),
                total=len(files),
                desc=f"Extracting {label_name}",
                unit="file",
                dynamic_ncols=True
            )

            for row in progress_bar:
                rows.append(row)
                progress_bar.set_postfix({"processed": len(rows)})

        return rows

    def _process_until_target_valid(self, files: List[str], label: int, target_valid: int) -> List[dict]:
        """
        Process files until target_valid valid rows are collected.
        This avoids losing too much data due to invalid samples.
        """
        rows = []
        valid_rows = []

        label_name = "malware" if label == 1 else "benign"
        print(
            f"\nProcessing {label_name} files until {target_valid} valid samples "
            f"are collected using {self.num_workers} workers..."
        )

        task_args = [(file_path, label) for file_path in files]

        with Pool(processes=self.num_workers) as pool:
            progress_bar = tqdm(
                pool.imap(process_single_file, task_args, chunksize=20),
                total=len(files),
                desc=f"Extracting {label_name}",
                unit="file",
                dynamic_ncols=True
            )

            for row in progress_bar:
                rows.append(row)

                if row.get("is_valid", 0) == 1:
                    valid_rows.append(row)

                progress_bar.set_postfix({
                    "processed": len(rows),
                    "valid": len(valid_rows),
                    "target": target_valid
                })

                if len(valid_rows) >= target_valid:
                    progress_bar.close()
                    print(f"Reached target of {target_valid} valid {label_name} samples.")
                    break

        return valid_rows

    def run(
        self,
        malware_dir: str,
        benign_dir: str,
        output_csv_path: str,
        max_files_per_class: Optional[int] = None,
        target_valid_per_class: Optional[int] = None,
        extensions: Optional[List[str]] = None,
        only_valid: bool = True
    ) -> pd.DataFrame:
        """
        Run the full static analysis pipeline.

        Args:
            malware_dir (str): Path to malware folder
            benign_dir (str): Path to benign folder
            output_csv_path (str): Path to save CSV
            max_files_per_class (Optional[int]): Max raw files to process per class
            target_valid_per_class (Optional[int]): Target valid samples per class
            extensions (Optional[List[str]]): Allowed file extensions, e.g. ['.exe', '.dll']
            only_valid (bool): Keep only valid files in final dataset

        Returns:
            pd.DataFrame: Final extracted dataset
        """
        print("Collecting malware files...")
        malware_files = self._collect_files(malware_dir, extensions=extensions)

        print("Collecting benign files...")
        benign_files = self._collect_files(benign_dir, extensions=extensions)

        print(f"Found {len(malware_files)} malware files")
        print(f"Found {len(benign_files)} benign files")

        if len(malware_files) == 0:
            print("WARNING: No malware files found. Check extensions filter.")
        if len(benign_files) == 0:
            print("WARNING: No benign files found. Check extensions filter.")

        random.shuffle(malware_files)
        random.shuffle(benign_files)

        if target_valid_per_class is not None:
            malware_rows = self._process_until_target_valid(
                malware_files,
                label=1,
                target_valid=target_valid_per_class
            )
            benign_rows = self._process_until_target_valid(
                benign_files,
                label=0,
                target_valid=target_valid_per_class
            )
        else:
            # Old behavior if target_valid_per_class is not used
            if max_files_per_class is not None:
                malware_files = self._sample_files(malware_files, max_files_per_class)
                benign_files = self._sample_files(benign_files, max_files_per_class)
            else:
                balanced_count = min(len(malware_files), len(benign_files))
                malware_files = self._sample_files(malware_files, balanced_count)
                benign_files = self._sample_files(benign_files, balanced_count)

            print(f"\nUsing {len(malware_files)} malware files")
            print(f"Using {len(benign_files)} benign files")

            malware_rows = self._process_files(malware_files, label=1)
            benign_rows = self._process_files(benign_files, label=0)

        all_rows = malware_rows + benign_rows
        df = pd.DataFrame(all_rows)

        print(f"\nTotal rows before filtering: {len(df)}")

        if only_valid:
            df = df[df["is_valid"] == 1].copy()
            print(f"Total rows after filtering valid files: {len(df)}")

        malware_df = df[df["label"] == 1].copy()
        benign_df = df[df["label"] == 0].copy()

        print(f"Final malware rows: {len(malware_df)}")
        print(f"Final benign rows: {len(benign_df)}")

        balanced_count = min(len(malware_df), len(benign_df))

        if balanced_count == 0:
            print("ERROR: One class has zero valid samples after filtering.")
            return pd.DataFrame()

        malware_df = malware_df.sample(n=balanced_count, random_state=self.random_seed)
        benign_df = benign_df.sample(n=balanced_count, random_state=self.random_seed)

        df = pd.concat([malware_df, benign_df], ignore_index=True)

        print(f"Rows after final balancing: {len(df)}")
        print(f"Balanced class count: {balanced_count} per class")
        print("\nFinal label distribution:")
        print(df["label"].value_counts())

        # Shuffle final dataset
        df = df.sample(frac=1, random_state=self.random_seed).reset_index(drop=True)

        # Ensure output folder exists
        output_path = Path(output_csv_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        df.to_csv(output_path, index=False)
        print(f"\nDataset saved to: {output_csv_path}")

        return df