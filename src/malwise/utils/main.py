import time
from datetime import timedelta

from malwise.static_analysis.static_pipeline import StaticAnalysisPipeline


def run_sample():
    pipeline = StaticAnalysisPipeline(num_workers=8)

    start_time = time.time()

    df = pipeline.run(
        malware_dir="data/raw/malware",
        benign_dir="data/raw/benign",
        output_csv_path="data/processed/static_dataset_sample.csv",
        target_valid_per_class=200,
        extensions=None,
        only_valid=True
    )

    end_time = time.time()
    total_time = timedelta(seconds=int(end_time - start_time))

    print("\n===== SAMPLE RUN COMPLETED =====")
    print("Dataset shape:", df.shape)
    print("Total time taken:", total_time)
    print(df.head())


def run_full():
    pipeline = StaticAnalysisPipeline(num_workers=8)

    start_time = time.time()

    df = pipeline.run(
        malware_dir="data/raw/malware",
        benign_dir="data/raw/benign",
        output_csv_path="data/processed/static_dataset.csv",
        target_valid_per_class=23345,
        extensions=None,
        only_valid=True
    )

    end_time = time.time()
    total_time = timedelta(seconds=int(end_time - start_time))

    print("\n===== FULL RUN COMPLETED =====")
    print("Dataset shape:", df.shape)
    print("Total time taken:", total_time)
    print(df.head())


if __name__ == "__main__":
    MODE = "full"  # change to "full" later

    print("Starting static analysis pipeline...")
    print(f"Mode: {MODE}")

    if MODE == "sample":
        run_sample()
    elif MODE == "full":
        run_full()
    else:
        print("Invalid MODE. Use 'sample' or 'full'.")