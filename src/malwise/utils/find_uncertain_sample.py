from pathlib import Path
from multiprocessing import Pool, cpu_count
from malwise.models.static_model.static_predict import StaticPredictor

LOW = 0.30
HIGH = 0.70

SEARCH_DIRS = [
    Path("/media/cape/windows/Users/Hp/Desktop/University/Malwise-FYP/raw/static_dataset/benign"),
    Path("/media/cape/windows/Users/Hp/Desktop/University/Malwise-FYP/raw/static_dataset/malware"),
]


def analyze_file(file_path):
    try:
        predictor = StaticPredictor()
        result = predictor.analyze_file(str(file_path))
        prob = float(result["probability"])

        if LOW < prob < HIGH:
            return (str(file_path), prob)

    except Exception:
        return None

    return None


def main():
    all_files = []

    for base in SEARCH_DIRS:
        if base.exists():
            print(f"Scanning: {base}")
            all_files.extend([f for f in base.rglob("*") if f.is_file()])

    print(f"\nTotal files to scan: {len(all_files)}")

    with Pool(cpu_count()) as pool:
        for result in pool.imap_unordered(analyze_file, all_files):
            if result:
                file_path, prob = result
                print("\nFOUND UNCERTAIN SAMPLE:")
                print(file_path)
                print(f"Probability: {prob:.4f}")
                pool.terminate()
                return

    print("No uncertain sample found.")


if __name__ == "__main__":
    main()