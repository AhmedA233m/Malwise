import os
import json
from pathlib import Path
from collections import Counter, defaultdict

# Try importing BSON decoder
try:
    from bson import decode_file_iter
except ImportError:
    print("[ERROR] Missing bson package.")
    print("Install it with:")
    print("    pip install pymongo")
    raise

# =========================================================
# PATH SETUP
# =========================================================
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent

DATASET_ROOT = PROJECT_ROOT / "data" / "raw" / "dynamic_dataset"
BENIGN_DIR = DATASET_ROOT / "benign"
MALWARE_DIR = DATASET_ROOT / "malware"

OUTPUT_DIR = PROJECT_ROOT / "logs"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

SUMMARY_TXT = OUTPUT_DIR / "bson_discovery_summary.txt"
TOP_KEYS_JSON = OUTPUT_DIR / "bson_top_keys.json"
TOP_APIS_JSON = OUTPUT_DIR / "bson_top_apis.json"
TOP_CATEGORIES_JSON = OUTPUT_DIR / "bson_top_categories.json"

# =========================================================
# SETTINGS
# =========================================================
MAX_SAMPLES_PER_CLASS = 100     # change later if needed
MAX_BSON_FILES_PER_SAMPLE = 10  # avoid overloading early
MAX_DOCS_PER_BSON = 2000        # inspect enough docs but not endless


# =========================================================
# HELPERS
# =========================================================
def find_bson_files(sample_path: Path):
    """
    Find all .bson files inside a sample, especially in logs/.
    """
    matches = []
    for root, _, files in os.walk(sample_path):
        for file in files:
            if file.lower().endswith(".bson"):
                matches.append(Path(root) / file)
    return sorted(matches)


def safe_get(d, key, default=None):
    return d[key] if isinstance(d, dict) and key in d else default


def flatten_keys(obj, prefix="", out=None):
    """
    Recursively collect nested keys for schema discovery.
    Example:
      {"a":{"b":1}, "c":2} -> ["a", "a.b", "c"]
    """
    if out is None:
        out = set()

    if isinstance(obj, dict):
        for k, v in obj.items():
            new_key = f"{prefix}.{k}" if prefix else str(k)
            out.add(new_key)
            flatten_keys(v, new_key, out)

    elif isinstance(obj, list):
        # inspect list items a little
        for item in obj[:5]:
            flatten_keys(item, prefix + "[]", out)

    return out


def inspect_bson_file(bson_path: Path, global_stats: dict):
    """
    Read BSON documents and update counters.
    """
    docs_read = 0

    try:
        with open(bson_path, "rb") as f:
            for doc in decode_file_iter(f):
                docs_read += 1
                global_stats["total_docs"] += 1

                # top-level and nested keys
                all_keys = flatten_keys(doc)
                for key in all_keys:
                    global_stats["key_counter"][key] += 1

                # common likely fields
                api_name = safe_get(doc, "api")
                category = safe_get(doc, "category")
                status = safe_get(doc, "status")
                process_name = safe_get(doc, "process_name")
                process_id = safe_get(doc, "pid")
                timestamp = safe_get(doc, "time")

                if api_name is not None:
                    global_stats["api_counter"][str(api_name)] += 1

                if category is not None:
                    global_stats["category_counter"][str(category)] += 1

                if status is not None:
                    global_stats["status_counter"][str(status)] += 1

                if process_name is not None:
                    global_stats["process_name_counter"][str(process_name)] += 1

                if process_id is not None:
                    global_stats["pid_seen"] += 1

                if timestamp is not None:
                    global_stats["time_seen"] += 1

                # some argument-level discovery
                arguments = safe_get(doc, "arguments")
                if isinstance(arguments, dict):
                    for arg_name in arguments.keys():
                        global_stats["argument_key_counter"][str(arg_name)] += 1

                # count docs that have certain likely fields
                for field in ["api", "category", "arguments", "return", "status", "time", "pid", "process_name"]:
                    if field in doc:
                        global_stats["field_presence_counter"][field] += 1

                if docs_read >= MAX_DOCS_PER_BSON:
                    break

    except Exception as e:
        global_stats["bad_files"].append((str(bson_path), str(e)))

    return docs_read


def collect_sample_dirs(class_dir: Path, class_label: str):
    if not class_dir.exists():
        print(f"[WARNING] Missing folder: {class_dir}")
        return []

    samples = [x for x in class_dir.iterdir() if x.is_dir()]
    samples = sorted(samples, key=lambda x: x.name)
    print(f"[INFO] Found {len(samples)} {class_label} samples")
    return samples[:MAX_SAMPLES_PER_CLASS]


# =========================================================
# MAIN
# =========================================================
def main():
    print("[INFO] Starting BSON discovery...")
    print(f"[INFO] Dataset root: {DATASET_ROOT}")
    print(f"[INFO] Max samples/class: {MAX_SAMPLES_PER_CLASS}")
    print(f"[INFO] Max BSON/sample: {MAX_BSON_FILES_PER_SAMPLE}")
    print(f"[INFO] Max docs/BSON: {MAX_DOCS_PER_BSON}")
    print()

    global_stats = {
        "total_samples_checked": 0,
        "samples_with_bson": 0,
        "total_bson_files": 0,
        "total_docs": 0,

        "key_counter": Counter(),
        "api_counter": Counter(),
        "category_counter": Counter(),
        "status_counter": Counter(),
        "process_name_counter": Counter(),
        "argument_key_counter": Counter(),
        "field_presence_counter": Counter(),

        "pid_seen": 0,
        "time_seen": 0,

        "bson_path_counter": Counter(),
        "bad_files": [],
    }

    for class_label, class_dir in [("benign", BENIGN_DIR), ("malware", MALWARE_DIR)]:
        sample_dirs = collect_sample_dirs(class_dir, class_label)

        for idx, sample_dir in enumerate(sample_dirs, start=1):
            global_stats["total_samples_checked"] += 1

            bson_files = find_bson_files(sample_dir)

            if bson_files:
                global_stats["samples_with_bson"] += 1

            # limit per sample for discovery stage
            bson_files = bson_files[:MAX_BSON_FILES_PER_SAMPLE]

            for bson_path in bson_files:
                global_stats["total_bson_files"] += 1
                rel_parent = str(bson_path.parent.relative_to(sample_dir))
                global_stats["bson_path_counter"][rel_parent] += 1
                inspect_bson_file(bson_path, global_stats)

            if idx % 20 == 0:
                print(f"[INFO] Processed {idx} {class_label} samples...")

    # Save JSON summaries
    with open(TOP_KEYS_JSON, "w", encoding="utf-8") as f:
        json.dump(global_stats["key_counter"].most_common(200), f, indent=2)

    with open(TOP_APIS_JSON, "w", encoding="utf-8") as f:
        json.dump(global_stats["api_counter"].most_common(200), f, indent=2)

    with open(TOP_CATEGORIES_JSON, "w", encoding="utf-8") as f:
        json.dump(global_stats["category_counter"].most_common(200), f, indent=2)

    # Save text summary
    with open(SUMMARY_TXT, "w", encoding="utf-8") as f:
        f.write("=====================================================\n")
        f.write("BSON DISCOVERY SUMMARY\n")
        f.write("=====================================================\n\n")

        f.write(f"Samples checked: {global_stats['total_samples_checked']}\n")
        f.write(f"Samples with BSON: {global_stats['samples_with_bson']}\n")
        f.write(f"BSON files inspected: {global_stats['total_bson_files']}\n")
        f.write(f"Total BSON documents read: {global_stats['total_docs']}\n\n")

        f.write("---------- COMMON BSON PARENT LOCATIONS ----------\n")
        for path, count in global_stats["bson_path_counter"].most_common(20):
            f.write(f"{path}: {count}\n")

        f.write("\n---------- MOST COMMON TOP/NESTED KEYS ----------\n")
        for key, count in global_stats["key_counter"].most_common(100):
            f.write(f"{key}: {count}\n")

        f.write("\n---------- MOST COMMON API NAMES ----------\n")
        if global_stats["api_counter"]:
            for api, count in global_stats["api_counter"].most_common(100):
                f.write(f"{api}: {count}\n")
        else:
            f.write("No 'api' field found.\n")

        f.write("\n---------- MOST COMMON CATEGORIES ----------\n")
        if global_stats["category_counter"]:
            for cat, count in global_stats["category_counter"].most_common(100):
                f.write(f"{cat}: {count}\n")
        else:
            f.write("No 'category' field found.\n")

        f.write("\n---------- MOST COMMON ARGUMENT KEYS ----------\n")
        if global_stats["argument_key_counter"]:
            for arg, count in global_stats["argument_key_counter"].most_common(100):
                f.write(f"{arg}: {count}\n")
        else:
            f.write("No 'arguments' dict keys found.\n")

        f.write("\n---------- COMMON PROCESS NAMES ----------\n")
        if global_stats["process_name_counter"]:
            for proc, count in global_stats["process_name_counter"].most_common(50):
                f.write(f"{proc}: {count}\n")
        else:
            f.write("No 'process_name' field found.\n")

        f.write("\n---------- COMMON FIELD PRESENCE ----------\n")
        for field, count in global_stats["field_presence_counter"].most_common():
            f.write(f"{field}: {count}\n")

        f.write("\n---------- ERRORS ----------\n")
        if global_stats["bad_files"]:
            for path, err in global_stats["bad_files"][:50]:
                f.write(f"{path} -> {err}\n")
        else:
            f.write("No read errors.\n")

    print("\n[DONE] BSON discovery completed.")
    print(f"[SAVED] Summary:        {SUMMARY_TXT}")
    print(f"[SAVED] Top keys JSON:  {TOP_KEYS_JSON}")
    print(f"[SAVED] Top APIs JSON:  {TOP_APIS_JSON}")
    print(f"[SAVED] Top cats JSON:  {TOP_CATEGORIES_JSON}")


if __name__ == "__main__":
    main()