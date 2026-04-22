import os
import shutil
import hashlib
import pefile
from tqdm import tqdm

DEST_DIR = "data/raw/benign_clean"

SCAN_PATHS = [
    # r"C:\Windows\System32",
    # r"C:\Windows\SysWOW64",
    # r"C:\Program Files",
    # r"C:\Program Files (x86)",
    # r"C:\Users\Hp\AppData\Local\Programs",
    # r"C:\Users\Hp\Downloads",
    r"C:\Users\Hp\Desktop\PortableApps\PortableApps",
    # r"C:\Users\Hp\Documents",
]

SKIP_KEYWORDS = [
    r"Malwise\data\raw\malware",
    r"Malwise\data\raw\benign_clean",
    r"$Recycle.Bin",
    r"System Volume Information",
    r"\AppData\Local\Temp",
    r"\AppData\Roaming\Temp",
    r"\AppData\Temp",
    r"\Temp",
    r"\tmp",
    r"\.git",
    r"Windows Defender",
    r"quarantine",
]

VALID_EXTENSIONS = (
    ".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".com", ".msi"
)

MAX_FILES = 70000


def should_skip(path: str) -> bool:
    path_lower = os.path.normpath(path).lower()
    for keyword in SKIP_KEYWORDS:
        if os.path.normpath(keyword).lower() in path_lower:
            return True
    return False


def is_pe_file(file_path: str) -> bool:
    try:
        pe = pefile.PE(file_path, fast_load=True)
        pe.close()
        return True
    except Exception:
        return False


def get_file_hash(file_path: str, chunk_size: int = 8192):
    try:
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None


def load_existing_hashes():
    seen_hashes = set()

    if not os.path.exists(DEST_DIR):
        return seen_hashes

    existing_files = [
        os.path.join(DEST_DIR, f)
        for f in os.listdir(DEST_DIR)
        if os.path.isfile(os.path.join(DEST_DIR, f))
    ]

    print(f"[+] Loading hashes from existing benign_clean files: {len(existing_files)}")

    for file_path in tqdm(existing_files, desc="Hashing existing copied files"):
        file_hash = get_file_hash(file_path)
        if file_hash:
            seen_hashes.add(file_hash)

    return seen_hashes


def collect_candidate_files():
    all_files = []

    for base_path in SCAN_PATHS:
        if not os.path.exists(base_path):
            print(f"[!] Path does not exist, skipping: {base_path}")
            continue

        print(f"\n[+] Scanning: {base_path}")

        for root, dirs, files in os.walk(base_path, topdown=True):
            dirs[:] = [d for d in dirs if not should_skip(os.path.join(root, d))]

            if should_skip(root):
                continue

            for file in files:
                full_path = os.path.join(root, file)

                # Fast pre-filter by extension
                if not file.lower().endswith(VALID_EXTENSIONS):
                    continue

                all_files.append(full_path)

    return all_files


def get_start_index():
    if not os.path.exists(DEST_DIR):
        return 0

    return len([
        f for f in os.listdir(DEST_DIR)
        if os.path.isfile(os.path.join(DEST_DIR, f))
    ])


def filter_pe_files():
    os.makedirs(DEST_DIR, exist_ok=True)

    seen_hashes = load_existing_hashes()
    count = get_start_index()

    print(f"[+] Existing unique files in benign_clean: {count}")

    all_files = collect_candidate_files()
    print(f"\n[+] Total candidate files found for checking: {len(all_files)}")

    added_this_run = 0

    for file_path in tqdm(all_files, desc="Checking new PE files"):
        if count >= MAX_FILES:
            print(f"\n[+] Reached MAX_FILES limit: {MAX_FILES}")
            break

        try:
            if not os.path.isfile(file_path):
                continue

            if not is_pe_file(file_path):
                continue

            file_hash = get_file_hash(file_path)
            if file_hash is None:
                continue

            if file_hash in seen_hashes:
                continue

            seen_hashes.add(file_hash)

            original_name = os.path.basename(file_path)
            new_name = f"{count}_{original_name}"
            dest_path = os.path.join(DEST_DIR, new_name)

            shutil.copy2(file_path, dest_path)
            count += 1
            added_this_run += 1

        except PermissionError:
            continue
        except OSError:
            continue
        except Exception:
            continue

    print(f"\n[+] New files added in this run: {added_this_run}")
    print(f"[+] Total benign PE files now in benign_clean: {count}")


if __name__ == "__main__":
    filter_pe_files()