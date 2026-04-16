import os
import shutil
import pefile
import math
from pathlib import Path

# =========================================================
# CONFIG
# =========================================================
BASE_DIR = Path(r"C:\Users\Hp\Desktop\University\Malwise-FYP\Malwise\data\raw")

INPUT_FOLDERS = {
    "benign": "benign",
    "benign_extra": "benign_extra",
    "malware": "malware",
    "malware_extra": "malware_extra",
}

OUTPUT_BENIGN = BASE_DIR / "useful_benigns"
OUTPUT_MALWARE = BASE_DIR / "useful_malwares"

MIN_FILE_SIZE = 10 * 1024      # 10 KB
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100 MB

# If True, files are copied. If False, files are moved.
COPY_MODE = True

# =========================================================
# INTERESTING APIS / KEYWORDS FOR DYNAMIC ANALYSIS
# =========================================================
INTERESTING_API_KEYWORDS = {
    # Network
    "socket", "connect", "wsastartup", "recv", "send", "internetopen",
    "internetopenurl", "internetconnect", "httprequest", "urlopen",
    "winhttpopen", "winhttpsendrequest", "dnsquery",

    # Process / execution
    "createprocess", "shellexecute", "winexec", "loadlibrary",
    "getprocaddress", "createremotethread", "openprocess",

    # Memory / injection
    "virtualalloc", "virtualallocex", "writeprocessmemory",
    "readprocessmemory", "ntunmapviewofsection", "setwindowshookex",

    # File activity
    "createfile", "writefile", "readfile", "copyfile", "movefile",
    "deletefile", "gettempfilename",

    # Registry
    "regopenkey", "regcreatekey", "regsetvalue", "regsetvalueex",
    "regdeletevalue", "regdeletekey",

    # Persistence / service / startup
    "createservice", "startservice", "openservice",

    # Anti-analysis / suspicious
    "isdebuggerpresent", "checkremotedebuggerpresent",
    "outputdebugstring", "gettickcount", "queryperformancecounter",
}

SUSPICIOUS_SECTION_NAMES = {
    ".upx", "upx0", "upx1", ".aspack", ".packed", ".adata", ".boom"
}

# =========================================================
# HELPERS
# =========================================================
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1

    entropy = 0.0
    length = len(data)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def get_imported_apis(pe):
    apis = set()
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return apis

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name:
                try:
                    api_name = imp.name.decode(errors="ignore").lower()
                    apis.add(api_name)
                except Exception:
                    pass
    return apis


def is_dll(pe):
    return bool(pe.FILE_HEADER.Characteristics & 0x2000)


def is_driver(pe):
    # Common heuristic: drivers often import ntoskrnl/hal and are native/system level.
    driver_libs = {"ntoskrnl.exe", "hal.dll", "ndis.sys", "wdm.sys"}
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode(errors="ignore").lower()
                if dll_name in driver_libs:
                    return True
    except Exception:
        pass
    return False


def has_entry_point(pe):
    try:
        return pe.OPTIONAL_HEADER.AddressOfEntryPoint != 0
    except Exception:
        return False


def has_interesting_imports(imports_set):
    for api in imports_set:
        for keyword in INTERESTING_API_KEYWORDS:
            if keyword in api:
                return True
    return False


def suspicious_section_score(pe):
    score = 0

    try:
        for section in pe.sections:
            name = section.Name.decode(errors="ignore").strip("\x00").lower()
            data = section.get_data()[:4096]  # only sample first part for speed
            entropy = shannon_entropy(data)

            if name in SUSPICIOUS_SECTION_NAMES:
                score += 2

            if entropy >= 7.2:
                score += 1

            # Section with raw size but odd executable characteristics can also hint packing
            if section.SizeOfRawData > 0 and entropy >= 7.0:
                score += 1
    except Exception:
        pass

    return score


def is_gui_or_console_exe(pe):
    try:
        # 2 = GUI, 3 = CUI (console)
        return pe.OPTIONAL_HEADER.Subsystem in [2, 3]
    except Exception:
        return False


def is_useful_for_dynamic_analysis(file_path):
    """
    Returns:
        (True/False, reason_string)
    """
    try:
        file_size = os.path.getsize(file_path)

        if file_size < MIN_FILE_SIZE:
            return False, "too_small"

        if file_size > MAX_FILE_SIZE:
            return False, "too_large"

        pe = pefile.PE(file_path, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
            ]
        )

        if is_dll(pe):
            return False, "dll"

        if is_driver(pe):
            return False, "driver"

        if not has_entry_point(pe):
            return False, "no_entry_point"

        if not is_gui_or_console_exe(pe):
            return False, "not_gui_or_console_exe"

        imports_set = get_imported_apis(pe)
        if len(imports_set) == 0:
            return False, "no_imports"

        interesting_imports = has_interesting_imports(imports_set)
        section_score = suspicious_section_score(pe)

        # Main heuristic
        # Keep file if:
        #   - interesting imports, OR
        #   - suspicious section score is high, OR
        #   - enough imports to suggest real runtime behavior
        if interesting_imports:
            return True, "interesting_imports"

        if section_score >= 2:
            return True, "suspicious_sections_or_entropy"

        if len(imports_set) >= 15:
            return True, "sufficient_runtime_api_surface"

        return False, "low_dynamic_value"

    except pefile.PEFormatError:
        return False, "not_pe"
    except Exception as e:
        return False, f"error: {str(e)}"


def ensure_folder(path: Path):
    path.mkdir(parents=True, exist_ok=True)


def safe_copy_or_move(src: Path, dst: Path):
    if dst.exists():
        stem = dst.stem
        suffix = dst.suffix
        counter = 1
        while True:
            new_dst = dst.with_name(f"{stem}_{counter}{suffix}")
            if not new_dst.exists():
                dst = new_dst
                break
            counter += 1

    if COPY_MODE:
        shutil.copy2(src, dst)
    else:
        shutil.move(str(src), str(dst))


def process_folder(input_folder: Path, output_folder: Path, category_name: str):
    total = 0
    kept = 0
    skipped = 0
    reasons_count = {}

    ensure_folder(output_folder)

    for root, _, files in os.walk(input_folder):
        for file_name in files:
            total += 1
            src_path = Path(root) / file_name

            keep, reason = is_useful_for_dynamic_analysis(str(src_path))
            reasons_count[reason] = reasons_count.get(reason, 0) + 1

            if keep:
                dst_path = output_folder / file_name
                safe_copy_or_move(src_path, dst_path)
                kept += 1
                print(f"[KEPT]    {src_path.name}  -->  {reason}")
            else:
                skipped += 1
                print(f"[SKIPPED] {src_path.name}  -->  {reason}")

    print("\n" + "=" * 60)
    print(f"SUMMARY FOR {category_name}")
    print("=" * 60)
    print(f"Total scanned : {total}")
    print(f"Kept          : {kept}")
    print(f"Skipped       : {skipped}")
    print("Reasons:")
    for reason, count in sorted(reasons_count.items(), key=lambda x: x[0]):
        print(f"  {reason}: {count}")
    print("=" * 60 + "\n")


def main():
    ensure_folder(OUTPUT_BENIGN)
    ensure_folder(OUTPUT_MALWARE)

    benign_sources = [
        BASE_DIR / INPUT_FOLDERS["benign"],
        BASE_DIR / INPUT_FOLDERS["benign_extra"],
    ]

    malware_sources = [
        BASE_DIR / INPUT_FOLDERS["malware"],
        BASE_DIR / INPUT_FOLDERS["malware_extra"],
    ]

    print("\nProcessing BENIGN sources...\n")
    for folder in benign_sources:
        if folder.exists():
            process_folder(folder, OUTPUT_BENIGN, f"BENIGN SOURCE: {folder.name}")
        else:
            print(f"[WARNING] Folder not found: {folder}")

    print("\nProcessing MALWARE sources...\n")
    for folder in malware_sources:
        if folder.exists():
            process_folder(folder, OUTPUT_MALWARE, f"MALWARE SOURCE: {folder.name}")
        else:
            print(f"[WARNING] Folder not found: {folder}")

    print("Done.")
    print(f"Useful benign files are in:  {OUTPUT_BENIGN}")
    print(f"Useful malware files are in: {OUTPUT_MALWARE}")


if __name__ == "__main__":
    main()