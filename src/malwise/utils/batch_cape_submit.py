"""
batch_cape_submit.py  —  Malwise Dynamic Dataset Expander
==========================================================
Submits new benign and malware samples to CAPE, extracts behavioral
features from each report.json, and saves to a new CSV ready to
merge with the existing dynamic_dataset.csv.

Usage
─────
  python3 batch_cape_submit.py
  python3 batch_cape_submit.py --benign-count 500 --malware-count 500
  python3 batch_cape_submit.py --benign-count 100 --malware-count 100  # test run

Output
──────
  /home/cape/Malwise/src/malwise/data/processed/dynamic_dataset_new.csv
  /home/cape/Malwise/src/malwise/data/processed/dynamic_dataset_expanded.csv
"""

import os
import re
import sys
import json
import time
import random
import hashlib
import argparse
import subprocess
import traceback
from pathlib import Path
from datetime import datetime
from collections import defaultdict

import pandas as pd

# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
BENIGN_SOURCE  = Path("/media/cape/windows/Users/Hp/Desktop/University/"
                      "Malwise-FYP/raw/static_dataset/benign/useful_benigns_extra")
MALWARE_SOURCE = Path("/media/cape/windows/Users/Hp/Desktop/University/"
                      "Malwise-FYP/raw/static_dataset/malware/useful_malwares_extra")

EXISTING_DATASET = Path("/home/cape/Malwise/src/malwise/data/processed/dynamic_dataset.csv")
NEW_DATASET      = Path("/home/cape/Malwise/src/malwise/data/processed/dynamic_dataset_new.csv")
EXPANDED_DATASET = Path("/home/cape/Malwise/src/malwise/data/processed/dynamic_dataset_expanded.csv")
PROGRESS_LOG     = Path("/home/cape/Malwise/src/malwise/logs/batch_cape_progress.jsonl")
FAILED_LOG       = Path("/home/cape/Malwise/src/malwise/logs/batch_cape_failed.txt")

CAPE_ROOT    = Path("/home/cape/CAPEv2")
CAPE_PYTHON  = CAPE_ROOT / "venv" / "bin" / "python3"
CAPE_SUBMIT  = CAPE_ROOT / "utils" / "submit.py"
CAPE_PROCESS = CAPE_ROOT / "utils" / "process.py"
CAPE_STORAGE = CAPE_ROOT / "storage" / "analyses"

# Analysis settings
ANALYSIS_TIMEOUT  = 300   # seconds to wait for CAPE sandbox
POLL_INTERVAL     = 10    # seconds between status checks
SETTLE_CHECKS     = 2     # stable polls before considering done
RANDOM_SEED       = 42

# ─────────────────────────────────────────────────────────────────────────────
# FEATURE EXTRACTION  (copied from dynamic_pipeline.py)
# ─────────────────────────────────────────────────────────────────────────────
LOLBINS = {
    'rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'wmic.exe',
    'certutil.exe', 'bitsadmin.exe', 'powershell.exe',
}
EVASION_VM_KEYWORDS = [
    'vbox', 'virtualbox', 'vmware', 'qemu', 'xen', 'hyperv',
    'sandboxie', 'sbiectrl', 'cuckoo', 'cape',
]
EVASION_USERNAME_APIS = {
    'GetUserNameA', 'GetUserNameW', 'GetComputerNameA',
    'GetComputerNameW', 'NtQuerySystemInformation',
}
SUSPICIOUS_STRINGS = [
    'cmd.exe', 'powershell', 'http://', 'https://',
    'CreateRemoteThread', 'kernel32',
]


def _safe_float(x, default=0.0):
    try:
        return float(x)
    except (ValueError, TypeError):
        return default


def _safe_int(x, default=0):
    try:
        val = int(x)
        return min(val, 86_400_000)  # cap at 24hrs in ms
    except (ValueError, TypeError, OverflowError):
        return default


def _flatten(field_value):
    if not field_value:
        return []
    result = []
    for item in field_value:
        if isinstance(item, str):
            result.append(item)
        elif isinstance(item, list) and len(item) >= 2:
            val = item[-1]
            if isinstance(val, str):
                result.append(val)
        elif isinstance(item, dict):
            val = item.get('value') or item.get('path') or item.get('name', '')
            if isinstance(val, str):
                result.append(val)
    return result


def extract_features(report_path: Path, task_id: int, label: str) -> dict:
    with open(report_path, 'r', errors='replace') as fh:
        report = json.load(fh)

    f = {'task_id': task_id, 'label': label}

    behavior  = report.get('behavior', {}) or {}
    processes = behavior.get('processes', []) or []

    f['proc_count']        = len(processes)
    proc_names             = [(p.get('process_name') or '') for p in processes]
    f['proc_unique_names'] = len(set(proc_names))

    pid_to_ppid = {p.get('process_id'): p.get('parent_id') for p in processes}

    def depth(pid, seen=None):
        if seen is None: seen = set()
        if pid in seen or pid not in pid_to_ppid: return 0
        seen.add(pid)
        ppid = pid_to_ppid.get(pid)
        return 1 + depth(ppid, seen) if ppid else 1

    f['proc_max_depth'] = max([depth(p.get('process_id')) for p in processes] + [0])

    suspicious_parents = 0
    for p in processes:
        pname        = (p.get('process_name') or '').lower()
        ppid         = p.get('parent_id')
        parent       = next((x for x in processes if x.get('process_id') == ppid), None)
        pname_parent = ((parent.get('process_name') if parent else '') or '').lower()
        office = {'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe'}
        if pname_parent in office and pname in {'powershell.exe', 'cmd.exe', 'wscript.exe'}:
            suspicious_parents += 1
        if 'notepad' in pname_parent and pname in {'powershell.exe', 'cmd.exe'}:
            suspicious_parents += 1
    f['proc_suspicious_parents'] = suspicious_parents

    proc_names_lower            = [n.lower() for n in proc_names]
    f['proc_powershell_count']  = sum(1 for n in proc_names_lower if 'powershell' in n)
    f['proc_cmd_count']         = sum(1 for n in proc_names_lower if n == 'cmd.exe')
    f['proc_script_host_count'] = sum(1 for n in proc_names_lower
                                      if n in {'wscript.exe', 'cscript.exe'})
    f['proc_living_off_land_count'] = sum(1 for n in proc_names_lower if n in LOLBINS)

    all_calls = []
    for p in processes:
        all_calls.extend(p.get('calls', []) or [])

    f['api_total_calls']    = len(all_calls)
    api_names               = [(c.get('api') or '') for c in all_calls]
    f['api_unique_calls']   = len(set(api_names))
    f['api_calls_per_proc'] = len(all_calls) / max(len(processes), 1)

    api_counter = defaultdict(int)
    for name in api_names:
        api_counter[name] += 1

    f['api_virtualallocex_count']     = (api_counter.get('NtAllocateVirtualMemory', 0) +
                                         api_counter.get('VirtualAllocEx', 0))
    f['api_writeprocessmemory_count'] = api_counter.get('WriteProcessMemory', 0)
    f['api_createremotethread_count'] = (api_counter.get('CreateRemoteThread', 0) +
                                         api_counter.get('NtCreateThreadEx', 0))
    f['api_setwindowshookex_count']   = (api_counter.get('SetWindowsHookExA', 0) +
                                         api_counter.get('SetWindowsHookExW', 0))
    f['api_ntmapviewofsection_count'] = api_counter.get('NtMapViewOfSection', 0)
    f['api_isdebuggerpresent_count']  = api_counter.get('IsDebuggerPresent', 0)
    f['api_cryptencrypt_count']       = (api_counter.get('CryptEncrypt', 0) +
                                         api_counter.get('BCryptEncrypt', 0))
    f['api_cryptdecrypt_count']       = (api_counter.get('CryptDecrypt', 0) +
                                         api_counter.get('BCryptDecrypt', 0))
    f['api_regsetvalueex_count']      = (api_counter.get('RegSetValueExA', 0) +
                                         api_counter.get('RegSetValueExW', 0))
    f['api_createservice_count']      = (api_counter.get('CreateServiceA', 0) +
                                         api_counter.get('CreateServiceW', 0))

    summary       = behavior.get('summary', {}) or {}
    files_created = _flatten(summary.get('write_files',  []))
    files_deleted = _flatten(summary.get('delete_files', []))
    files_read    = _flatten(summary.get('read_files',   []))
    files_all     = _flatten(summary.get('files',        []))

    f['fs_files_created']   = len(files_created)
    f['fs_files_deleted']   = len(files_deleted)
    f['fs_files_modified']  = len(files_created)

    all_paths = files_created + files_deleted + files_read + files_all
    f['fs_files_in_temp']     = sum(1 for p in all_paths if isinstance(p, str) and
                                    ('\\Temp\\' in p or '\\temp\\' in p))
    f['fs_files_in_appdata']  = sum(1 for p in all_paths if isinstance(p, str) and
                                    'AppData' in p)
    f['fs_files_in_startup']  = sum(1 for p in all_paths if isinstance(p, str) and
                                    ('Startup' in p or 'startup' in p))
    f['fs_files_in_system32'] = sum(1 for p in all_paths if isinstance(p, str) and
                                    ('System32' in p or 'system32' in p))

    extensions = set()
    for path in all_paths:
        if isinstance(path, str) and '.' in path:
            ext = path.rsplit('.', 1)[-1].lower()
            if len(ext) <= 5:
                extensions.add(ext)
    f['fs_unique_extensions'] = len(extensions)
    f['fs_executable_drops']  = sum(1 for p in files_created if isinstance(p, str) and
                                    p.lower().endswith(('.exe', '.dll', '.scr')))

    reg_read   = _flatten(summary.get('read_keys',   []))
    reg_write  = _flatten(summary.get('write_keys',  []))
    reg_delete = _flatten(summary.get('delete_keys', []))

    f['reg_keys_read']              = len(reg_read)
    f['reg_keys_written']           = len(reg_write)
    f['reg_keys_deleted']           = len(reg_delete)
    f['reg_run_key_writes']         = sum(1 for k in reg_write if isinstance(k, str) and
                                          ('CurrentVersion\\Run' in k or 'RunOnce' in k))
    f['reg_uac_modifications']      = sum(1 for k in reg_write if isinstance(k, str) and
                                          ('EnableLUA' in k or 'ConsentPromptBehavior' in k))
    f['reg_security_modifications'] = sum(1 for k in reg_write if isinstance(k, str) and
                                          ('Windows Defender' in k or 'SecurityCenter' in k
                                           or 'Firewall' in k))
    f['reg_browser_modifications']  = sum(1 for k in reg_write if isinstance(k, str) and
                                          ('Chrome' in k or 'Mozilla' in k
                                           or 'Internet Explorer' in k))

    f['evade_vm_artifact_checks']  = sum(1 for k in reg_read if isinstance(k, str) and
                                         any(kw in k.lower() for kw in EVASION_VM_KEYWORDS))
    f['evade_username_checks']     = sum(api_counter.get(a, 0) for a in EVASION_USERNAME_APIS)

    sleep_calls = [c for c in all_calls if c.get('api') in {'Sleep', 'NtDelayExecution'}]
    f['evade_sleep_calls_count']   = len(sleep_calls)

    sleep_total = 0
    for c in sleep_calls:
        args = c.get('arguments', [])
        if isinstance(args, list):
            for a in args:
                if isinstance(a, dict) and a.get('name') in {'Milliseconds', 'DelayInterval'}:
                    sleep_total += _safe_int(a.get('value', 0))
        elif isinstance(args, dict):
            for k in ('Milliseconds', 'DelayInterval'):
                if k in args:
                    sleep_total += _safe_int(args[k])
    f['evade_sleep_total_duration'] = sleep_total

    f['evade_timing_checks']       = sum(api_counter.get(a, 0) for a in
                                         ['GetTickCount', 'QueryPerformanceCounter', 'GetSystemTime'])
    f['evade_process_enumeration'] = sum(api_counter.get(a, 0) for a in
                                         ['CreateToolhelp32Snapshot', 'Process32First',
                                          'Process32Next', 'EnumProcesses'])

    info     = report.get('info', {}) or {}
    duration = _safe_float(info.get('duration', 0))

    evasion_signals = [
        f['evade_vm_artifact_checks'] > 0,
        f['evade_username_checks'] > 0,
        f['evade_sleep_total_duration'] > 30000,
        f['evade_timing_checks'] > 5,
        f['evade_process_enumeration'] > 0,
        duration > 0 and duration < 10,
        f['api_total_calls'] < 100 and duration > 0 and duration < 10,
        f['api_isdebuggerpresent_count'] > 0,
    ]
    f['evade_score'] = sum(evasion_signals) / len(evasion_signals)

    target    = ((report.get('target', {}) or {}).get('file', {}) or {})
    f['bin_size'] = _safe_int(target.get('size', 0))

    pe        = target.get('pe', {}) or {}
    if not pe:
        pe = target

    sections  = pe.get('sections', []) or []
    entropies = [_safe_float(s.get('entropy', 0))
                 for s in sections if isinstance(s, dict)]

    f['bin_entropy_avg']              = sum(entropies) / max(len(entropies), 1) if entropies else 0.0
    f['bin_entropy_max']              = max(entropies) if entropies else 0.0
    exports = pe.get('exports', []) or []
    f['bin_exports_count']            = len(exports) if isinstance(exports, list) else 0
    strings = target.get('strings', []) or []
    f['bin_strings_suspicious_count'] = sum(1 for s in strings if isinstance(s, str) and
                                            any(k in s for k in SUSPICIOUS_STRINGS))
    f['bin_is_packed_indicator']      = int(f['bin_entropy_max'] > 7.0)

    return f


# ─────────────────────────────────────────────────────────────────────────────
# VALIDATION
# ─────────────────────────────────────────────────────────────────────────────
def has_behavioral_data(report_path: Path, task_id: int) -> bool:
    try:
        with open(report_path) as f:
            report = json.load(f)

        processes = report.get("behavior", {}).get("processes", [])
        logs_path = CAPE_STORAGE / str(task_id) / "logs"

        if len(processes) == 0 and not logs_path.exists():
            return False

        all_calls = []
        for p in processes:
            all_calls.extend(p.get("calls", []) or [])

        summary  = report.get("behavior", {}).get("summary", {}) or {}
        has_data = (
            len(all_calls) > 0
            or len(summary.get("write_files", [])) > 0
            or len(summary.get("read_keys",   [])) > 0
            or len(summary.get("write_keys",  [])) > 0
        )
        return has_data
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# CAPE HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def submit_to_cape(file_path: Path) -> int:
    cmd    = [str(CAPE_PYTHON), str(CAPE_SUBMIT), str(file_path)]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(CAPE_ROOT))
    stdout = result.stdout.strip()

    for pattern in [
        r"added as task with ID\s+(\d+)",
        r"Task added with ID\s+(\d+)",
        r"task[_ ]id[: ]+(\d+)",
    ]:
        m = re.search(pattern, stdout, re.IGNORECASE)
        if m:
            return int(m.group(1))

    nums = re.findall(r"\b\d+\b", stdout)
    if nums:
        return int(nums[-1])

    raise RuntimeError(f"Could not parse task_id:\n{stdout}")


def wait_for_analysis(task_id: int) -> tuple[Path, bool]:
    """
    Wait for CAPE analysis. Returns (analysis_path, has_bson).
    has_bson=False means file crashed — still try to process report.
    """
    analysis_path = CAPE_STORAGE / str(task_id)
    stable_rounds = 0
    last_state    = None
    waited        = 0

    while waited < ANALYSIS_TIMEOUT:
        bson_files   = list(analysis_path.rglob("*.bson"))
        analysis_log = analysis_path / "analysis.log"
        total_files  = sum(len(files) for _, _, files in os.walk(analysis_path)) \
                       if analysis_path.exists() else 0

        current_state = (len(bson_files), total_files)

        # Normal completion with bson
        ready = (analysis_path.exists() and analysis_log.exists()
                 and len(bson_files) > 0 and total_files >= 3)

        # Crash — no bson but analysis log exists and stable
        crashed = (analysis_path.exists() and analysis_log.exists()
                   and len(bson_files) == 0 and total_files >= 2)

        if ready or crashed:
            if current_state == last_state:
                stable_rounds += 1
            else:
                stable_rounds = 0
            if stable_rounds >= SETTLE_CHECKS:
                return analysis_path, len(bson_files) > 0

        last_state = current_state
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL

    raise TimeoutError(f"Timed out waiting for task {task_id}")


def run_processor(task_id: int) -> Path:
    subprocess.run(
        [str(CAPE_PYTHON), str(CAPE_PROCESS), "-r", str(task_id)],
        capture_output=True, text=True,
        cwd=str(CAPE_ROOT), timeout=300
    )
    report_path = CAPE_STORAGE / str(task_id) / "reports" / "report.json"
    if not report_path.exists():
        raise RuntimeError(f"report.json not found for task {task_id}")
    return report_path


def cleanup_analysis(task_id: int):
    analysis_path = CAPE_STORAGE / str(task_id)
    if analysis_path.exists():
        try:
            import shutil
            shutil.rmtree(analysis_path)
        except Exception as e:
            print(f"  [WARN] Cleanup failed for task {task_id}: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# PROGRESS TRACKING
# ─────────────────────────────────────────────────────────────────────────────
def load_progress() -> set:
    """Load set of already-processed file paths from progress log."""
    done = set()
    if PROGRESS_LOG.exists():
        with open(PROGRESS_LOG) as f:
            for line in f:
                try:
                    entry = json.loads(line.strip())
                    if entry.get("status") == "ok":
                        done.add(entry["file"])
                except Exception:
                    pass
    return done


def log_progress(file_path: str, task_id: int, label: str,
                 status: str, reason: str = ""):
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a") as f:
        f.write(json.dumps({
            "timestamp": datetime.now().isoformat(),
            "file":      file_path,
            "task_id":   task_id,
            "label":     label,
            "status":    status,
            "reason":    reason,
        }) + "\n")


def log_failed(file_path: str, reason: str):
    FAILED_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(FAILED_LOG, "a") as f:
        f.write(f"{file_path}\t{reason}\n")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(description="Malwise Batch CAPE Submitter")
    p.add_argument("--benign-count",  type=int, default=500)
    p.add_argument("--malware-count", type=int, default=500)
    p.add_argument("--no-cleanup",    action="store_true",
                   help="Keep CAPE analysis folders after processing")
    return p.parse_args()


def select_files(source_dir: Path, count: int,
                 already_done: set, label: str) -> list[Path]:
    """
    Select files prioritising x86 GUI > x64 > x86 Console.
    Skips ARM and non-PE files to reduce crash rate.
    """
    import subprocess

    all_files = [f for f in source_dir.rglob("*") if f.is_file()]
    remaining = [f for f in all_files if str(f) not in already_done]

    if label == "benign":
        # For benign files, filter by architecture to reduce skip rate
        print(f"  Filtering {len(remaining)} benign files by architecture...")
        x86_gui, x64, x86_con, other = [], [], [], []

        for f in remaining:
            try:
                result = subprocess.run(
                    ["file", str(f)], capture_output=True, text=True
                )
                out = result.stdout.lower()
                if "pe32+" not in out and "intel 80386" in out and "(gui)" in out:
                    x86_gui.append(f)
                elif "x86-64" in out or "pe32+" in out:
                    x64.append(f)
                elif "pe32+" not in out and "intel 80386" in out:
                    x86_con.append(f)
                # Skip ARM and non-PE
            except Exception:
                pass

        print(f"  x86 GUI: {len(x86_gui)} | x64: {len(x64)} | "
              f"x86 Console: {len(x86_con)}")

        # Priority order: x86 GUI first, then x64, then x86 console
        prioritised = x86_gui + x64 + x86_con
        random.seed(RANDOM_SEED)
        random.shuffle(prioritised)
        selected = prioritised[:count]

    else:
        # For malware, just shuffle and pick — all are VirusShare files
        random.seed(RANDOM_SEED)
        random.shuffle(remaining)
        selected = remaining[:count]

    print(f"  {label}: {len(all_files)} total, "
          f"{len(already_done)} done, "
          f"{len(remaining)} remaining → selecting {len(selected)}")
    return selected


def process_one(file_path: Path, label: str,
                cleanup: bool) -> dict | None:
    """
    Submit one file to CAPE, extract features, return feature dict.
    Returns None if file crashed with no behavioral data.
    """
    task_id = None
    try:
        # Submit
        task_id = submit_to_cape(file_path)

        # Wait
        analysis_path, has_bson = wait_for_analysis(task_id)

        # Process
        report_path = run_processor(task_id)

        # Validate
        if not has_behavioral_data(report_path, task_id):
            if cleanup:
                cleanup_analysis(task_id)
            log_progress(str(file_path), task_id, label,
                         "skipped", "no behavioral data")
            return None

        # Extract
        features = extract_features(report_path, task_id, label)

        if cleanup:
            cleanup_analysis(task_id)

        log_progress(str(file_path), task_id, label, "ok")
        return features

    except Exception as e:
        tb = traceback.format_exc()
        print(f"  [ERROR] {file_path.name}: {e}")
        log_failed(str(file_path), str(e))
        log_progress(str(file_path), task_id or -1, label, "failed", str(e))
        return None


def main():
    args = parse_args()

    print("=" * 70)
    print("  MALWISE BATCH CAPE SUBMITTER")
    print("=" * 70)
    print(f"  Benign target  : {args.benign_count}")
    print(f"  Malware target : {args.malware_count}")
    print(f"  Cleanup        : {not args.no_cleanup}")
    print(f"  Progress log   : {PROGRESS_LOG}")

    # Load already-processed files (resume support)
    already_done = load_progress()
    print(f"\n  Already processed: {len(already_done)} files (will skip)")

    # Select files
    print("\n  Selecting files...")
    benign_files  = select_files(BENIGN_SOURCE,  args.benign_count,
                                  already_done, "benign")
    malware_files = select_files(MALWARE_SOURCE, args.malware_count,
                                  already_done, "malware")

    all_files = (
        [(f, "benign")  for f in benign_files] +
        [(f, "malware") for f in malware_files]
    )
    random.shuffle(all_files)  # interleave benign/malware

    print(f"\n  Total to process: {len(all_files)} files")
    est_minutes = len(all_files) * 4  # ~4 min per sample
    print(f"  Estimated time  : ~{est_minutes // 60}h {est_minutes % 60}m")
    print(f"\n  Starting at: {datetime.now().strftime('%H:%M:%S')}")
    print("=" * 70)

    # Process
    results   = []
    ok        = 0
    skipped   = 0
    failed    = 0
    start     = time.time()

    for i, (file_path, label) in enumerate(all_files, 1):
        elapsed = time.time() - start
        rate    = i / max(elapsed, 1)
        eta     = (len(all_files) - i) / rate / 60 if rate > 0 else 0

        print(f"\n[{i}/{len(all_files)}] {label.upper()} | "
              f"ok={ok} skip={skipped} fail={failed} | "
              f"eta={eta:.0f}m | {file_path.name}")

        features = process_one(file_path, label, cleanup=not args.no_cleanup)

        if features is not None:
            results.append(features)
            ok += 1
            print(f"  ✓ task={features['task_id']}  "
                  f"api_calls={features.get('api_total_calls', 0):.0f}  "
                  f"evade_score={features.get('evade_score', 0):.2f}")
        else:
            skipped += 1

        # Save checkpoint every 50 samples
        if ok > 0 and ok % 50 == 0:
            _save_results(results, NEW_DATASET)
            print(f"  [CHECKPOINT] Saved {len(results)} samples to {NEW_DATASET.name}")

    # Final save
    print("\n" + "=" * 70)
    print("  BATCH COMPLETE")
    print("=" * 70)
    print(f"  Successful  : {ok}")
    print(f"  Skipped     : {skipped}  (no behavioral data)")
    print(f"  Failed      : {failed}")
    print(f"  Total time  : {(time.time()-start)/60:.1f} minutes")

    if results:
        _save_results(results, NEW_DATASET)
        print(f"\n  ✓ New samples saved  → {NEW_DATASET}")

        # Merge with existing dataset
        _merge_datasets(NEW_DATASET, EXISTING_DATASET, EXPANDED_DATASET)
    else:
        print("\n  [WARN] No successful samples — nothing saved.")


def _save_results(results: list, output_path: Path):
    """Save results list to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(results)

    # Ensure label column comes first
    cols = ['task_id', 'label'] + [c for c in df.columns
                                    if c not in ('task_id', 'label')]
    df = df[cols]
    df.to_csv(output_path, index=False)


def _merge_datasets(new_path: Path, existing_path: Path, output_path: Path):
    """Merge new samples with existing dynamic dataset."""
    print(f"\n  Merging with existing dataset...")

    existing = pd.read_csv(existing_path)
    new      = pd.read_csv(new_path)

    print(f"  Existing: {len(existing)} samples "
          f"(benign={len(existing[existing['label']=='benign'])}, "
          f"malware={len(existing[existing['label']=='malware'])})")
    print(f"  New     : {len(new)} samples "
          f"(benign={len(new[new['label']=='benign'])}, "
          f"malware={len(new[new['label']=='malware'])})")

    # Align columns — fill missing with 0
    all_cols = list(set(existing.columns) | set(new.columns))
    for col in all_cols:
        if col not in existing.columns:
            existing[col] = 0
        if col not in new.columns:
            new[col] = 0

    merged = pd.concat([existing, new], ignore_index=True)
    merged = merged.fillna(0)

    # Re-assign task IDs to avoid conflicts
    merged['task_id'] = range(100, 100 + len(merged))

    merged.to_csv(output_path, index=False)

    print(f"  Merged  : {len(merged)} samples "
          f"(benign={len(merged[merged['label']=='benign'])}, "
          f"malware={len(merged[merged['label']=='malware'])})")
    print(f"  ✓ Expanded dataset → {output_path}")


if __name__ == "__main__":
    main()