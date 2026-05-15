"""
batch_curator.py  —  Malwise Dataset Curation Pipeline
=======================================================
Submits PE samples to CAPEv2 in parallel (3 VM slots), waits for
analysis, generates report.json, scores behavioral complexity, saves
accepted reports, then AGGRESSIVELY deletes the entire analysis folder
(including memory.dmp, PCAP, procdump — everything) to keep disk free.

Key guarantees
--------------
  - Disk guard: checks free space before every submission. If free
    space drops below DISK_MIN_FREE_GB it pauses new submissions and
    waits, retrying every 30s. Prevents disk-full crashes.
  - Aggressive cleanup: deletes analysis folder with sudo rm -rf to
    bypass any permission issues that shutil.rmtree can hit on large
    or locked files. Retries 3 times before giving up.
  - Memory dump deleted first: finds and deletes memory.dmp before
    the rest of the folder, since it's 4GB+ and the biggest threat.
  - Wait logic: does not declare analysis "done" until CAPE's
    memory dump write is complete (folder size stable for 3 polls).
  - Stateful resume: progress.json survives kills — nothing ever
    resubmitted. Fast filename-based pre-filter means startup is
    instant even with 24,000 samples in the queue.
  - Thread-safe: all shared state mutations protected by a Lock.
    progress.json written atomically via tmp+rename.

Complexity gate (two hurdles)
------------------------------
  Minimum bar — ALL must pass:
    api_total_calls  > 100    (not dead/crashed)
    proc_count       > 0      (at least one process observed)
    api_unique_calls > 10     (behavioral variety)

  Richness — >= 2 of 6 bonus signals:
    api_total_calls  > 500
    file activity    (files created or modified)
    registry writes
    process depth    > 1  (child processes spawned)
    evasion signals  (sleep calls or evasion APIs)
    network          (DNS or HTTP)

  Benign extra bar:
    api_unique_calls > 20  (higher bar — thin benign reports bias model)

Usage
-----
  1. Edit CONFIG block below.
  2. python batch_curator.py
  3. Resume after kill: python batch_curator.py  (auto-detects progress.json)

Output layout
-------------
  <OUTPUT_ROOT>/
      reports/benign/   <sha256>.json
      reports/malware/  <sha256>.json
      progress.json
      curator.log
"""

import json
import logging
import os
import re
import shutil
import subprocess
import hashlib
import threading
import time
import traceback
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from itertools import zip_longest
from pathlib import Path

# =============================================================================
# CONFIG  —  edit these before running
# =============================================================================

BENIGN_SAMPLE_DIR  = Path("/media/cape/windows/Users/Hp/Desktop/University/Malwise-FYP/raw/static_dataset/benign/useful_benigns_extra")
MALWARE_SAMPLE_DIR = Path("/media/cape/windows/Users/Hp/Desktop/University/Malwise-FYP/raw/static_dataset/malware/useful_malwares_extra")

# Output: reports + progress saved here
OUTPUT_ROOT = Path(__file__).resolve().parent.parent.parent / "data" / "curator_output"

# CAPEv2 paths
CAPE_ROOT    = Path("/home/cape/CAPEv2")
CAPE_PYTHON  = CAPE_ROOT / "venv" / "bin" / "python3"
CAPE_SUBMIT  = CAPE_ROOT / "utils" / "submit.py"
CAPE_PROCESS = CAPE_ROOT / "utils" / "process.py"
CAPE_STORAGE = CAPE_ROOT / "storage" / "analyses"

# Number of VMs — keep at 3 for your setup
CAPE_VM_SLOTS = 3

# Dataset targets
BENIGN_QUOTA  = 600
MALWARE_QUOTA = 0

# Timing
SUBMISSION_TIMEOUT  = 700   # max seconds to wait for one analysis
POLL_INTERVAL       = 15    # seconds between storage polls
SETTLE_CHECKS       = 3     # stable polls before declaring analysis done
PROCESSOR_TIMEOUT   = 300   # seconds for report.json generation
SUBMISSION_STAGGER  = 5     # seconds between first N submissions

# ── Disk space guard ──────────────────────────────────────────────────────────
# Before submitting any new sample, check free space on the CAPE partition.
# If below this threshold, pause submissions and wait for cleanup to catch up.
DISK_MIN_FREE_GB    = 8     # GB — pause threshold
DISK_WAIT_INTERVAL  = 30    # seconds to wait when disk is low before retrying
DISK_PARTITION      = CAPE_ROOT   # path used to measure free space

# =============================================================================
# COMPLEXITY GATE THRESHOLDS
# =============================================================================
MIN_API_TOTAL         = 100
MIN_PROC_COUNT        = 1
MIN_API_UNIQUE        = 10
MIN_API_UNIQUE_BENIGN = 20
RICH_API_TOTAL        = 500
RICHNESS_REQUIRED     = 2

# =============================================================================
# DERIVED PATHS
# =============================================================================
REPORTS_BENIGN_DIR  = OUTPUT_ROOT / "reports" / "benign"
REPORTS_MALWARE_DIR = OUTPUT_ROOT / "reports" / "malware"
PROGRESS_FILE       = OUTPUT_ROOT / "progress.json"
LOG_FILE            = OUTPUT_ROOT / "curator.log"

# =============================================================================
# LOGGING
# =============================================================================

def _setup_logging():
    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-7s  %(message)s",
        datefmt="%H:%M:%S",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
        ],
    )

log = logging.getLogger(__name__)

# =============================================================================
# SHARED STATE
# =============================================================================

_state_lock = threading.Lock()


def _load_progress() -> dict:
    if PROGRESS_FILE.exists():
        try:
            with open(PROGRESS_FILE) as f:
                state = json.load(f)
            # Migrate old format that didn't have processed_names
            state.setdefault("processed_names", [])
            state.setdefault("discarded_crashed", 0)
            state.setdefault("cape_errors", 0)
            log.info(
                f"[RESUME] benign={state['benign_accepted']}  "
                f"malware={state['malware_accepted']}  "
                f"seen={len(state['processed_hashes'])} hashes"
            )
            return state
        except Exception as e:
            log.warning(f"[PROGRESS] Load failed: {e} — starting fresh")

    return {
        "benign_accepted":   0,
        "malware_accepted":  0,
        "processed_hashes":  [],
        "processed_names":   [],
        "discarded_thin":    0,
        "discarded_crashed": 0,
        "cape_errors":       0,
        "started_at":        datetime.now().isoformat(),
    }


def _save_progress(state: dict):
    """Atomic write — tmp file then rename. Caller must hold _state_lock."""
    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    tmp = PROGRESS_FILE.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    tmp.replace(PROGRESS_FILE)


def _record_outcome(state: dict, sample_name: str, file_hash: str | None,
                    counter_key: str):
    """
    Thread-safe state update after any outcome.
    Adds filename to processed_names and hash to processed_hashes.
    counter_key: one of 'discarded_thin', 'discarded_crashed', 'cape_errors'
    """
    with _state_lock:
        if counter_key:
            state[counter_key] = state.get(counter_key, 0) + 1
        if file_hash and file_hash not in state["processed_hashes"]:
            state["processed_hashes"].append(file_hash)
        if sample_name not in state.get("processed_names", []):
            state.setdefault("processed_names", []).append(sample_name)
        _save_progress(state)


def _quota_full(state: dict, label: str) -> bool:
    if label == "benign":
        return state["benign_accepted"] >= BENIGN_QUOTA
    return state["malware_accepted"] >= MALWARE_QUOTA


def _both_quotas_full(state: dict) -> bool:
    return (state["benign_accepted"]  >= BENIGN_QUOTA and
            state["malware_accepted"] >= MALWARE_QUOTA)


# =============================================================================
# DISK SPACE GUARD
# =============================================================================

def _free_gb(path: Path) -> float:
    """Return free disk space in GB for the partition containing path."""
    try:
        st = os.statvfs(path)
        return (st.f_bavail * st.f_frsize) / (1024 ** 3)
    except Exception:
        return 999.0   # if we can't check, don't block


def _wait_for_disk_space(label: str = ""):
    """
    Block until free space exceeds DISK_MIN_FREE_GB.
    Called before each CAPE submission to prevent disk-full crashes.
    """
    while True:
        free = _free_gb(DISK_PARTITION)
        if free >= DISK_MIN_FREE_GB:
            return
        log.warning(
            f"[DISK] Only {free:.1f}GB free — need {DISK_MIN_FREE_GB}GB. "
            f"Waiting {DISK_WAIT_INTERVAL}s for cleanup to catch up... "
            f"({label})"
        )
        time.sleep(DISK_WAIT_INTERVAL)


# =============================================================================
# HASHING
# =============================================================================

def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# =============================================================================
# CAPE INTERACTION
# =============================================================================

def _submit_to_cape(file_path: Path) -> int:
    result = subprocess.run(
        [str(CAPE_PYTHON), str(CAPE_SUBMIT), str(file_path)],
        capture_output=True, text=True, cwd=str(CAPE_ROOT),
    )
    stdout = result.stdout.strip()
    stderr = result.stderr.strip()

    if result.returncode != 0:
        raise RuntimeError(
            f"CAPE submit failed (rc={result.returncode}):\n{stdout}\n{stderr}"
        )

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


def _folder_size(path: Path) -> int:
    """Total byte size of all files under path."""
    total = 0
    try:
        for p in path.rglob("*"):
            if p.is_file():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
    except Exception:
        pass
    return total


def _wait_for_analysis(task_id: int) -> Path:
    """
    Poll CAPE storage until the analysis is fully written to disk.

    We wait for folder SIZE to stabilise (not just file count) because
    memory.dmp can be 4GB and takes time to write — declaring done while
    it's still being written means we'd process an incomplete report.

    Returns analysis folder path.
    Raises TimeoutError on timeout.
    """
    analysis_path = CAPE_STORAGE / str(task_id)
    stable_rounds = 0
    last_size     = -1
    waited        = 0

    while waited < SUBMISSION_TIMEOUT:
        if not analysis_path.exists():
            time.sleep(POLL_INTERVAL)
            waited += POLL_INTERVAL
            continue

        bson_files   = list(analysis_path.rglob("*.bson"))
        analysis_log = analysis_path / "analysis.log"
        folder_size  = _folder_size(analysis_path)

        # Normal completion: has behavioral data
        ready = analysis_log.exists() and len(bson_files) > 0

        # Crashed/evaded: log exists but no BSON
        crashed = (analysis_log.exists() and len(bson_files) == 0
                   and folder_size > 0)

        if ready or crashed:
            if folder_size == last_size:
                stable_rounds += 1
            else:
                stable_rounds = 0   # still writing — reset counter

            if stable_rounds >= SETTLE_CHECKS:
                if crashed:
                    log.warning(
                        f"[TASK {task_id}] No BSON — crashed or evaded. "
                        f"Folder size: {folder_size // (1024**2)}MB"
                    )
                else:
                    log.info(
                        f"[TASK {task_id}] Analysis stable. "
                        f"Folder size: {folder_size // (1024**2)}MB"
                    )
                return analysis_path

        last_size = folder_size
        time.sleep(POLL_INTERVAL)
        waited += POLL_INTERVAL

    raise TimeoutError(
        f"Analysis timed out after {SUBMISSION_TIMEOUT}s (task={task_id})"
    )


def _run_processor(task_id: int) -> Path:
    """Run CAPE processor to generate report.json."""
    log.info(f"[TASK {task_id}] Running processor...")
    subprocess.run(
        [str(CAPE_PYTHON), str(CAPE_PROCESS), "-r", str(task_id)],
        capture_output=True, text=True,
        cwd=str(CAPE_ROOT), timeout=PROCESSOR_TIMEOUT,
    )
    report_path = CAPE_STORAGE / str(task_id) / "reports" / "report.json"
    if not report_path.exists():
        raise RuntimeError(f"report.json missing after processor (task={task_id})")
    kb = report_path.stat().st_size // 1024
    log.info(f"[TASK {task_id}] report.json ready ({kb} KB)")
    return report_path


def _cleanup_analysis(task_id: int):
    """
    Aggressively delete the entire analysis folder to reclaim disk space.

    Strategy:
      1. Delete memory.dmp FIRST — it's 4GB+ and the biggest threat.
         Use subprocess rm to bypass any Python permission issues.
      2. Delete remaining large files (PCAP, procdump).
      3. Delete the entire folder tree.
      4. Retry up to 3 times with increasing delays on failure.
      5. Verify deletion succeeded and log the space reclaimed.
    """
    analysis_path = CAPE_STORAGE / str(task_id)
    if not analysis_path.exists():
        return

    size_before = _folder_size(analysis_path)

    # Step 1: kill memory dump first — biggest file
    memdump = analysis_path / "memory.dmp"
    if memdump.exists():
        try:
            memdump.unlink()
            log.info(f"[TASK {task_id}] memory.dmp deleted "
                     f"({memdump.stat().st_size // (1024**2) if memdump.exists() else size_before // (1024**2)}MB freed)")
        except Exception:
            # Fall through to subprocess rm
            subprocess.run(["sudo", "rm", "-f", str(memdump)],
                           capture_output=True)

    # Step 2: kill PCAP files
    for pcap in analysis_path.glob("*.pcap*"):
        try:
            pcap.unlink()
        except Exception:
            subprocess.run(["sudo", "rm", "-f", str(pcap)], capture_output=True)

    # Step 3: delete everything remaining — retry loop
    for attempt in range(1, 4):
        try:
            shutil.rmtree(analysis_path, ignore_errors=False)
            freed_mb = size_before // (1024 ** 2)
            log.info(
                f"[TASK {task_id}] Analysis folder deleted "
                f"(~{freed_mb}MB freed, attempt {attempt})"
            )
            return
        except Exception as e:
            log.warning(
                f"[TASK {task_id}] shutil.rmtree failed (attempt {attempt}): {e}"
                f" — trying sudo rm -rf"
            )
            # Escalate to sudo rm -rf
            result = subprocess.run(
                ["sudo", "rm", "-rf", str(analysis_path)],
                capture_output=True, text=True,
            )
            if result.returncode == 0 and not analysis_path.exists():
                freed_mb = size_before // (1024 ** 2)
                log.info(
                    f"[TASK {task_id}] Deleted via sudo rm -rf "
                    f"(~{freed_mb}MB freed)"
                )
                return
            time.sleep(attempt * 2)

    log.error(
        f"[TASK {task_id}] CLEANUP FAILED after 3 attempts — "
        f"folder still exists: {analysis_path}  "
        f"({size_before // (1024**2)}MB still on disk)"
    )


# =============================================================================
# REPORT SIGNAL PARSER
# =============================================================================

def _flatten(field) -> list:
    if not field:
        return []
    out = []
    for item in field:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, list) and len(item) >= 2:
            v = item[-1]
            if isinstance(v, str):
                out.append(v)
        elif isinstance(item, dict):
            v = item.get("value") or item.get("path") or item.get("name", "")
            if isinstance(v, str):
                out.append(v)
    return out


def _parse_report_signals(report: dict) -> dict:
    behavior  = report.get("behavior", {}) or {}
    processes = behavior.get("processes", []) or []
    summary   = behavior.get("summary",   {}) or {}
    network   = report.get("network",     {}) or {}

    all_calls = []
    for p in processes:
        all_calls.extend(p.get("calls", []) or [])

    api_names   = [c.get("api", "") for c in all_calls]
    api_counter = defaultdict(int)
    for name in api_names:
        api_counter[name] += 1

    sleep_calls = [c for c in all_calls
                   if c.get("api") in {"Sleep", "NtDelayExecution"}]

    evasion_apis = [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQuerySystemInformation", "CreateToolhelp32Snapshot",
        "GetUserNameA", "GetUserNameW",
    ]
    evasion_hits = sum(api_counter.get(a, 0) for a in evasion_apis)

    pid_to_ppid = {p.get("process_id"): p.get("parent_id") for p in processes}

    def _depth(pid, seen=None):
        if seen is None: seen = set()
        if pid in seen or pid not in pid_to_ppid: return 0
        seen.add(pid)
        ppid = pid_to_ppid.get(pid)
        return 1 + _depth(ppid, seen) if ppid else 1

    max_depth = max([_depth(p.get("process_id")) for p in processes] + [0])

    return {
        "api_total_calls":    len(all_calls),
        "api_unique_calls":   len(set(api_names)),
        "proc_count":         len(processes),
        "proc_max_depth":     max_depth,
        "fs_files_created":   len(_flatten(summary.get("write_files", []))),
        "fs_files_modified":  len(_flatten(summary.get("read_files",  []))),
        "reg_keys_written":   len(_flatten(summary.get("write_keys",  []))),
        "sleep_calls_count":  len(sleep_calls),
        "evasion_api_hits":   evasion_hits,
        "network_dns_count":  len(network.get("dns",  []) or []),
        "network_http_count": len(network.get("http", []) or []),
    }


# =============================================================================
# COMPLEXITY GATE
# =============================================================================

def _complexity_gate(signals: dict, label: str) -> tuple[bool, str]:
    total  = signals["api_total_calls"]
    unique = signals["api_unique_calls"]
    procs  = signals["proc_count"]

    # Hurdle 1 — minimum bar
    if total  < MIN_API_TOTAL:
        return False, f"THIN  api_total={total} < {MIN_API_TOTAL}"
    if procs  < MIN_PROC_COUNT:
        return False, f"THIN  proc_count={procs} < {MIN_PROC_COUNT}"
    if unique < MIN_API_UNIQUE:
        return False, f"THIN  api_unique={unique} < {MIN_API_UNIQUE}"

    # Hurdle 2 — richness
    bonus, tags = 0, []
    if total > RICH_API_TOTAL:
        bonus += 1; tags.append(f"api>{RICH_API_TOTAL}")
    if signals["fs_files_created"] > 0 or signals["fs_files_modified"] > 0:
        bonus += 1; tags.append("file_activity")
    if signals["reg_keys_written"] > 0:
        bonus += 1; tags.append("reg_writes")
    if signals["proc_max_depth"] > 1:
        bonus += 1; tags.append("child_procs")
    if signals["sleep_calls_count"] > 0 or signals["evasion_api_hits"] > 0:
        bonus += 1; tags.append("evasion_signals")
    if signals["network_dns_count"] > 0 or signals["network_http_count"] > 0:
        bonus += 1; tags.append("network")

    if bonus < RICHNESS_REQUIRED:
        return False, (f"THIN  richness={bonus}/{RICHNESS_REQUIRED} "
                       f"signals={tags or 'none'}")

    # Hurdle 3 — benign extra
    if label == "benign" and unique < MIN_API_UNIQUE_BENIGN:
        return False, f"THIN  benign api_unique={unique} < {MIN_API_UNIQUE_BENIGN}"

    return True, (f"OK  api={total} unique={unique} "
                  f"richness={bonus}/6 [{', '.join(tags)}]")


# =============================================================================
# PER-SAMPLE WORKER
# =============================================================================

def _worker(sample_path: Path, label: str, state: dict) -> str:
    """
    Full pipeline for one sample. Runs in a thread.

    Order of operations:
      1. Hash file (fast dedup check)
      2. Check disk space — block if low
      3. Submit to CAPE
      4. Wait for analysis (size-stable, not just file-count-stable)
      5. Run processor → report.json
      6. Parse behavioral signals from report
      7. Complexity gate
      8. If accepted: copy report.json to output dir
      9. Delete ENTIRE analysis folder (memory.dmp first, then rest)
     10. Update state + save progress

    Cleanup in step 9 happens in finally — runs even on exception.
    Memory dump deleted BEFORE report copy so if disk is very tight
    the copy still has room.

    Returns: "accepted" | "thin" | "crashed" | "error" | "duplicate"
    """
    task_id   = None
    file_hash = None

    try:
        # ── 1. Hash ───────────────────────────────────────────────────────────
        try:
            file_hash = _sha256(sample_path)
        except Exception as e:
            raise RuntimeError(f"Cannot hash {sample_path.name}: {e}")

        # Hash-level dedup (same binary under different filename)
        with _state_lock:
            if file_hash in state["processed_hashes"]:
                log.info(f"[SKIP-HASH] {sample_path.name} — duplicate content")
                return "duplicate"

        # ── 2. Disk space check ───────────────────────────────────────────────
        _wait_for_disk_space(sample_path.name)

        # ── 3. Submit ─────────────────────────────────────────────────────────
        task_id = _submit_to_cape(sample_path)
        log.info(f"[TASK {task_id}] {label.upper()} | {sample_path.name} "
                 f"| free={_free_gb(DISK_PARTITION):.1f}GB")

        # ── 4. Wait ───────────────────────────────────────────────────────────
        _wait_for_analysis(task_id)

        # ── 5. Generate report ────────────────────────────────────────────────
        report_path = _run_processor(task_id)

        # ── 6. Parse signals ──────────────────────────────────────────────────
        with open(report_path, errors="replace") as f:
            report = json.load(f)
        signals = _parse_report_signals(report)

        log.info(
            f"[TASK {task_id}] signals  "
            f"api={signals['api_total_calls']}  "
            f"unique={signals['api_unique_calls']}  "
            f"procs={signals['proc_count']}  "
            f"depth={signals['proc_max_depth']}  "
            f"files={signals['fs_files_created']}  "
            f"reg={signals['reg_keys_written']}  "
            f"dns={signals['network_dns_count']}  "
            f"sleep={signals['sleep_calls_count']}"
        )

        # ── 7. Gate ───────────────────────────────────────────────────────────
        accepted, reason = _complexity_gate(signals, label)
        log.info(f"[TASK {task_id}] gate: {reason}")

        if not accepted:
            _record_outcome(state, sample_path.name, file_hash, "discarded_thin")
            return "thin"

        # ── 8. Save report ────────────────────────────────────────────────────
        # Delete memory dump BEFORE copying report to make room on disk
        memdump = CAPE_STORAGE / str(task_id) / "memory.dmp"
        if memdump.exists():
            try:
                memdump.unlink()
                log.info(f"[TASK {task_id}] memory.dmp pre-deleted before report copy")
            except Exception:
                subprocess.run(["sudo", "rm", "-f", str(memdump)],
                               capture_output=True)

        dest_dir = REPORTS_BENIGN_DIR if label == "benign" else REPORTS_MALWARE_DIR
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_path = dest_dir / f"{file_hash}.json"
        shutil.copy2(report_path, dest_path)

        with _state_lock:
            if label == "benign":
                state["benign_accepted"] += 1
            else:
                state["malware_accepted"] += 1
            if file_hash not in state["processed_hashes"]:
                state["processed_hashes"].append(file_hash)
            state.setdefault("processed_names", []).append(sample_path.name)
            b = state["benign_accepted"]
            m = state["malware_accepted"]
            log.info(
                f"[TASK {task_id}] SAVED  {dest_path.name}  "
                f"[benign={b}  malware={m}  total={b+m}  "
                f"free={_free_gb(DISK_PARTITION):.1f}GB]"
            )
            _save_progress(state)

        return "accepted"

    except TimeoutError as e:
        log.warning(f"[TIMEOUT] {sample_path.name}: {e}")
        _record_outcome(state, sample_path.name, file_hash, "discarded_crashed")
        return "crashed"

    except Exception as e:
        log.error(f"[ERROR] {sample_path.name}: {e}")
        log.debug(traceback.format_exc())
        _record_outcome(state, sample_path.name, file_hash, "cape_errors")
        return "error"

    finally:
        # ── 9. ALWAYS delete analysis folder — even on failure ────────────────
        # This is the critical step that prevents disk full errors.
        # Runs unconditionally regardless of what happened above.
        if task_id is not None:
            _cleanup_analysis(task_id)


# =============================================================================
# SAMPLE COLLECTOR
# =============================================================================

def _collect_samples(sample_dir: Path, label: str) -> list[Path]:
    extensions = {".exe", ".dll", ".bin", ".scr", ".com", ""}
    samples = sorted(
        p for p in sample_dir.iterdir()
        if p.is_file() and p.suffix.lower() in extensions
    )
    log.info(f"[COLLECT] {len(samples)} {label} samples in {sample_dir}")
    return samples


# =============================================================================
# MAIN
# =============================================================================

def main():
    _setup_logging()

    log.info("=" * 65)
    log.info("  Malwise Batch Curator  (parallel + disk-guard mode)")
    log.info(f"  VM slots        : {CAPE_VM_SLOTS}")
    log.info(f"  Disk guard      : pause if free < {DISK_MIN_FREE_GB}GB")
    log.info(f"  Benign samples  : {BENIGN_SAMPLE_DIR}")
    log.info(f"  Malware samples : {MALWARE_SAMPLE_DIR}")
    log.info(f"  Output root     : {OUTPUT_ROOT}")
    log.info(f"  Quota           : {BENIGN_QUOTA} benign / {MALWARE_QUOTA} malware")
    log.info(f"  Disk free now   : {_free_gb(DISK_PARTITION):.1f}GB")
    log.info("=" * 65)

    # Validate paths
    for p, label in [
        (CAPE_PYTHON,        "CAPE python"),
        (BENIGN_SAMPLE_DIR,  "benign sample dir"),
        (MALWARE_SAMPLE_DIR, "malware sample dir"),
    ]:
        if not Path(p).exists():
            log.error(f"{label} not found: {p}")
            return

    # Check initial disk space
    free = _free_gb(DISK_PARTITION)
    if free < DISK_MIN_FREE_GB:
        log.error(
            f"Only {free:.1f}GB free — need at least {DISK_MIN_FREE_GB}GB "
            f"to start safely. Free up space first."
        )
        return

    # Clean up any leftover analysis folders from previous interrupted runs
    # These are the ones that were being processed when the script was killed
    if CAPE_STORAGE.exists():
        leftover = [d for d in CAPE_STORAGE.iterdir() if d.is_dir()]
        if leftover:
            log.info(f"[STARTUP] Found {len(leftover)} leftover analysis folders — cleaning up...")
            for d in leftover:
                try:
                    task_id = int(d.name)
                    _cleanup_analysis(task_id)
                except Exception as e:
                    log.warning(f"[STARTUP] Could not clean {d}: {e}")
            log.info(f"[STARTUP] Cleanup done. Free: {_free_gb(DISK_PARTITION):.1f}GB")

    # Load progress
    state = _load_progress()
    processed_names = set(state.get("processed_names", []))

    # Collect + interleave samples
    benign_samples  = _collect_samples(BENIGN_SAMPLE_DIR,  "benign")
    malware_samples = _collect_samples(MALWARE_SAMPLE_DIR, "malware")

    raw_queue = []
    for b, m in zip_longest(benign_samples, malware_samples):
        if b is not None: raw_queue.append((b, "benign"))
        if m is not None: raw_queue.append((m, "malware"))

    # Pre-filter by filename — instant, no disk reads
    pending = []
    skipped = 0
    for sample_path, label in raw_queue:
        with _state_lock:
            if _both_quotas_full(state):
                break
            if _quota_full(state, label):
                continue

        if sample_path.name in processed_names:
            skipped += 1
            continue

        pending.append((sample_path, label))

    if skipped:
        log.info(f"[SKIP] {skipped} already-processed samples")
    log.info(f"[QUEUE] {len(pending)} samples to process ({CAPE_VM_SLOTS} parallel slots)")

    # ── Parallel execution ────────────────────────────────────────────────────
    stats = {"accepted": 0, "thin": 0, "crashed": 0, "error": 0, "duplicate": 0}

    with ThreadPoolExecutor(max_workers=CAPE_VM_SLOTS) as pool:
        futures = {}

        for i, (sample_path, label) in enumerate(pending):
            # Live quota check — another thread may have just filled it
            with _state_lock:
                if _both_quotas_full(state):
                    log.info("[QUEUE] Both quotas met — stopping submissions.")
                    break
                if _quota_full(state, label):
                    continue

            # Stagger first batch
            if 0 < i < CAPE_VM_SLOTS:
                time.sleep(SUBMISSION_STAGGER)

            future = pool.submit(_worker, sample_path, label, state)
            futures[future] = (sample_path.name, label)

        # Collect results
        for future in as_completed(futures):
            name, label = futures[future]
            try:
                outcome = future.result()
            except Exception as e:
                log.error(f"[FUTURE] Unhandled: {name}: {e}")
                outcome = "error"
            stats[outcome] = stats.get(outcome, 0) + 1

    # ── Final summary ──────────────────────────────────────────────────────────
    log.info("=" * 65)
    log.info("  CURATION COMPLETE")
    log.info(f"  Benign  accepted : {state['benign_accepted']} / {BENIGN_QUOTA}")
    log.info(f"  Malware accepted : {state['malware_accepted']} / {MALWARE_QUOTA}")
    log.info(f"  Accepted (run)   : {stats['accepted']}")
    log.info(f"  Thin             : {stats['thin']}  (total: {state['discarded_thin']})")
    log.info(f"  Crashed          : {stats['crashed']}  (total: {state['discarded_crashed']})")
    log.info(f"  Errors           : {stats['error']}  (total: {state['cape_errors']})")
    log.info(f"  Disk free now    : {_free_gb(DISK_PARTITION):.1f}GB")
    log.info(f"  Reports saved to : {OUTPUT_ROOT / 'reports'}")
    log.info("=" * 65)
    log.info("  Next step → run build_dynamic_dataset.py")
    log.info("=" * 65)


if __name__ == "__main__":
    main()