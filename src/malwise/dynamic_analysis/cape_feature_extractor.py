"""
cape_feature_extractor.py  —  Malwise Shared Feature Extractor
===============================================================
Single source of truth for all behavioral feature extraction from a
CAPEv2 report.json file.

Called by:
  - build_dynamic_dataset.py   (offline, batch — builds training CSV)
  - dynamic_pipeline.py        (online, runtime — scores one sample)

This file contains NO model logic, NO thresholds, NO labels.
It only converts a raw report.json dict into a flat feature dict.

Feature groups (55 features total)
------------------------------------
  Group 1 — Behavioral   (26): what the sample actually did
  Group 2 — Evasion      (17): sandbox/debugger evasion signals
  Group 3 — CAPE artifacts(12): what CAPE itself detected

Usage
-----
  from cape_feature_extractor import extract_features, FEATURE_NAMES

  with open("report.json") as f:
      report = json.load(f)

  features = extract_features(report)   # returns dict[str, float]
  # features is always complete — missing fields default to 0
"""

import json
from collections import Counter, defaultdict
from pathlib import Path

# =============================================================================
# CONSTANTS
# =============================================================================

# LOLBins — legitimate Windows binaries commonly abused by malware
LOLBINS = {
    "cmd.exe", "powershell.exe", "powershell_ise.exe",
    "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "bitsadmin.exe", "wmic.exe", "msiexec.exe",
    "schtasks.exe", "at.exe", "net.exe", "net1.exe",
    "netsh.exe", "reg.exe", "sc.exe", "bcdedit.exe",
    "vssadmin.exe", "wevtutil.exe", "nltest.exe",
    "whoami.exe", "ipconfig.exe", "systeminfo.exe",
}

# VM artifact strings — found in accessed file paths or registry keys
VM_ARTIFACT_STRINGS = [
    "vbox", "virtualbox", "vmware", "qemu", "vmsrvc",
    "vmtools", "vboxservice", "vboxtray", "vmwaretray",
    "vmwareuser", "sandboxie", "wireshark", "fiddler",
    "procmon", "procexp", "ollydbg", "x64dbg", "x32dbg",
    "immunity", "windbg",
]

# API names grouped by behavioral category
_SLEEP_APIS          = {"Sleep", "NtDelayExecution", "WaitForSingleObject",
                         "WaitForSingleObjectEx", "WaitForMultipleObjects"}
_DEBUGGER_CHECK_APIS = {"IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                         "NtQueryInformationProcess"}
_ANTI_DEBUG_APIS     = {"ZwSetInformationThread", "NtSetInformationThread",
                         "RtlSetUnhandledExceptionFilter",
                         "SetUnhandledExceptionFilter"}
_PROC_ENUM_APIS      = {"CreateToolhelp32Snapshot", "NtQuerySystemInformation",
                         "Process32First", "Process32FirstW",
                         "Process32Next",  "Process32NextW",
                         "Thread32First",  "Thread32Next"}
_USERNAME_APIS       = {"GetUserNameA", "GetUserNameW"}
_COMPUTERNAME_APIS   = {"GetComputerNameA", "GetComputerNameW",
                         "GetComputerNameExA", "GetComputerNameExW"}
_TIMING_APIS         = {"GetTickCount", "GetTickCount64",
                         "QueryPerformanceCounter",
                         "QueryPerformanceFrequency",
                         "NtQueryPerformanceCounter"}
_INJECTION_APIS      = {"NtAllocateVirtualMemory", "VirtualAllocEx",
                         "WriteProcessMemory", "NtWriteVirtualMemory",
                         "CreateRemoteThread", "CreateRemoteThreadEx",
                         "NtCreateThreadEx", "RtlCreateUserThread"}
_HOLLOW_APIS         = {"NtUnmapViewOfSection", "ZwUnmapViewOfSection"}
_PROTECT_APIS        = {"NtProtectVirtualMemory", "VirtualProtect",
                         "VirtualProtectEx"}
_ALLOC_APIS          = {"NtAllocateVirtualMemory", "VirtualAlloc",
                         "VirtualAllocEx"}
_CPUID_APIS          = {"__cpuid", "CpuIdEx"}   # CAPE sometimes logs these
_NOP_SLED_APIS       = {"NtTestAlert"}           # repeated = sandbox detection

# =============================================================================
# FEATURE NAMES (in canonical order — used to build DataFrame columns)
# =============================================================================

FEATURE_NAMES = [
    # ── Group 1: Behavioral ──────────────────────────────────────────────────
    "proc_count",
    "proc_max_depth",
    "proc_unique_names",
    "proc_lolbin_count",
    "api_total_calls",
    "api_unique_calls",
    "cat_registry",
    "cat_process",
    "cat_filesystem",
    "cat_system",
    "cat_network",
    "cat_misc",
    "cat_threading",
    "cat_synchronization",
    "cat_com",
    "fs_files_written",
    "fs_files_deleted",
    "fs_files_read",
    "reg_keys_written",
    "reg_keys_deleted",
    "cmd_executed_count",
    "mutexes_created",
    "services_created",
    "services_started",
    "dropped_files_count",
    "procdump_count",
    # ── Group 2: Evasion signals ─────────────────────────────────────────────
    "evade_sleep_calls",
    "evade_sleep_total_ms",
    "evade_cpuid_calls",
    "evade_debugger_check",
    "evade_antidebug_calls",
    "evade_proc_enum",
    "evade_username_check",
    "evade_computername_check",
    "evade_vm_artifact_strings",
    "evade_lolbin_count",
    "evade_process_hollowing",
    "evade_injection_apis",
    "evade_timing_apis",
    "evade_nop_sled",
    "evade_memory_protect",
    "evade_virtual_alloc",
    "evade_score",
    # ── Group 3: CAPE artifacts ──────────────────────────────────────────────
    "malscore",
    "cape_payload_count",
    "sig_count",
    "ttp_count",
    "suricata_alert_count",
    "suricata_http_count",
    "suricata_dns_count",
    "net_domain_count",
    "net_http_count",
    "net_dns_count",
    "net_udp_count",
    "net_tcp_count",
]

assert len(FEATURE_NAMES) == 55, f"Expected 55 features, got {len(FEATURE_NAMES)}"


# =============================================================================
# HELPERS
# =============================================================================

def _safe_list(obj) -> list:
    """Return obj if it's a list, else empty list."""
    return obj if isinstance(obj, list) else []


def _safe_dict(obj) -> dict:
    """Return obj if it's a dict, else empty dict."""
    return obj if isinstance(obj, dict) else {}


def _flatten_summary_field(field_value) -> list[str]:
    """
    CAPEv2 summary fields can be lists of strings OR lists of
    [key, value] pairs. Flatten to a list of plain strings so
    VM artifact scanning works uniformly.
    """
    if not field_value:
        return []
    out = []
    for item in _safe_list(field_value):
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, list) and len(item) >= 2:
            v = item[-1]
            if isinstance(v, str):
                out.append(v)
        elif isinstance(item, dict):
            v = (item.get("value") or item.get("path")
                 or item.get("name") or "")
            if isinstance(v, str):
                out.append(v)
    return out


def _count_vm_artifacts(string_list: list[str]) -> int:
    """Count how many strings contain a known VM artifact substring."""
    count = 0
    for s in string_list:
        sl = s.lower()
        for artifact in VM_ARTIFACT_STRINGS:
            if artifact in sl:
                count += 1
                break   # count each string at most once
    return count


def _process_tree_max_depth(processes: list[dict]) -> int:
    """
    Compute the maximum depth of the process tree.
    Uses iterative DFS to avoid Python recursion limits on large trees.
    """
    if not processes:
        return 0

    pid_to_ppid: dict[int, int | None] = {}
    for p in processes:
        pid  = p.get("process_id")
        ppid = p.get("parent_id")
        if pid is not None:
            pid_to_ppid[pid] = ppid

    max_depth = 0
    for start_pid in pid_to_ppid:
        depth  = 0
        cursor = start_pid
        seen   = set()
        while cursor is not None and cursor in pid_to_ppid:
            if cursor in seen:
                break   # cycle guard
            seen.add(cursor)
            depth  += 1
            cursor  = pid_to_ppid.get(cursor)
        max_depth = max(max_depth, depth)

    return max_depth


def _sleep_ms_from_call(call: dict) -> float:
    """
    Extract sleep duration in milliseconds from a Sleep/NtDelayExecution call.
    NtDelayExecution uses a LARGE_INTEGER in 100-nanosecond units (negative).
    Sleep uses milliseconds directly.
    """
    api  = call.get("api", "")
    args = {a["name"]: a["value"] for a in _safe_list(call.get("arguments", []))
            if isinstance(a, dict) and "name" in a and "value" in a}

    if api == "NtDelayExecution":
        # Interval is in 100-nanosecond units, negative means relative
        raw = args.get("Interval", "0")
        try:
            val = abs(int(str(raw), 0))   # handles hex strings
            return val / 10_000           # convert to ms
        except (ValueError, TypeError):
            return 0.0

    if api in ("Sleep", "WaitForSingleObject", "WaitForSingleObjectEx"):
        raw = args.get("dwMilliseconds", args.get("Milliseconds", "0"))
        try:
            val = int(str(raw), 0)
            return float(val) if val > 0 else 0.0
        except (ValueError, TypeError):
            return 0.0

    return 0.0


# =============================================================================
# MAIN EXTRACTOR
# =============================================================================

def extract_features(report: dict) -> dict[str, float]:
    """
    Extract all 55 features from a CAPEv2 report.json dict.

    Always returns a complete dict with all FEATURE_NAMES as keys.
    Missing or malformed fields default to 0.

    Parameters
    ----------
    report : dict
        Parsed content of report.json

    Returns
    -------
    dict[str, float]
        Feature name → numeric value (all values are floats/ints)
    """
    feat: dict[str, float] = {k: 0 for k in FEATURE_NAMES}

    # ── Unpack top-level sections ─────────────────────────────────────────────
    behavior  = _safe_dict(report.get("behavior"))
    processes = _safe_list(behavior.get("processes"))
    summary   = _safe_dict(behavior.get("summary"))
    network   = _safe_dict(report.get("network"))
    suricata  = _safe_dict(report.get("suricata"))
    cape_data = _safe_dict(report.get("CAPE"))
    sigs      = _safe_list(report.get("signatures"))
    ttps      = _safe_list(report.get("ttps"))
    dropped   = _safe_list(report.get("dropped"))
    procdump  = _safe_list(report.get("procdump"))

    # =========================================================================
    # GROUP 1 — BEHAVIORAL
    # =========================================================================

    # ── Process tree ──────────────────────────────────────────────────────────
    feat["proc_count"]      = len(processes)
    feat["proc_max_depth"]  = _process_tree_max_depth(processes)

    proc_names_lower = {
        str(p.get("process_name", "")).lower()
        for p in processes
    }
    feat["proc_unique_names"] = len(proc_names_lower)
    feat["proc_lolbin_count"] = len(proc_names_lower & LOLBINS)

    # ── API calls ─────────────────────────────────────────────────────────────
    all_calls: list[dict] = []
    for p in processes:
        all_calls.extend(_safe_list(p.get("calls")))

    feat["api_total_calls"]  = len(all_calls)

    api_names    = [c.get("api", "") for c in all_calls]
    api_counter  = Counter(api_names)
    feat["api_unique_calls"] = len(set(api_names) - {""})

    # ── API categories ────────────────────────────────────────────────────────
    cat_counter = Counter(c.get("category", "") for c in all_calls)
    feat["cat_registry"]      = cat_counter.get("registry",      0)
    feat["cat_process"]       = cat_counter.get("process",       0)
    feat["cat_filesystem"]    = cat_counter.get("filesystem",    0)
    feat["cat_system"]        = cat_counter.get("system",        0)
    feat["cat_network"]       = cat_counter.get("network",       0)
    feat["cat_misc"]          = cat_counter.get("misc",          0)
    feat["cat_threading"]     = cat_counter.get("threading",     0)
    feat["cat_synchronization"] = cat_counter.get("synchronization", 0)
    feat["cat_com"]           = cat_counter.get("com",           0)

    # ── File system (from summary) ────────────────────────────────────────────
    feat["fs_files_written"] = len(_safe_list(summary.get("write_files")))
    feat["fs_files_deleted"] = len(_safe_list(summary.get("delete_files")))
    feat["fs_files_read"]    = len(_safe_list(summary.get("read_files")))

    # ── Registry (from summary) ───────────────────────────────────────────────
    feat["reg_keys_written"] = len(_safe_list(summary.get("write_keys")))
    feat["reg_keys_deleted"] = len(_safe_list(summary.get("delete_keys")))

    # ── Commands, mutexes, services ───────────────────────────────────────────
    feat["cmd_executed_count"] = len(_safe_list(summary.get("executed_commands")))
    feat["mutexes_created"]    = len(_safe_list(summary.get("mutexes")))
    feat["services_created"]   = len(_safe_list(summary.get("created_services")))
    feat["services_started"]   = len(_safe_list(summary.get("started_services")))

    # ── Dropped files and process dumps ──────────────────────────────────────
    feat["dropped_files_count"] = len(dropped)
    feat["procdump_count"]      = len(procdump)

    # =========================================================================
    # GROUP 2 — EVASION SIGNALS
    # =========================================================================

    # ── Sleep / timing evasion ────────────────────────────────────────────────
    sleep_calls     = [c for c in all_calls if c.get("api") in _SLEEP_APIS]
    feat["evade_sleep_calls"]    = len(sleep_calls)
    feat["evade_sleep_total_ms"] = sum(
        _sleep_ms_from_call(c) for c in sleep_calls
    )

    # ── CPUID (VM detection via hardware fingerprinting) ──────────────────────
    feat["evade_cpuid_calls"] = sum(
        api_counter.get(a, 0) for a in _CPUID_APIS
    )

    # ── Debugger / analysis environment checks ────────────────────────────────
    feat["evade_debugger_check"] = sum(
        api_counter.get(a, 0) for a in _DEBUGGER_CHECK_APIS
    )
    feat["evade_antidebug_calls"] = sum(
        api_counter.get(a, 0) for a in _ANTI_DEBUG_APIS
    )

    # ── Process enumeration (checking what's running) ─────────────────────────
    feat["evade_proc_enum"] = sum(
        api_counter.get(a, 0) for a in _PROC_ENUM_APIS
    )

    # ── Host fingerprinting ───────────────────────────────────────────────────
    feat["evade_username_check"]    = sum(
        api_counter.get(a, 0) for a in _USERNAME_APIS
    )
    feat["evade_computername_check"] = sum(
        api_counter.get(a, 0) for a in _COMPUTERNAME_APIS
    )

    # ── VM artifact string detection ──────────────────────────────────────────
    # Scan all file paths and registry keys the sample touched
    all_accessed_strings = (
        _flatten_summary_field(summary.get("write_files"))
        + _flatten_summary_field(summary.get("read_files"))
        + _flatten_summary_field(summary.get("delete_files"))
        + _flatten_summary_field(summary.get("write_keys"))
        + _flatten_summary_field(summary.get("read_keys"))
        + _flatten_summary_field(summary.get("delete_keys"))
    )
    feat["evade_vm_artifact_strings"] = _count_vm_artifacts(all_accessed_strings)

    # ── LOLBin usage (also an evasion indicator) ──────────────────────────────
    feat["evade_lolbin_count"] = feat["proc_lolbin_count"]

    # ── Process injection / hollowing ─────────────────────────────────────────
    hollow_hits    = sum(api_counter.get(a, 0) for a in _HOLLOW_APIS)
    injection_hits = sum(api_counter.get(a, 0) for a in _INJECTION_APIS)
    # Hollowing requires BOTH unmap + write; score 1 if both present
    feat["evade_process_hollowing"] = int(
        hollow_hits > 0 and injection_hits > 0
    )
    feat["evade_injection_apis"] = injection_hits

    # ── Timing-based evasion ──────────────────────────────────────────────────
    feat["evade_timing_apis"] = sum(
        api_counter.get(a, 0) for a in _TIMING_APIS
    )

    # ── NtTestAlert repeated calls (sandbox heartbeat detection) ─────────────
    feat["evade_nop_sled"] = sum(
        api_counter.get(a, 0) for a in _NOP_SLED_APIS
    )

    # ── Memory manipulation ───────────────────────────────────────────────────
    feat["evade_memory_protect"] = sum(
        api_counter.get(a, 0) for a in _PROTECT_APIS
    )
    feat["evade_virtual_alloc"] = sum(
        api_counter.get(a, 0) for a in _ALLOC_APIS
    )

    # ── Composite evasion score ───────────────────────────────────────────────
    # Each binary evasion signal contributes 1 point.
    # This is the label source for the evasion classifier.
    evade_score = 0
    if feat["evade_sleep_calls"]          > 0: evade_score += 1
    if feat["evade_sleep_total_ms"]       > 3000: evade_score += 1   # >3s sleep
    if feat["evade_debugger_check"]       > 0: evade_score += 1
    if feat["evade_antidebug_calls"]      > 0: evade_score += 1
    if feat["evade_proc_enum"]            > 0: evade_score += 1
    if feat["evade_username_check"]       > 0: evade_score += 1
    if feat["evade_computername_check"]   > 0: evade_score += 1
    if feat["evade_vm_artifact_strings"]  > 0: evade_score += 1
    if feat["evade_lolbin_count"]         > 0: evade_score += 1
    if feat["evade_process_hollowing"]    > 0: evade_score += 1
    if feat["evade_injection_apis"]       > 0: evade_score += 1
    if feat["evade_timing_apis"]          > 0: evade_score += 1
    if feat["evade_cpuid_calls"]          > 0: evade_score += 1
    feat["evade_score"] = evade_score

    # =========================================================================
    # GROUP 3 — CAPE ARTIFACTS
    # =========================================================================

    # ── CAPE scoring and detections ───────────────────────────────────────────
    feat["malscore"]           = float(report.get("malscore") or 0)
    feat["cape_payload_count"] = len(_safe_list(cape_data.get("payloads")))
    feat["sig_count"]          = len(sigs)
    feat["ttp_count"]          = len(ttps)

    # ── Suricata network IDS ──────────────────────────────────────────────────
    feat["suricata_alert_count"] = len(_safe_list(suricata.get("alerts")))
    feat["suricata_http_count"]  = len(_safe_list(suricata.get("http")))
    feat["suricata_dns_count"]   = len(_safe_list(suricata.get("dns")))

    # ── Network activity ──────────────────────────────────────────────────────
    feat["net_domain_count"] = len(_safe_list(network.get("domains")))
    feat["net_http_count"]   = len(_safe_list(network.get("http")))
    feat["net_dns_count"]    = len(_safe_list(network.get("dns")))
    feat["net_udp_count"]    = len(_safe_list(network.get("udp")))
    feat["net_tcp_count"]    = len(_safe_list(network.get("tcp")))

    # ── Sanity check: all values must be numeric ──────────────────────────────
    for k, v in feat.items():
        if not isinstance(v, (int, float)):
            feat[k] = 0

    return feat


# =============================================================================
# CONVENIENCE: load from file path
# =============================================================================

def extract_features_from_file(report_path: str | Path) -> dict[str, float]:
    """
    Load report.json from disk and extract features.

    Parameters
    ----------
    report_path : str or Path
        Path to report.json

    Returns
    -------
    dict[str, float]  — same as extract_features()
    """
    report_path = Path(report_path)
    with open(report_path, errors="replace") as f:
        report = json.load(f)
    return extract_features(report)


# =============================================================================
# QUICK SELF-TEST  (python cape_feature_extractor.py <path/to/report.json>)
# =============================================================================

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python cape_feature_extractor.py <report.json>")
        sys.exit(1)

    path = Path(sys.argv[1])
    if not path.exists():
        print(f"File not found: {path}")
        sys.exit(1)

    features = extract_features_from_file(path)

    print(f"\n{'='*55}")
    print(f"  Feature extraction: {path.name}")
    print(f"{'='*55}")

    print("\n── Group 1: Behavioral ──────────────────────────────")
    behavioral = [k for k in FEATURE_NAMES if not k.startswith("evade_")
                  and k not in ("malscore", "cape_payload_count", "sig_count",
                                "ttp_count", "suricata_alert_count",
                                "suricata_http_count", "suricata_dns_count",
                                "net_domain_count", "net_http_count",
                                "net_dns_count", "net_udp_count", "net_tcp_count")]
    for k in behavioral:
        print(f"  {k:<30} {features[k]}")

    print("\n── Group 2: Evasion signals ─────────────────────────")
    for k in FEATURE_NAMES:
        if k.startswith("evade_"):
            print(f"  {k:<30} {features[k]}")

    print("\n── Group 3: CAPE artifacts ──────────────────────────")
    cape_keys = ["malscore", "cape_payload_count", "sig_count", "ttp_count",
                 "suricata_alert_count", "suricata_http_count",
                 "suricata_dns_count", "net_domain_count", "net_http_count",
                 "net_dns_count", "net_udp_count", "net_tcp_count"]
    for k in cape_keys:
        print(f"  {k:<30} {features[k]}")

    print(f"\n  Total features: {len(features)}")
    print(f"  Evasion score:  {features['evade_score']}/13")
    print(f"  Malscore:       {features['malscore']}")
    print(f"{'='*55}\n")