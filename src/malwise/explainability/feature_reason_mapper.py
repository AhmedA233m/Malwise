"""
Feature-to-Security-Meaning Mapping Module.

Maps all features used by Malwise static and dynamic models
to human-readable security explanations.

Static model : 82 features (PE header, strings, entropy, imports/exports)
Dynamic model: 50 features (API calls, file system, registry, evasion, process)
"""

# ─────────────────────────────────────────────────────────────────────────────
# DYNAMIC MODEL FEATURES  (50 features — current model)
# ─────────────────────────────────────────────────────────────────────────────
DYNAMIC_FEATURE_REASONS = {

    # ── API Call Patterns ─────────────────────────────────────────────────────
    "api_total_calls": (
        "Total number of API calls made during execution. Malware typically makes "
        "a high volume of system calls to perform its malicious operations, whereas "
        "simple benign utilities tend to make fewer calls."
    ),
    "api_unique_calls": (
        "Number of distinct API functions called. A wide variety of API calls often "
        "indicates that the file is performing multiple types of operations, which "
        "is characteristic of multi-stage malware."
    ),
    "api_calls_per_proc": (
        "Average number of API calls per process. Unusually high values can indicate "
        "intensive system interaction, injection activity, or automated malicious behavior."
    ),
    "api_virtualallocex_count": (
        "Number of calls to VirtualAllocEx or NtAllocateVirtualMemory, which allocate "
        "memory in a remote process. This is a strong indicator of process injection — "
        "a technique malware uses to hide inside legitimate processes."
    ),
    "api_writeprocessmemory_count": (
        "Number of WriteProcessMemory calls. Writing into another process's memory "
        "is a hallmark of code injection attacks, where malware injects its payload "
        "into a trusted process to evade detection."
    ),
    "api_createremotethread_count": (
        "Number of CreateRemoteThread or NtCreateThreadEx calls. Creating a thread in "
        "a remote process is the final step of classic process injection, allowing "
        "malware to execute injected code within a victim process."
    ),
    "api_setwindowshookex_count": (
        "Number of SetWindowsHookEx calls. This API is used to intercept system events "
        "like keystrokes, making it a known technique for keyloggers and spyware."
    ),
    "api_ntmapviewofsection_count": (
        "Number of NtMapViewOfSection calls. Mapping shared memory sections into a "
        "remote process is an advanced injection technique used to bypass security "
        "tools that monitor WriteProcessMemory."
    ),
    "api_isdebuggerpresent_count": (
        "Number of IsDebuggerPresent calls. Malware frequently checks whether it is "
        "running inside a debugger or sandbox environment to avoid analysis. Any call "
        "to this API is a significant anti-analysis signal."
    ),
    "api_cryptencrypt_count": (
        "Number of encryption API calls (CryptEncrypt, BCryptEncrypt). Encryption is "
        "used by ransomware to lock files and by other malware to encrypt its "
        "communications with command-and-control servers."
    ),
    "api_cryptdecrypt_count": (
        "Number of decryption API calls (CryptDecrypt, BCryptDecrypt). Decryption "
        "at runtime is a classic technique for unpacking obfuscated malware payloads "
        "or decrypting received commands from a C2 server."
    ),
    "api_regsetvalueex_count": (
        "Number of RegSetValueEx calls. Writing to the Windows registry is commonly "
        "used by malware to establish persistence, so the malware automatically "
        "restarts when the system reboots."
    ),
    "api_createservice_count": (
        "Number of CreateService calls. Installing itself as a Windows service is a "
        "persistence mechanism used by backdoors and trojans to survive system restarts."
    ),

    # ── Process Behavior ──────────────────────────────────────────────────────
    "proc_count": (
        "Total number of processes spawned during execution. Malware often creates "
        "child processes to carry out different stages of its attack, such as "
        "persistence installation or payload delivery."
    ),
    "proc_unique_names": (
        "Number of distinct process names. High diversity in spawned process names "
        "may indicate lateral movement or the use of multiple attack tools."
    ),
    "proc_max_depth": (
        "Maximum depth of the process tree. Deep process chains (e.g., malware → "
        "cmd.exe → powershell.exe → child) are characteristic of multi-stage "
        "attacks and obfuscated execution chains."
    ),
    "proc_suspicious_parents": (
        "Number of processes spawned from suspicious parent processes (e.g., Word "
        "spawning PowerShell). This is a strong indicator of exploitation or "
        "malicious macro execution."
    ),
    "proc_powershell_count": (
        "Number of PowerShell processes spawned. PowerShell is widely abused by "
        "malware for fileless attacks, downloading payloads, and executing encoded "
        "commands that evade traditional signature-based detection."
    ),
    "proc_cmd_count": (
        "Number of cmd.exe processes spawned. Command prompt usage during execution "
        "can indicate scripted attack behavior, lateral movement, or system "
        "reconnaissance commands."
    ),
    "proc_script_host_count": (
        "Number of script host processes (wscript.exe, cscript.exe). Script hosts "
        "are commonly abused by malware to execute VBScript or JavaScript-based "
        "droppers and downloaders."
    ),
    "proc_living_off_land_count": (
        "Number of LOLBin (Living-off-the-Land Binary) processes used, such as "
        "certutil.exe, mshta.exe, or regsvr32.exe. Malware uses these trusted "
        "Windows tools to execute malicious code while evading detection."
    ),

    # ── File System ───────────────────────────────────────────────────────────
    "fs_files_created": (
        "Number of files created during execution. Malware commonly drops additional "
        "payloads, configuration files, or encrypted data to disk as part of its attack."
    ),
    "fs_files_deleted": (
        "Number of files deleted. Self-deletion and cleanup of evidence is a common "
        "malware behavior to hinder forensic investigation after an attack."
    ),
    "fs_files_modified": (
        "Number of files modified. Widespread file modification is a key indicator "
        "of ransomware activity, which encrypts victim files for extortion."
    ),
    "fs_files_in_temp": (
        "Number of files created or accessed in the Temp directory. Malware frequently "
        "uses the Temp folder to stage payloads and executables because it is writable "
        "and less likely to be monitored."
    ),
    "fs_files_in_appdata": (
        "Number of files created or accessed in the AppData directory. This location "
        "is a common malware persistence target as it does not require administrator "
        "privileges to write to."
    ),
    "fs_files_in_startup": (
        "Number of files placed in Windows Startup folders. Writing to Startup "
        "directories is a classic persistence technique that ensures the malware "
        "executes automatically on every system boot."
    ),
    "fs_files_in_system32": (
        "Number of files accessed or created in System32. Legitimate access to "
        "System32 is common, but combined with other signals it can indicate "
        "rootkit installation or DLL hijacking."
    ),
    "fs_unique_extensions": (
        "Number of distinct file extensions accessed. Ransomware typically targets "
        "a wide variety of file types (documents, images, databases), which would "
        "show a high number of unique extensions."
    ),
    "fs_executable_drops": (
        "Number of executable files (.exe, .dll, .scr) dropped to disk. Dropping "
        "executables is a strong malware indicator — it typically represents a "
        "dropper delivering its payload to the victim system."
    ),

    # ── Registry ──────────────────────────────────────────────────────────────
    "reg_keys_read": (
        "Number of registry keys read. Malware often reads registry keys to gather "
        "system information, check for the presence of security software, or "
        "detect sandbox environments before executing its payload."
    ),
    "reg_keys_written": (
        "Number of registry keys written. Registry writes are used for persistence, "
        "configuration storage, and disabling security settings."
    ),
    "reg_keys_deleted": (
        "Number of registry keys deleted. Deleting registry keys can indicate "
        "evidence cleanup after an attack or removal of competing malware."
    ),
    "reg_run_key_writes": (
        "Number of writes to Run/RunOnce registry keys. These keys are one of the "
        "most common persistence mechanisms — any value written here will execute "
        "automatically when a user logs in."
    ),
    "reg_uac_modifications": (
        "Attempts to modify UAC (User Account Control) settings. Disabling UAC is "
        "a privilege escalation technique that allows malware to perform "
        "administrator-level actions without user prompts."
    ),
    "reg_security_modifications": (
        "Writes to Windows Defender, SecurityCenter, or Firewall registry keys. "
        "Modifying these keys is a direct attempt by malware to disable the "
        "system's built-in security defenses."
    ),
    "reg_browser_modifications": (
        "Writes to browser-related registry keys (Chrome, Firefox, IE). This is "
        "characteristic of browser hijackers, adware, and credential-stealing "
        "malware that targets browser settings or saved passwords."
    ),

    # ── Evasion ───────────────────────────────────────────────────────────────
    "evade_score": (
        "Composite evasion score combining multiple anti-analysis signals (VM checks, "
        "sleep abuse, anti-debug, timing checks, process enumeration). A higher score "
        "means the file is actively trying to detect and evade security analysis tools."
    ),
    "evade_sleep_calls_count": (
        "Number of Sleep or NtDelayExecution calls. Malware uses extended sleep calls "
        "to delay execution until sandbox analysis timeouts expire, avoiding behavioral "
        "detection by security tools with limited analysis windows."
    ),
    "evade_sleep_total_duration": (
        "Total time spent in sleep calls. Sleeping for very long periods (e.g., "
        "several minutes) is a classic sandbox evasion technique, since automated "
        "analysis typically times out after 1-3 minutes."
    ),
    "evade_vm_artifact_checks": (
        "Number of VM/sandbox artifact checks found in registry reads (VirtualBox, "
        "VMware, QEMU, Cuckoo, CAPE keywords). Malware actively scans for these "
        "artifacts to detect if it is running in an analysis environment."
    ),
    "evade_username_checks": (
        "Number of calls to username/computer name APIs. Malware checks usernames and "
        "hostnames against known sandbox values (e.g., 'SANDBOX', 'CUCKOO') to "
        "determine if it is being analyzed."
    ),
    "evade_timing_checks": (
        "Number of timing-related API calls (GetTickCount, QueryPerformanceCounter). "
        "Timing attacks detect sandboxes by measuring how fast time passes — sandboxes "
        "often run faster or slower than real machines."
    ),
    "evade_process_enumeration": (
        "Number of process enumeration calls (CreateToolhelp32Snapshot, Process32Next). "
        "Malware enumerates running processes to detect security tools, AV software, "
        "or analyst tools like Process Monitor and Wireshark."
    ),

    # ── Static features extracted from CAPE report ────────────────────────────
    "bin_size": (
        "File size in bytes. Very small or very large files can be suspicious — "
        "small files may be droppers or downloaders, while very large files may "
        "contain embedded encrypted payloads."
    ),
    "bin_entropy_avg": (
        "Average entropy across all PE sections. High entropy indicates encrypted "
        "or compressed content, which is a common characteristic of packed malware "
        "trying to hide its true code from static analysis."
    ),
    "bin_entropy_max": (
        "Maximum section entropy. A single section with very high entropy (>7.0) "
        "is a strong packing indicator — legitimate software rarely has sections "
        "this compressed or encrypted."
    ),
    "bin_exports_count": (
        "Number of exported functions. DLLs that export many functions are often "
        "legitimate libraries, while malicious DLLs may export few or suspicious "
        "functions to maintain a low profile."
    ),
    "bin_strings_suspicious_count": (
        "Number of suspicious strings found (URLs, cmd.exe, powershell, kernel32, "
        "CreateRemoteThread). Embedded suspicious strings are strong indicators of "
        "malicious intent."
    ),
    "bin_is_packed_indicator": (
        "Binary indicator of packing (1 if max section entropy > 7.0). Packed files "
        "decompress themselves at runtime to hide their true functionality from "
        "static analysis tools."
    ),
}

# ─────────────────────────────────────────────────────────────────────────────
# STATIC MODEL FEATURES  (82 features — PE header analysis)
# ─────────────────────────────────────────────────────────────────────────────
STATIC_FEATURE_REASONS = {

    # ── Validation ────────────────────────────────────────────────────────────
    "is_valid": (
        "Whether the PE file passes structural validation. Invalid PE files may be "
        "deliberately malformed to exploit parser vulnerabilities."
    ),
    "validation_error_count": (
        "Number of structural validation errors. Malformed PE headers can indicate "
        "deliberate obfuscation or an attempt to confuse security tools."
    ),
    "validation_errors": (
        "Presence of any validation errors in the PE structure."
    ),

    # ── PE Header ─────────────────────────────────────────────────────────────
    "file_size": (
        "Size of the PE file. Very small files may be droppers; unusually large "
        "files may contain embedded encrypted payloads."
    ),
    "machine_type": (
        "Target CPU architecture. Unusual or mismatched architecture values can "
        "indicate a tampered or cross-compiled malicious binary."
    ),
    "number_of_sections": (
        "Number of PE sections. Unusually few or many sections can be a packing "
        "or obfuscation indicator."
    ),
    "timestamp": (
        "PE compilation timestamp. Timestamps in the distant past or future often "
        "indicate tampering — malware authors frequently forge timestamps to "
        "avoid time-based detection rules."
    ),
    "characteristics": (
        "PE header characteristic flags. Unusual flag combinations may indicate "
        "a non-standard or deliberately crafted executable."
    ),
    "magic": (
        "PE magic number identifying the optional header format (PE32 or PE32+). "
        "Unexpected values may indicate format manipulation."
    ),
    "size_of_code": (
        "Size of the executable code section. Very small or very large code sections "
        "relative to file size can indicate packing or embedded payloads."
    ),
    "address_of_entry_point": (
        "Memory address of the executable's entry point. Unusual entry point values "
        "may indicate packing, patching, or anti-analysis tricks."
    ),
    "image_base": (
        "Preferred memory load address. Non-standard values may indicate obfuscation "
        "or a custom loader designed to complicate analysis."
    ),
    "dll_characteristics": (
        "DLL security flags (ASLR, DEP, CFG etc.). Malware often disables these "
        "security features to make exploitation easier."
    ),
    "checksum": (
        "PE file integrity checksum. A mismatch between the stored and actual "
        "checksum indicates the file has been modified after compilation."
    ),
    "subsystem": (
        "Windows subsystem type (GUI, console, driver). Mismatched subsystem values "
        "relative to the file's behavior can indicate deception."
    ),

    # ── Sections ──────────────────────────────────────────────────────────────
    "num_sections": (
        "Number of PE sections. Packers often reduce sections to a minimum, while "
        "some malware adds extra sections to hide payloads."
    ),
    "avg_section_entropy": (
        "Average entropy of all sections. High average entropy across sections is "
        "a strong indicator of encryption or compression used to hide malicious code."
    ),
    "max_section_entropy": (
        "Highest entropy value found in any single section. Values above 7.0 strongly "
        "suggest the section is encrypted or compressed — a hallmark of packed malware."
    ),
    "min_section_entropy": (
        "Lowest entropy value found in any section."
    ),
    "num_executable_sections": (
        "Number of sections marked as executable. Multiple executable sections are "
        "unusual in legitimate software and may indicate injected shellcode or "
        "a multi-stage unpacking routine."
    ),
    "num_writable_sections": (
        "Number of sections with write permissions. Writable executable sections "
        "are a major security concern and are often used by self-modifying malware."
    ),
    "num_suspicious_sections": (
        "Number of sections with suspicious names or attributes (e.g., non-standard "
        "section names used by common packers like UPX)."
    ),
    "avg_section_size": (
        "Average size of PE sections."
    ),
    "max_section_size": (
        "Size of the largest section. An unusually large section may hide an "
        "embedded encrypted payload or compressed malware code."
    ),
    "min_section_size": (
        "Size of the smallest section."
    ),

    # ── Strings ───────────────────────────────────────────────────────────────
    "num_strings": (
        "Total number of extractable strings. Legitimate software typically has "
        "many readable strings; very few strings often indicate heavy obfuscation."
    ),
    "avg_string_length": (
        "Average length of strings found in the binary. Unusual averages can indicate "
        "base64-encoded data or other forms of obfuscated content."
    ),
    "max_string_length": (
        "Length of the longest string. Very long strings may encode embedded payloads "
        "or configuration data."
    ),
    "num_urls": (
        "Number of URLs found embedded in the binary. URLs are used by malware to "
        "contact command-and-control servers or download additional payloads."
    ),
    "num_ips": (
        "Number of IP addresses found. Hardcoded IPs are often C2 server addresses."
    ),
    "num_registry": (
        "Number of registry path strings. Many registry paths may indicate "
        "persistence mechanisms or system reconnaissance."
    ),
    "num_file_paths": (
        "Number of file path strings. Hardcoded file paths can reveal malware "
        "installation locations or targeted file paths."
    ),
    "num_dll_mentions": (
        "Number of DLL names mentioned in strings. Unusual DLLs may indicate "
        "side-loading or injection targets."
    ),
    "num_exe_mentions": (
        "Number of executable names mentioned. References to system tools may "
        "indicate LOLBin abuse planning."
    ),
    "num_suspicious_strings": (
        "Number of strings matching known malicious patterns (cmd, powershell, "
        "CreateRemoteThread, etc.)."
    ),

    # ── Imports / Exports ─────────────────────────────────────────────────────
    "num_imported_dlls": (
        "Number of DLLs imported. Very few imports often indicate packing — "
        "packed malware resolves its own imports at runtime to hide its capabilities."
    ),
    "num_imported_functions": (
        "Number of imported functions. The combination of imported functions reveals "
        "the file's capabilities — suspicious imports include memory allocation, "
        "process injection, and network functions."
    ),
    "num_exported_functions": (
        "Number of exported functions. Malicious DLLs often export minimal or "
        "strangely named functions."
    ),
    "num_suspicious_imports": (
        "Number of suspicious imported functions (VirtualAlloc, WriteProcessMemory, "
        "CreateRemoteThread, etc.). These directly indicate injection or "
        "anti-analysis capabilities."
    ),

    # ── Packer Detection ──────────────────────────────────────────────────────
    "packer_upx_sections": (
        "Presence of UPX packer section names. UPX is the most commonly used "
        "packer — malware uses it to compress and hide its code."
    ),
    "packer_known_section_names": (
        "Presence of section names associated with known packers. Packer signatures "
        "in section names indicate the file was deliberately compressed or obfuscated."
    ),
    "packer_high_entropy_sections": (
        "Number of high-entropy sections found. Each high-entropy section is likely "
        "an encrypted or compressed code blob."
    ),
    "packer_few_imports": (
        "Indicator that very few imports are present. Packed malware often imports "
        "only a handful of functions, resolving the rest dynamically at runtime."
    ),
    "packer_executable_writable_sections": (
        "Number of sections that are both executable and writable. These sections "
        "can self-modify at runtime, a hallmark of unpacking routines."
    ),
    "packer_suspicion_score": (
        "Composite packing suspicion score combining entropy, section names, and "
        "import characteristics. Higher scores indicate higher likelihood of packing."
    ),
    "is_likely_packed": (
        "Binary indicator of packing. A packed file hides its true functionality "
        "until it unpacks itself in memory during execution."
    ),

    # ── File metadata ─────────────────────────────────────────────────────────
    "file_entropy": (
        "Overall file entropy. High entropy across the entire file is a strong "
        "indicator of encryption or packing."
    ),
    "is_high_entropy": (
        "Binary indicator that the overall file entropy exceeds the high-entropy "
        "threshold, suggesting packing or encryption."
    ),

    # ── Suspicious API detection (static) ─────────────────────────────────────
    "api_injection_count": (
        "Number of injection-related APIs detected in imports (VirtualAllocEx, "
        "WriteProcessMemory, CreateRemoteThread). Static presence of these imports "
        "indicates the file has process injection capability."
    ),
    "api_network_count": (
        "Number of network-related APIs in imports. High network API counts suggest "
        "the file communicates externally — characteristic of RATs, downloaders, "
        "and C2-connected malware."
    ),
    "api_registry_count": (
        "Number of registry-related APIs in imports. Files with many registry imports "
        "likely perform persistence or configuration operations."
    ),
    "api_file_count": (
        "Number of file-related APIs in imports."
    ),
    "api_process_count": (
        "Number of process-related APIs in imports. High counts suggest the file "
        "interacts heavily with other processes."
    ),
    "api_keylogging_count": (
        "Number of keylogging-related APIs (SetWindowsHookEx, GetAsyncKeyState). "
        "Direct indicator of spyware or credential-stealing capability."
    ),
    "api_antidebug_count": (
        "Number of anti-debug APIs in imports (IsDebuggerPresent, NtQueryInformationProcess). "
        "Presence of these imports indicates the file is designed to resist analysis."
    ),
    "api_service_control_count": (
        "Number of service control APIs (CreateService, StartService). Indicates "
        "the file can install itself as a Windows service for persistence."
    ),
    "api_total_suspicious_count": (
        "Total count of all suspicious API imports. Higher values indicate a "
        "broader range of malicious capabilities built into the file."
    ),
    "api_num_categories_triggered": (
        "Number of distinct suspicious API categories triggered. A file that "
        "imports APIs across many suspicious categories (injection + keylogging + "
        "network + anti-debug) is highly likely to be sophisticated malware."
    ),
}

# Combined map
FEATURE_REASON_MAP = {**DYNAMIC_FEATURE_REASONS, **STATIC_FEATURE_REASONS}

# ─────────────────────────────────────────────────────────────────────────────
# Human-readable display names for features
# ─────────────────────────────────────────────────────────────────────────────
FEATURE_DISPLAY_NAMES = {
    # Dynamic
    "api_total_calls":             "Total API Calls",
    "api_unique_calls":            "Unique API Functions",
    "api_calls_per_proc":          "API Calls per Process",
    "api_virtualallocex_count":    "Remote Memory Allocation",
    "api_writeprocessmemory_count":"Write to Remote Process",
    "api_createremotethread_count":"Remote Thread Creation",
    "api_setwindowshookex_count":  "Windows Hook Installation",
    "api_ntmapviewofsection_count":"Memory Section Mapping",
    "api_isdebuggerpresent_count": "Debugger Detection Calls",
    "api_cryptencrypt_count":      "Encryption API Calls",
    "api_cryptdecrypt_count":      "Decryption API Calls",
    "api_regsetvalueex_count":     "Registry Write Calls",
    "api_createservice_count":     "Service Installation Calls",
    "proc_count":                  "Processes Spawned",
    "proc_unique_names":           "Unique Process Names",
    "proc_max_depth":              "Process Tree Depth",
    "proc_suspicious_parents":     "Suspicious Parent Processes",
    "proc_powershell_count":       "PowerShell Processes",
    "proc_cmd_count":              "Command Prompt Processes",
    "proc_script_host_count":      "Script Host Processes",
    "proc_living_off_land_count":  "LOLBin Processes Used",
    "fs_files_created":            "Files Created",
    "fs_files_deleted":            "Files Deleted",
    "fs_files_modified":           "Files Modified",
    "fs_files_in_temp":            "Files in Temp Folder",
    "fs_files_in_appdata":         "Files in AppData",
    "fs_files_in_startup":         "Files in Startup Folder",
    "fs_files_in_system32":        "Files in System32",
    "fs_unique_extensions":        "Unique File Extensions Accessed",
    "fs_executable_drops":         "Executable Files Dropped",
    "reg_keys_read":               "Registry Keys Read",
    "reg_keys_written":            "Registry Keys Written",
    "reg_keys_deleted":            "Registry Keys Deleted",
    "reg_run_key_writes":          "Run Key Writes (Persistence)",
    "reg_uac_modifications":       "UAC Bypass Attempts",
    "reg_security_modifications":  "Security Settings Modified",
    "reg_browser_modifications":   "Browser Settings Modified",
    "evade_score":                 "Evasion Score",
    "evade_sleep_calls_count":     "Sleep/Delay Calls",
    "evade_sleep_total_duration":  "Total Sleep Duration (ms)",
    "evade_vm_artifact_checks":    "VM/Sandbox Artifact Checks",
    "evade_username_checks":       "Username/Hostname Checks",
    "evade_timing_checks":         "Timing Attack Calls",
    "evade_process_enumeration":   "Process Enumeration Calls",
    "bin_size":                    "File Size",
    "bin_entropy_avg":             "Average Section Entropy",
    "bin_entropy_max":             "Maximum Section Entropy",
    "bin_exports_count":           "Exported Functions",
    "bin_strings_suspicious_count":"Suspicious Strings",
    "bin_is_packed_indicator":     "Packing Detected",
    # Static
    "num_suspicious_imports":      "Suspicious API Imports",
    "max_section_entropy":         "Maximum Section Entropy",
    "packer_suspicion_score":      "Packing Suspicion Score",
    "is_likely_packed":            "Likely Packed",
    "num_urls":                    "Embedded URLs",
    "num_suspicious_strings":      "Suspicious Strings",
    "api_injection_count":         "Injection API Imports",
    "api_antidebug_count":         "Anti-Debug API Imports",
    "api_keylogging_count":        "Keylogging API Imports",
    "num_imported_dlls":           "Imported DLL Count",
    "file_entropy":                "Overall File Entropy",
}

DEFAULT_EXPLANATION = (
    "This feature contributes to the model's detection decision based on "
    "patterns learned from thousands of malware and benign samples."
)


# ─────────────────────────────────────────────────────────────────────────────
# PUBLIC INTERFACE
# ─────────────────────────────────────────────────────────────────────────────
def get_feature_reason(feature_name: str) -> str:
    return FEATURE_REASON_MAP.get(feature_name, DEFAULT_EXPLANATION)


def get_feature_display_name(feature_name: str) -> str:
    return FEATURE_DISPLAY_NAMES.get(feature_name, feature_name.replace("_", " ").title())


def is_feature_known(feature_name: str) -> bool:
    return feature_name in FEATURE_REASON_MAP


def get_all_feature_mappings() -> dict:
    return FEATURE_REASON_MAP.copy()