"""
Feature-to-Security-Meaning Mapping Module.

Maps real Malwise static + dynamic features to human-readable explanations.
"""

# =====================================================
# FEATURE → HUMAN EXPLANATION MAP
# =====================================================

FEATURE_REASON_MAP = {

    # ==============================
    # 🔵 STATIC FEATURES (YOUR MODEL)
    # ==============================

    "characteristics": (
        "Represents PE header flags. Certain combinations may indicate unusual "
        "compilation or suspicious executable structure."
    ),

    "image_base": (
        "Specifies the memory address where the executable is loaded. Unusual "
        "values may indicate obfuscation or custom loaders."
    ),

    "num_urls": (
        "Number of URLs found in the binary. Malware often contains URLs for "
        "command-and-control servers or payload downloads."
    ),

    "packer_suspicion_score": (
        "Indicates likelihood of packing or obfuscation. Packed files are often "
        "used by malware to hide their behavior."
    ),

    "num_dll_mentions": (
        "Number of referenced DLLs. High usage may indicate interaction with "
        "system-level functionality or external libraries."
    ),

    "avg_string_length": (
        "Average length of strings in the binary. Abnormal values may indicate "
        "encoded or obfuscated content."
    ),

    "timestamp": (
        "Compilation timestamp. Suspicious or unrealistic timestamps may indicate "
        "tampering or spoofing."
    ),

    "max_section_entropy": (
        "High entropy suggests encryption or packing, commonly used by malware "
        "to evade detection."
    ),

    "checksum": (
        "File integrity value. Unexpected values may indicate modification or tampering."
    ),

    "minor_linker_version": (
        "Compiler version detail. Rare or outdated versions may indicate suspicious builds."
    ),


    # ==============================
    # 🔴 DYNAMIC FEATURES (YOUR CAPE)
    # ==============================

    "cat_process": (
        "Represents process-related activity such as process creation. Malware often "
        "spawns processes for execution or injection."
    ),

    "cat_notification": (
        "Represents system notification or signaling activity. Typically benign, "
        "but unusual patterns may indicate hidden behavior."
    ),

    "cat_system": (
        "System-level operations performed during execution. May include system calls "
        "or low-level interactions."
    ),

    "cat_registry": (
        "Registry interaction activity. Malware often modifies registry entries for "
        "persistence or configuration."
    ),

    "cat_filesystem": (
        "File system activity such as file creation or modification. Malware often "
        "drops additional payloads."
    ),

    "cat_threading": (
        "Thread creation behavior. Used in parallel execution or stealth techniques."
    ),

    "cat_synchronization": (
        "Synchronization mechanisms like mutex usage. Malware uses these to prevent "
        "multiple instances or coordinate execution."
    ),

    "cat_misc": (
        "Miscellaneous behavior not fitting into other categories. May indicate "
        "non-standard operations."
    ),

    "cat_device": (
        "Device-level interaction. Rare in benign software and may indicate low-level activity."
    ),

    "cat_hooking": (
        "Hooking behavior used to intercept system calls or APIs, often used in malware."
    ),


    # ==============================
    # 📊 COUNT / STAT FEATURES
    # ==============================

    "total_recursive_files": (
        "Number of files accessed or created during execution. High values may indicate "
        "file dropping or scanning behavior."
    ),

    "total_recursive_files_log1p": (
        "Log-scaled version of file activity. Used to normalize large values."
    ),

    "total_bson_docs": (
        "Total number of behavioral events recorded. Higher values indicate more activity."
    ),

    "total_bson_docs_log1p": (
        "Log-scaled behavioral event count."
    ),

    "aux_file_count": (
        "Number of auxiliary files created during execution."
    ),

    "aux_file_count_log1p": (
        "Log-scaled auxiliary file count."
    ),

    "bson_file_count_parsed": (
        "Number of behavior log files parsed. Indicates analysis completeness."
    ),

    "has_behavior_log": (
        "Indicates whether behavioral logs were generated."
    ),

    "count_.json": (
        "Presence of JSON files, often used for structured logs or configuration."
    ),

    "count_.json_log1p": (
        "Log-scaled JSON file count."
    ),

    "count_.log": (
        "Number of log files generated during execution."
    ),

    "count_.log_log1p": (
        "Log-scaled log file count."
    ),

    "count__no_ext_": (
        "Files without extensions. May indicate temporary or hidden files."
    ),

    "count__no_ext__log1p": (
        "Log-scaled count of files without extensions."
    ),

    "cat_device_ratio": (
        "Ratio of device-related operations compared to total behavior."
    ),

    "has_file_files_json": (
        "Indicates whether files.json artifact exists in analysis."
    ),
}


# =====================================================
# DEFAULT FALLBACK
# =====================================================

DEFAULT_EXPLANATION = (
    "This feature contributes to the model's decision, but no specific interpretation is available."
)


# =====================================================
# HELPER FUNCTIONS
# =====================================================

def get_feature_reason(feature_name):
    return FEATURE_REASON_MAP.get(feature_name, DEFAULT_EXPLANATION)


def is_feature_known(feature_name):
    return feature_name in FEATURE_REASON_MAP


def add_custom_feature_reason(feature_name, explanation):
    FEATURE_REASON_MAP[feature_name] = explanation


def get_all_feature_mappings():
    return FEATURE_REASON_MAP.copy()