"""
Feature-to-Security-Meaning Mapping Module.

This module maps technical PE feature names to human-readable security explanations.
Used to convert raw SHAP values into meaningful security insights.
"""

# Dictionary mapping PE feature names to security meanings
FEATURE_REASON_MAP = {
    # Basic structure features
    "entropy": (
        "High entropy may indicate that the file is packed or obfuscated, which is "
        "common in malware to evade detection."
    ),
    "num_sections": (
        "An unusual number of sections can suggest tampering, packing, or an uncommon "
        "executable structure that may be suspicious."
    ),
    
    # Import-based features
    "suspicious_api_count": (
        "A high number of suspicious API imports may indicate malicious capabilities "
        "such as process injection, persistence mechanisms, or network behavior."
    ),
    "imports_createprocess": (
        "The CreateProcess API is commonly used to spawn child processes. In malware, "
        "this is often used for process injection or running additional malicious payloads."
    ),
    "imports_writeprocessmemory": (
        "The WriteProcessMemory API allows writing to another process's memory. Malware "
        "often uses this for code injection into legitimate processes."
    ),
    "imports_virtualalloc": (
        "VirtualAlloc allocates memory with custom protections. Malware frequently uses "
        "this to allocate space for unpacking or executing shellcode."
    ),
    
    # Section features
    "rwx_sections": (
        "Writable and executable sections are suspicious because legitimate code rarely "
        "needs both. This pattern is often seen in packing, shellcode, or runtime code generation."
    ),
    "writable_sections": (
        "Writable code sections are unusual and may indicate dynamic code modification "
        "or unpacking behavior typical of malware."
    ),
    "executable_sections": (
        "Executable sections with suspicious names or positions may indicate injected code "
        "or unusual program structure."
    ),
    
    # Header and structure features
    "suspicious_imports": (
        "Imports from unusual or suspicious DLLs (not standard system libraries) can "
        "indicate use of third-party exploits, obfuscation tools, or behavior that "
        "legitimate programs rarely perform."
    ),
    "entry_point_anomaly": (
        "An unusual entry point address may indicate tampering with the PE header or "
        "custom loaders used in malware to hide the actual code."
    ),
    
    # String-based features
    "suspicious_strings_count": (
        "High counts of suspicious strings (URLs, registry keys, command patterns) suggest "
        "the file contains malicious logic or communication capabilities."
    ),
    "powershell_indicators": (
        "Presence of PowerShell indicators suggests the malware may use PowerShell for "
        "code execution, lateral movement, or privilege escalation."
    ),
    "cmd_indicators": (
        "Command prompt indicators suggest the malware uses cmd.exe to execute system commands "
        "or perform reconnaissance."
    ),
    
    # Behavioral/Dynamic features (for future integration)
    "process_created": (
        "Creating child processes is common in malware for spawning additional malicious "
        "code or running system commands."
    ),
    "registry_modified": (
        "Modifying the registry is often a sign of persistence mechanisms, trying to "
        "survive across reboots."
    ),
    "file_written": (
        "Writing files to disk may indicate the malware is dropping additional payloads "
        "or creating persistence mechanisms."
    ),
    "network_connection": (
        "Network connections suggest the malware may be receiving commands, exfiltrating data, "
        "or downloading additional payloads."
    ),
    "dns_query": (
        "DNS queries may indicate attempts to resolve command-and-control servers or "
        "other infrastructure for malicious communication."
    ),
}

# Default fallback explanation for unknown features
DEFAULT_EXPLANATION = (
    "This feature was identified as a significant contributor. Further analysis recommended."
)


def get_feature_reason(feature_name):
    """
    Get a human-readable security explanation for a feature.
    
    Args:
        feature_name (str): The name of the PE feature
        
    Returns:
        str: A readable explanation of what this feature indicates for malware detection.
             Returns a default message if the feature is not in the mapping.
    """
    return FEATURE_REASON_MAP.get(feature_name, DEFAULT_EXPLANATION)


def is_feature_known(feature_name):
    """
    Check if a feature has a known explanation mapping.
    
    Args:
        feature_name (str): The name of the PE feature
        
    Returns:
        bool: True if the feature is in the mapping, False otherwise
    """
    return feature_name in FEATURE_REASON_MAP


def add_custom_feature_reason(feature_name, explanation):
    """
    Add or override a feature explanation (for runtime customization).
    
    Args:
        feature_name (str): The name of the feature
        explanation (str): The security explanation for this feature
    """
    FEATURE_REASON_MAP[feature_name] = explanation


def get_all_feature_mappings():
    """
    Get a copy of all feature mappings.
    
    Returns:
        dict: A dictionary of all known feature-to-reason mappings
    """
    return FEATURE_REASON_MAP.copy()
