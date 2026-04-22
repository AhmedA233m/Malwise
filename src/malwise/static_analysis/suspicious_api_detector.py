from typing import Dict, Any, List
import pefile


class SuspiciousAPIDetector:
    """
    Groups imported APIs into suspicious behavioral categories
    useful for malware detection and explainability.
    """

    def __init__(self):
        self.api_categories = {
            "api_injection": [
                "VirtualAlloc",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "ReadProcessMemory",
                "CreateRemoteThread",
                "NtWriteVirtualMemory",
                "NtReadVirtualMemory",
                "QueueUserAPC",
                "SetThreadContext",
                "GetThreadContext",
                "ResumeThread",
                "OpenProcess"
            ],
            "api_network": [
                "InternetOpen",
                "InternetOpenUrl",
                "InternetReadFile",
                "URLDownloadToFile",
                "WinHttpOpen",
                "WinHttpConnect",
                "WinHttpSendRequest",
                "WinHttpReadData",
                "WSAStartup",
                "socket",
                "connect",
                "send",
                "recv",
                "bind",
                "listen"
            ],
            "api_registry": [
                "RegOpenKey",
                "RegOpenKeyEx",
                "RegCreateKey",
                "RegCreateKeyEx",
                "RegSetValue",
                "RegSetValueEx",
                "RegDeleteKey",
                "RegDeleteValue",
                "RegQueryValueEx"
            ],
            "api_file": [
                "CreateFile",
                "WriteFile",
                "ReadFile",
                "DeleteFile",
                "CopyFile",
                "MoveFile",
                "GetTempPath",
                "GetTempFileName"
            ],
            "api_process": [
                "CreateProcess",
                "CreateProcessA",
                "CreateProcessW",
                "WinExec",
                "ShellExecute",
                "ShellExecuteA",
                "ShellExecuteW",
                "TerminateProcess",
                "OpenProcess"
            ],
            "api_keylogging": [
                "SetWindowsHookEx",
                "GetAsyncKeyState",
                "GetKeyState",
                "GetKeyboardState",
                "CallNextHookEx"
            ],
            "api_antidebug": [
                "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "OutputDebugString",
                "NtQueryInformationProcess",
                "FindWindow",
                "QueryPerformanceCounter"
            ],
            "api_service_control": [
                "OpenSCManager",
                "CreateService",
                "StartService",
                "ControlService",
                "DeleteService",
                "OpenService"
            ]
        }

    def _get_imported_function_names(self, pe) -> List[str]:
        imported_functions = []

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        imported_functions.append(imp.name.decode(errors="ignore"))

        return imported_functions

    def extract(self, file_path: str) -> Dict[str, Any]:
        features = {
            "api_injection_count": 0,
            "api_network_count": 0,
            "api_registry_count": 0,
            "api_file_count": 0,
            "api_process_count": 0,
            "api_keylogging_count": 0,
            "api_antidebug_count": 0,
            "api_service_control_count": 0,
            "api_total_suspicious_count": 0,
            "api_num_categories_triggered": 0
        }

        try:
            pe = pefile.PE(file_path)
            imported_functions = self._get_imported_function_names(pe)

            category_hits = 0
            total_suspicious = 0

            for category_name, api_list in self.api_categories.items():
                count = 0

                for func in imported_functions:
                    for api in api_list:
                        if func.lower() == api.lower():
                            count += 1
                            break

                feature_name = f"{category_name}_count"
                features[feature_name] = count

                if count > 0:
                    category_hits += 1
                    total_suspicious += count

            features["api_total_suspicious_count"] = total_suspicious
            features["api_num_categories_triggered"] = category_hits

            pe.close()

        except Exception as e:
            print(f"[SuspiciousAPIDetector] Error processing {file_path}: {e}")

        return features