from typing import Dict, Any
import pefile


class ImportExportAnalyzer:
    """
    Extracts import/export related features from PE files.
    """

    def __init__(self):
        self.suspicious_apis = [
            "VirtualAlloc",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "OpenProcess",
            "LoadLibrary",
            "LoadLibraryA",
            "LoadLibraryW",
            "GetProcAddress",
            "WinExec",
            "ShellExecute",
            "ShellExecuteA",
            "ShellExecuteW",
            "URLDownloadToFile",
            "InternetOpen",
            "InternetOpenUrl",
            "InternetReadFile",
            "SetWindowsHookEx",
            "GetAsyncKeyState",
            "CreateProcess",
            "CreateProcessA",
            "CreateProcessW",
            "RegOpenKey",
            "RegSetValue",
            "RegCreateKey",
            "RegDeleteKey",
            "CreateFile",
            "WriteFile",
            "ReadFile",
            "connect",
            "send",
            "recv"
        ]

    def extract(self, file_path: str) -> Dict[str, Any]:
        features = {
            "num_imported_dlls": 0,
            "num_imported_functions": 0,
            "num_exported_functions": 0,
            "num_suspicious_imports": 0
        }

        try:
            pe = pefile.PE(file_path)

            # Imports
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                features["num_imported_dlls"] = len(pe.DIRECTORY_ENTRY_IMPORT)

                imported_functions = []
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode(errors="ignore")
                            imported_functions.append(func_name)

                features["num_imported_functions"] = len(imported_functions)

                suspicious_count = 0
                for func in imported_functions:
                    for sus_api in self.suspicious_apis:
                        if sus_api.lower() in func.lower():
                            suspicious_count += 1
                            break

                features["num_suspicious_imports"] = suspicious_count

            # Exports
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                features["num_exported_functions"] = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)

            pe.close()

        except Exception as e:
            print(f"[ImportExportAnalyzer] Error processing {file_path}: {e}")

        return features