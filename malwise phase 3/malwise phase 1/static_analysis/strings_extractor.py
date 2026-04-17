import re
from typing import Dict, Any, List


class StringsExtractor:
    """
    Extracts printable strings from binary files and converts them
    into numeric static-analysis features for malware detection.
    """

    def __init__(self, min_length: int = 4):
        self.min_length = min_length

        self.url_pattern = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
        self.ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        self.registry_pattern = re.compile(
            r"(HKEY_|HKLM\\|HKCU\\|Software\\Microsoft\\|CurrentVersion\\|Run\\)",
            re.IGNORECASE
        )
        self.windows_path_pattern = re.compile(
            r"[A-Za-z]:\\(?:[^\\\n\r\t:*?\"<>|]+\\)*[^\\\n\r\t:*?\"<>|]*"
        )
        self.dll_pattern = re.compile(r"\b[a-zA-Z0-9_\-]+\.dll\b", re.IGNORECASE)
        self.exe_pattern = re.compile(r"\b[a-zA-Z0-9_\-]+\.exe\b", re.IGNORECASE)

        self.suspicious_keywords = [
            "cmd.exe", "powershell", "wscript", "cscript", "rundll32",
            "reg add", "reg delete", "schtasks", "net user", "net localgroup",
            "taskkill", "bypass", "encodedcommand", "invoke-expression",
            "downloadfile", "frombase64string", "virtualalloc", "writeprocessmemory",
            "createremotethread", "loadlibrary", "getprocaddress", "winexec",
            "shellexecute", "urldownloadtofile", "http", "https"
        ]

    def _extract_ascii_strings(self, data: bytes) -> List[str]:
        """
        Extract printable ASCII strings from binary data.
        """
        pattern = rb"[\x20-\x7E]{%d,}" % self.min_length
        found = re.findall(pattern, data)
        return [s.decode("ascii", errors="ignore") for s in found]

    def extract(self, file_path: str) -> Dict[str, Any]:
        """
        Extract string-based numeric features from a binary file.
        """
        features = {
            "num_strings": 0,
            "avg_string_length": 0.0,
            "max_string_length": 0,
            "num_urls": 0,
            "num_ips": 0,
            "num_registry": 0,
            "num_file_paths": 0,
            "num_dll_mentions": 0,
            "num_exe_mentions": 0,
            "num_suspicious_strings": 0
        }

        try:
            with open(file_path, "rb") as f:
                data = f.read()

            strings = self._extract_ascii_strings(data)

            if not strings:
                return features

            lengths = [len(s) for s in strings]
            joined_text = "\n".join(strings)
            lower_strings = [s.lower() for s in strings]

            suspicious_count = 0
            for s in lower_strings:
                for keyword in self.suspicious_keywords:
                    if keyword in s:
                        suspicious_count += 1
                        break

            features["num_strings"] = len(strings)
            features["avg_string_length"] = sum(lengths) / len(lengths)
            features["max_string_length"] = max(lengths)
            features["num_urls"] = len(self.url_pattern.findall(joined_text))
            features["num_ips"] = len(self.ip_pattern.findall(joined_text))
            features["num_registry"] = len(self.registry_pattern.findall(joined_text))
            features["num_file_paths"] = len(self.windows_path_pattern.findall(joined_text))
            features["num_dll_mentions"] = len(self.dll_pattern.findall(joined_text))
            features["num_exe_mentions"] = len(self.exe_pattern.findall(joined_text))
            features["num_suspicious_strings"] = suspicious_count

        except Exception as e:
            print(f"[StringsExtractor] Error processing {file_path}: {e}")

        return features