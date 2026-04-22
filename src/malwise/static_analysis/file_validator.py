from pathlib import Path
from typing import Dict, Any
import pefile


class FileValidator:
    """
    Validates whether a file is suitable for static PE malware analysis.
    """

    def __init__(self, max_file_size_mb: int = 100):
        self.max_file_size_bytes = max_file_size_mb * 1024 * 1024

    def validate(self, file_path: str) -> Dict[str, Any]:
        """
        Validate a file before feature extraction.

        Returns:
            {
                "is_valid": bool,
                "file_path": str,
                "errors": list,
                "basic_info": dict
            }
        """
        result = {
            "is_valid": False,
            "file_path": file_path,
            "errors": [],
            "basic_info": {}
        }

        path = Path(file_path)

        # 1. File exists
        if not path.exists():
            result["errors"].append("File does not exist.")
            return result

        # 2. Is actually a file
        if not path.is_file():
            result["errors"].append("Path is not a file.")
            return result

        # 3. File is not empty
        file_size = path.stat().st_size
        if file_size == 0:
            result["errors"].append("File is empty.")
            return result

        # 4. File size within allowed limit
        if file_size > self.max_file_size_bytes:
            result["errors"].append(
                f"File exceeds max allowed size of {self.max_file_size_bytes} bytes."
            )
            return result

        # 5. Check DOS header / PE signature quickly
        try:
            with open(path, "rb") as f:
                mz_header = f.read(2)
                if mz_header != b"MZ":
                    result["errors"].append("Missing MZ header. Not a PE file.")
                    return result
        except Exception as e:
            result["errors"].append(f"Could not read file header: {str(e)}")
            return result

        # 6. Try loading with pefile
        try:
            pe = pefile.PE(str(path))
            pe.close()
        except pefile.PEFormatError as e:
            result["errors"].append(f"Invalid PE format: {str(e)}")
            return result
        except Exception as e:
            result["errors"].append(f"Unexpected PE parsing error: {str(e)}")
            return result

        # If all checks pass
        result["is_valid"] = True
        result["basic_info"] = {
            "file_name": path.name,
            "file_size": file_size,
            "file_extension": path.suffix.lower()
        }

        return result