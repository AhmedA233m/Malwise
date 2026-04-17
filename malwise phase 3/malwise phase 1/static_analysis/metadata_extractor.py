import os
import hashlib


class MetadataExtractor:
    def __init__(self, file_path: str):
        self.file_path = file_path

    def _calculate_hash(self, algorithm: str, chunk_size: int = 8192) -> str | None:
        try:
            hasher = hashlib.new(algorithm)
            with open(self.file_path, "rb") as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return None

    def extract(self) -> dict:
        file_name = os.path.basename(self.file_path)
        file_extension = os.path.splitext(file_name)[1].lower()

        try:
            file_size = os.path.getsize(self.file_path)
        except OSError:
            file_size = 0

        return {
            "file_path": self.file_path,
            "file_name": file_name,
            "file_extension": file_extension,
            "file_size": file_size,
            "md5": self._calculate_hash("md5"),
            "sha1": self._calculate_hash("sha1"),
            "sha256": self._calculate_hash("sha256"),
        }