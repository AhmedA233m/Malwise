import math
from typing import Dict, Any


class EntropyCalculator:
    """
    Calculates whole-file entropy features for PE/static malware analysis.
    """

    def _calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of a byte sequence.
        """
        if not data:
            return 0.0

        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1

        entropy = 0.0
        data_len = len(data)

        for count in byte_counts:
            if count == 0:
                continue
            probability = count / data_len
            entropy -= probability * math.log2(probability)

        return entropy

    def extract(self, file_path: str) -> Dict[str, Any]:
        """
        Extract file-level entropy features.
        """
        features = {
            "file_entropy": 0.0,
            "is_high_entropy": 0
        }

        try:
            with open(file_path, "rb") as f:
                data = f.read()

            entropy = self._calculate_entropy(data)
            features["file_entropy"] = entropy
            features["is_high_entropy"] = 1 if entropy >= 7.0 else 0

        except Exception as e:
            print(f"[EntropyCalculator] Error processing {file_path}: {e}")

        return features