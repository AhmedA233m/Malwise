from typing import Dict, Any
import pefile
import math


class SectionAnalyzer:
    """
    Analyzes PE sections and extracts entropy, size,
    and permission-based features.
    """

    def __init__(self):
        self.suspicious_section_names = [
            ".textbss", ".datax", ".rsrcx", ".asdf", ".xyz",
            ".packed", ".upx", ".upx0", ".upx1", ".upx2",
            ".petite", ".enigma", ".themida", ".vmp0", ".vmp1"
        ]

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
        length = len(data)

        for count in byte_counts:
            if count == 0:
                continue
            probability = count / length
            entropy -= probability * math.log2(probability)

        return entropy

    def extract(self, file_path: str) -> Dict[str, Any]:
        features = {
            "num_sections": 0,
            "avg_section_entropy": 0.0,
            "max_section_entropy": 0.0,
            "min_section_entropy": 0.0,
            "num_executable_sections": 0,
            "num_writable_sections": 0,
            "num_suspicious_sections": 0,
            "avg_section_size": 0.0,
            "max_section_size": 0,
            "min_section_size": 0
        }

        try:
            pe = pefile.PE(file_path)

            entropies = []
            sizes = []

            for section in pe.sections:
                # Section name
                name = section.Name.decode(errors="ignore").strip('\x00').lower()

                # Section entropy
                entropy = self._calculate_entropy(section.get_data())
                entropies.append(entropy)

                # Section size
                size = section.SizeOfRawData
                sizes.append(size)

                # Executable section
                if section.Characteristics & 0x20000000:
                    features["num_executable_sections"] += 1

                # Writable section
                if section.Characteristics & 0x80000000:
                    features["num_writable_sections"] += 1

                # Suspicious section names
                if name in self.suspicious_section_names:
                    features["num_suspicious_sections"] += 1

            if entropies:
                features["num_sections"] = len(entropies)
                features["avg_section_entropy"] = sum(entropies) / len(entropies)
                features["max_section_entropy"] = max(entropies)
                features["min_section_entropy"] = min(entropies)

            if sizes:
                features["avg_section_size"] = sum(sizes) / len(sizes)
                features["max_section_size"] = max(sizes)
                features["min_section_size"] = min(sizes)

            pe.close()

        except Exception as e:
            print(f"[SectionAnalyzer] Error processing {file_path}: {e}")

        return features

# One important note

# Right now section_names is returned as a list of strings. That is fine for analysis and reporting, but later for ML training we will convert section-name information into numeric features inside feature_builder.py.

# So for now, this design is correct.