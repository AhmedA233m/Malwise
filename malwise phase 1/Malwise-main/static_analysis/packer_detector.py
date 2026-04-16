from typing import Dict, Any
import pefile
import math


class PackerDetector:
    """
    Heuristic detector for packed or obfuscated PE files.
    Produces numeric features rather than a final security verdict.
    """

    def __init__(self):
        self.known_packer_sections = {
            ".upx", ".upx0", ".upx1", ".upx2",
            ".aspack", ".adata", ".packed",
            ".petite", ".pec", ".boom",
            ".themida", ".vmp0", ".vmp1", ".vmp2",
            ".enigma", ".mpress1", ".mpress2"
        }

    def _calculate_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0

        counts = [0] * 256
        for b in data:
            counts[b] += 1

        entropy = 0.0
        length = len(data)

        for count in counts:
            if count == 0:
                continue
            p = count / length
            entropy -= p * math.log2(p)

        return entropy

    def extract(self, file_path: str) -> Dict[str, Any]:
        features = {
            "packer_upx_sections": 0,
            "packer_known_section_names": 0,
            "packer_high_entropy_sections": 0,
            "packer_few_imports": 0,
            "packer_executable_writable_sections": 0,
            "packer_suspicion_score": 0,
            "is_likely_packed": 0
        }

        try:
            pe = pefile.PE(file_path)

            score = 0

            # 1. Section-based heuristics
            for section in pe.sections:
                name = section.Name.decode(errors="ignore").strip("\x00").lower()
                data = section.get_data()
                entropy = self._calculate_entropy(data)

                is_executable = bool(section.Characteristics & 0x20000000)
                is_writable = bool(section.Characteristics & 0x80000000)

                if name.startswith(".upx"):
                    features["packer_upx_sections"] += 1
                    score += 2

                if name in self.known_packer_sections:
                    features["packer_known_section_names"] += 1
                    score += 2

                if entropy >= 7.2:
                    features["packer_high_entropy_sections"] += 1
                    score += 1

                if is_executable and is_writable:
                    features["packer_executable_writable_sections"] += 1
                    score += 1

            # 2. Import-table heuristic
            num_imports = 0
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    num_imports += len(entry.imports)

            if num_imports <= 10:
                features["packer_few_imports"] = 1
                score += 2

            # Final scoring
            features["packer_suspicion_score"] = score
            features["is_likely_packed"] = 1 if score >= 3 else 0

            pe.close()

        except Exception as e:
            print(f"[PackerDetector] Error processing {file_path}: {e}")

        return features