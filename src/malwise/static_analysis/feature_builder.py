from typing import Dict, Any, Optional
from pathlib import Path

from malwise.static_analysis.file_validator import FileValidator
from malwise.static_analysis.pe_header_extractor import PEHeaderExtractor
from malwise.static_analysis.strings_extractor import StringsExtractor
from malwise.static_analysis.import_export_analyzer import ImportExportAnalyzer
from malwise.static_analysis.section_analyzer import SectionAnalyzer
from malwise.static_analysis.entropy_calculator import EntropyCalculator
from malwise.static_analysis.packer_detector import PackerDetector
from malwise.static_analysis.suspicious_api_detector import SuspiciousAPIDetector

class FeatureBuilder:
    """
    Builds a single combined static feature dictionary for one PE file.
    """

    def __init__(self):
        self.validator = FileValidator()
        self.pe_header_extractor = PEHeaderExtractor()
        self.strings_extractor = StringsExtractor()
        self.import_export_analyzer = ImportExportAnalyzer()
        self.section_analyzer = SectionAnalyzer()
        self.entropy_calculator = EntropyCalculator()
        self.packer_detector = PackerDetector()
        self.suspicious_api_detector = SuspiciousAPIDetector()

    def build_features(self, file_path: str, label: Optional[int] = None) -> Dict[str, Any]:
        """
        Build a complete static feature row for one file.
        """
        path = Path(file_path)

        # Base metadata row
        feature_row = {
            "file_path": str(path),
            "file_name": path.name,
            "label": label,
            "is_valid": 0,
            "validation_error_count": 0,
            "validation_errors": "",
            "file_size": 0,
            "file_extension": ""
        }

        # Step 1: Validate file
        validation_result = self.validator.validate(file_path)

        feature_row["is_valid"] = 1 if validation_result["is_valid"] else 0
        feature_row["validation_error_count"] = len(validation_result["errors"])
        feature_row["validation_errors"] = " | ".join(validation_result["errors"])

        if not validation_result["is_valid"]:
            return feature_row

        # Add basic file info
        basic_info = validation_result.get("basic_info", {})
        feature_row["file_size"] = basic_info.get("file_size", 0)
        feature_row["file_extension"] = basic_info.get("file_extension", "")

        # Step 2: Extract features safely
        try:
            pe_header_features = self.pe_header_extractor.extract(file_path)
            strings_features = self.strings_extractor.extract(file_path)
            import_export_features = self.import_export_analyzer.extract(file_path)
            section_features = self.section_analyzer.extract(file_path)
            entropy_features = self.entropy_calculator.extract(file_path)
            packer_features = self.packer_detector.extract(file_path)
            suspicious_api_features = self.suspicious_api_detector.extract(file_path)

            # Step 3: Merge all features
            feature_row.update(pe_header_features)
            feature_row.update(strings_features)
            feature_row.update(import_export_features)
            feature_row.update(section_features)
            feature_row.update(entropy_features)
            feature_row.update(packer_features)
            feature_row.update(suspicious_api_features)

        except Exception as e:
            feature_row["validation_errors"] += f" | Feature extraction error: {str(e)}"
            feature_row["is_valid"] = 0

        return feature_row