from typing import Dict, Any
import pefile


class PEHeaderExtractor:
    """
    Extracts useful PE header features from Windows executable files.
    """

    def extract(self, file_path: str) -> Dict[str, Any]:
        """
        Extract PE header features from a PE file.

        Args:
            file_path (str): Path to the PE file

        Returns:
            Dict[str, Any]: Dictionary of extracted PE header features
        """
        features = {
            "machine_type": 0,
            "number_of_sections": 0,
            "timestamp": 0,
            "pointer_to_symbol_table": 0,
            "number_of_symbols": 0,
            "size_of_optional_header": 0,
            "characteristics": 0,
            "magic": 0,
            "major_linker_version": 0,
            "minor_linker_version": 0,
            "size_of_code": 0,
            "size_of_initialized_data": 0,
            "size_of_uninitialized_data": 0,
            "address_of_entry_point": 0,
            "base_of_code": 0,
            "image_base": 0,
            "section_alignment": 0,
            "file_alignment": 0,
            "major_os_version": 0,
            "minor_os_version": 0,
            "major_image_version": 0,
            "minor_image_version": 0,
            "major_subsystem_version": 0,
            "minor_subsystem_version": 0,
            "size_of_image": 0,
            "size_of_headers": 0,
            "checksum": 0,
            "subsystem": 0,
            "dll_characteristics": 0,
            "size_of_stack_reserve": 0,
            "size_of_stack_commit": 0,
            "size_of_heap_reserve": 0,
            "size_of_heap_commit": 0,
            "loader_flags": 0,
            "number_of_rva_and_sizes": 0
        }

        try:
            pe = pefile.PE(file_path)

            # FILE_HEADER features
            features["machine_type"] = pe.FILE_HEADER.Machine
            features["number_of_sections"] = pe.FILE_HEADER.NumberOfSections
            features["timestamp"] = pe.FILE_HEADER.TimeDateStamp
            features["pointer_to_symbol_table"] = pe.FILE_HEADER.PointerToSymbolTable
            features["number_of_symbols"] = pe.FILE_HEADER.NumberOfSymbols
            features["size_of_optional_header"] = pe.FILE_HEADER.SizeOfOptionalHeader
            features["characteristics"] = pe.FILE_HEADER.Characteristics

            # OPTIONAL_HEADER features
            opt = pe.OPTIONAL_HEADER
            features["magic"] = opt.Magic
            features["major_linker_version"] = opt.MajorLinkerVersion
            features["minor_linker_version"] = opt.MinorLinkerVersion
            features["size_of_code"] = opt.SizeOfCode
            features["size_of_initialized_data"] = opt.SizeOfInitializedData
            features["size_of_uninitialized_data"] = opt.SizeOfUninitializedData
            features["address_of_entry_point"] = opt.AddressOfEntryPoint
            features["base_of_code"] = opt.BaseOfCode
            features["image_base"] = opt.ImageBase
            features["section_alignment"] = opt.SectionAlignment
            features["file_alignment"] = opt.FileAlignment
            features["major_os_version"] = opt.MajorOperatingSystemVersion
            features["minor_os_version"] = opt.MinorOperatingSystemVersion
            features["major_image_version"] = opt.MajorImageVersion
            features["minor_image_version"] = opt.MinorImageVersion
            features["major_subsystem_version"] = opt.MajorSubsystemVersion
            features["minor_subsystem_version"] = opt.MinorSubsystemVersion
            features["size_of_image"] = opt.SizeOfImage
            features["size_of_headers"] = opt.SizeOfHeaders
            features["checksum"] = opt.CheckSum
            features["subsystem"] = opt.Subsystem
            features["dll_characteristics"] = opt.DllCharacteristics
            features["size_of_stack_reserve"] = opt.SizeOfStackReserve
            features["size_of_stack_commit"] = opt.SizeOfStackCommit
            features["size_of_heap_reserve"] = opt.SizeOfHeapReserve
            features["size_of_heap_commit"] = opt.SizeOfHeapCommit
            features["loader_flags"] = opt.LoaderFlags
            features["number_of_rva_and_sizes"] = opt.NumberOfRvaAndSizes

            pe.close()

        except Exception as e:
            print(f"[PEHeaderExtractor] Error processing {file_path}: {e}")

        return features