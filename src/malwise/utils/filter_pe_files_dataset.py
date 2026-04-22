import os

def is_pe_file(file_path):
    """
    Check if a file is a PE file by reading the MZ header.
    """
    try:
        with open(file_path, "rb") as f:
            header = f.read(2)
        return header == b"MZ"
    except Exception:
        return False


def filter_pe_files(folder_path):
    """
    Keep only PE files in a folder and delete the rest.
    """
    if not os.path.exists(folder_path):
        print("Folder does not exist:", folder_path)
        return

    total_files = 0
    kept_files = 0
    deleted_files = 0

    for file_name in os.listdir(folder_path):
        file_path = os.path.join(folder_path, file_name)

        if not os.path.isfile(file_path):
            continue

        total_files += 1

        if is_pe_file(file_path):
            kept_files += 1
        else:
            try:
                os.remove(file_path)
                deleted_files += 1
            except Exception as e:
                print(f"Could not delete {file_path}: {e}")

    print("\n===== PE FILE FILTER REPORT =====")
    print(f"Total files scanned: {total_files}")
    print(f"PE files kept: {kept_files}")
    print(f"Non-PE files deleted: {deleted_files}")


if __name__ == "__main__":
    malware_folder = "data/raw/malware"
    filter_pe_files(malware_folder)