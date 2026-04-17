import pandas as pd
from pathlib import Path

# =====================================================
# PATHS (EDIT IF NEEDED)
# =====================================================
PROJECT_ROOT = Path(__file__).resolve().parent.parent

DYNAMIC_DATASET = PROJECT_ROOT / "data" / "processed" / "dynamic_dataset.csv"
MANIFEST_FILE = PROJECT_ROOT / "submission_manifest.csv"
OUTPUT_FILE = PROJECT_ROOT / "data" / "processed" / "dynamic_static_mapping.csv"

# =====================================================
# LOAD FILES
# =====================================================
print("[INFO] Loading files...")

dynamic_df = pd.read_csv(DYNAMIC_DATASET)
manifest_df = pd.read_csv(MANIFEST_FILE)

print("Dynamic dataset shape:", dynamic_df.shape)
print("Manifest shape:", manifest_df.shape)

# =====================================================
# EXTRACT TASK ID FROM SAMPLE NAME
# sample_name format: task_141
# =====================================================
dynamic_df["task_id"] = dynamic_df["sample_name"].str.replace("task_", "").astype(int)

# =====================================================
# MERGE
# =====================================================
merged_df = dynamic_df.merge(
    manifest_df,
    on="task_id",
    how="left"
)

# =====================================================
# CHECK MISSING MAPPINGS
# =====================================================
missing = merged_df[merged_df["source_file"].isna()]
print("\n[INFO] Missing PE file mappings:", len(missing))

if len(missing) > 0:
    print(missing[["sample_name", "task_id"]].head())

# =====================================================
# SELECT IMPORTANT COLUMNS
# =====================================================
final_df = merged_df[[
    "sample_name",
    "task_id",
    "class",
    "source_file",
    "filename",
    "has_behavior_log"
]]

# =====================================================
# SAVE
# =====================================================
OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
final_df.to_csv(OUTPUT_FILE, index=False)

print("\n[DONE] Mapping file saved to:")
print(OUTPUT_FILE)

print("\nPreview:")
print(final_df.head())
print("\nTotal mapped samples:", len(final_df))