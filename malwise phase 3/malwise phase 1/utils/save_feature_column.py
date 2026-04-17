from pathlib import Path
import pandas as pd
import json

CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parent.parent
DATASET_PATH = PROJECT_ROOT / "data" / "processed" / "dynamic_dataset.csv"
OUTPUT_PATH = "dynamic_feature_columns.json"

print("[INFO] Loading dynamic dataset...")
df = pd.read_csv(DATASET_PATH)

# Drop non-feature columns
drop_cols = ["sample_name", "class"]
feature_cols = [col for col in df.columns if col not in drop_cols]

print("[INFO] Total features:", len(feature_cols))

# Save feature column names
with open(OUTPUT_PATH, "w") as f:
    json.dump(feature_cols, f, indent=4)

print("[DONE] Feature column list saved to dynamic_feature_columns.json")