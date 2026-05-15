# save as check_labels.py
import pandas as pd
from pathlib import Path

static_df  = pd.read_csv("/home/cape/Malwise/src/malwise/data/processed/static_dataset.csv")
dynamic_df = pd.read_csv("/home/cape/Malwise/src/malwise/data/processed/dynamic_dataset.csv")

print("=== STATIC ===")
print(f"  label dtype : {static_df['label'].dtype}")
print(f"  unique vals : {static_df['label'].unique()[:10]}")

print("\n=== DYNAMIC ===")
print(f"  label dtype : {dynamic_df['label'].dtype}")
print(f"  unique vals : {dynamic_df['label'].unique()[:10]}")