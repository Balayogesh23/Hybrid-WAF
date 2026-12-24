
import pandas as pd
from pathlib import Path

file_path = (
    Path(__file__).resolve().parent
    / "data"
    / "runtime_dataset.csv"
)

df = pd.read_csv(file_path)

print("===== DATASET VERIFICATION =====")

print("\n1. Total samples:", len(df))

print("\n2. Missing values:")
print(df.isnull().sum())

print("\n3. Duplicate texts:", df["text"].duplicated().sum())

print("\n4. Invalid labels:")
print(df[~df["label"].isin([0, 1])])

print("\n5. Samples by category:")
print(df["category"].value_counts())

print("\n6. Normal examples:")
print(df[df["label"] == 0]["text"].head(5).to_string(index=False))

print("\n7. Malicious examples:")
print(df[df["label"] == 1]["text"].head(5).to_string(index=False))

print("\n===== VERIFICATION COMPLETE =====")
