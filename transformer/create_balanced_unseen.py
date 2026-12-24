
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

df = pd.read_csv(DATA_DIR / "unseen_test.csv")

# Remove duplicates within the new dataset
df = df.drop_duplicates(subset=["text"]).copy()

# Select exactly 10 unique samples per category
balanced_df = (
    df.groupby("category", group_keys=False)
      .sample(n=10, random_state=42)
      .reset_index(drop=True)
)

# Final verification
print("===== FINAL UNSEEN DATASET =====")
print("Total samples:", len(balanced_df))
print("Duplicate inputs:", balanced_df["text"].duplicated().sum())

print("\nCategory distribution:")
print(balanced_df["category"].value_counts())

print("\nLabel distribution:")
print(balanced_df["label"].value_counts())

# Save
output_file = DATA_DIR / "unseen_test_balanced.csv"
balanced_df.to_csv(output_file, index=False)

print("\nSaved to:", output_file)
