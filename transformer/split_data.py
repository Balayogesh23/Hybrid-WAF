
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split

# Load original dataset
df = pd.read_csv("transformer/data/waf_dataset.csv")

# Remove case-insensitive duplicates
df["normalized"] = df["text"].astype(str).str.strip().str.lower()

before = len(df)
df = df.drop_duplicates(subset="normalized", keep="first")
df = df.drop(columns=["normalized"])

print("Original samples:", before)
print("Duplicates removed:", before - len(df))
print("Remaining samples:", len(df))

# Split into training and temporary data
train_df, temp_df = train_test_split(
    df,
    test_size=0.30,
    random_state=42,
    stratify=df["label"]
)

# Split temporary data into validation and testing
validation_df, test_df = train_test_split(
    temp_df,
    test_size=0.50,
    random_state=42,
    stratify=temp_df["label"]
)

# Save datasets
output_dir = Path("transformer/data")

train_df.to_csv(output_dir / "train.csv", index=False)
validation_df.to_csv(output_dir / "validation.csv", index=False)
test_df.to_csv(output_dir / "test.csv", index=False)

print("\n===== UPDATED DATASET SPLIT =====")
print("Training:", len(train_df))
print("Validation:", len(validation_df))
print("Testing:", len(test_df))
print("Total:", len(train_df) + len(validation_df) + len(test_df))

print("\nDataset split completed!")
