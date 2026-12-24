
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

df = pd.read_csv(DATA_DIR / "runtime_dataset.csv")

# Remove empty samples
df["text"] = df["text"].fillna("").astype(str)
df = df[df["text"].str.strip() != ""].copy()

# Check exact duplicates
duplicates = df["text"].duplicated().sum()

if duplicates:
    raise ValueError(
        f"Found {duplicates} duplicate samples. "
        "Fix duplicates before splitting."
    )

# First split: 70% training, 30% temporary
train_df, temp_df = train_test_split(
    df,
    test_size=0.30,
    random_state=42,
    stratify=df["label"]
)

# Second split: 15% validation, 15% testing
validation_df, test_df = train_test_split(
    temp_df,
    test_size=0.50,
    random_state=42,
    stratify=temp_df["label"]
)

# Check exact text overlap
train_texts = set(train_df["text"])
val_texts = set(validation_df["text"])
test_texts = set(test_df["text"])

assert train_texts.isdisjoint(val_texts)
assert train_texts.isdisjoint(test_texts)
assert val_texts.isdisjoint(test_texts)

# Save all three datasets
train_df.to_csv(DATA_DIR / "runtime_train.csv", index=False)
validation_df.to_csv(
    DATA_DIR / "runtime_validation.csv", index=False
)
test_df.to_csv(DATA_DIR / "runtime_test.csv", index=False)

print("\n===== RUNTIME DATA SPLIT =====")

for name, dataset in [
    ("Training", train_df),
    ("Validation", validation_df),
    ("Testing", test_df)
]:
    print(f"\n{name}: {len(dataset)} samples")
    print("Labels:")
    print(dataset["label"].value_counts().sort_index())

print("\n===== LEAKAGE CHECK =====")
print("Training-validation overlap:", len(train_texts & val_texts))
print("Training-testing overlap:", len(train_texts & test_texts))
print("Validation-testing overlap:", len(val_texts & test_texts))

print("\nAll three datasets saved successfully.")
