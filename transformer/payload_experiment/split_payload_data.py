
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parents[2]

# Use the augmented dataset
INPUT_FILE = (
    BASE_DIR / "transformer" / "data"
    / "runtime_dataset_augmented.csv"
)

OUTPUT_DIR = BASE_DIR / "transformer" / "payload_experiment" / "data"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(INPUT_FILE).fillna("")

# Exclude empty payloads
df["payload"] = df["payload"].astype(str)
df = df[df["payload"].str.strip() != ""].copy()

# Keep only payload-related columns
df = df[["payload", "label", "category"]]

# Remove duplicate payloads with the same label
df = df.drop_duplicates(subset=["payload", "label"])

# 70% training, 15% validation, 15% testing
train, temporary = train_test_split(
    df,
    test_size=0.30,
    random_state=42,
    stratify=df["label"]
)

validation, test = train_test_split(
    temporary,
    test_size=0.50,
    random_state=42,
    stratify=temporary["label"]
)

splits = {
    "train": train,
    "validation": validation,
    "test": test
}

print("\n===== AUGMENTED PAYLOAD DATA SPLIT =====")

for name, data in splits.items():

    output_file = OUTPUT_DIR / f"payload_{name}.csv"
    data.to_csv(output_file, index=False)

    print(f"\n{name.upper()}: {len(data)} samples")

    print("\nLabel distribution:")
    print(data["label"].value_counts().sort_index())

    print("\nCategory distribution:")
    print(data["category"].value_counts())

print("\nAll three datasets saved successfully.")
print("Output directory:", OUTPUT_DIR)

