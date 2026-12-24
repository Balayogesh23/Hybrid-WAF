
from pathlib import Path
import pandas as pd

# Dataset location
DATA_PATH = Path("data/cleaned")

# Store all samples
samples = []

# 1. Load normal requests
normal_file = DATA_PATH / "normal" / "normal.txt"

with open(normal_file, "r", encoding="utf-8") as file:
    for line in file:
        payload = line.strip()

        if payload:
            samples.append({
                "text": payload,
                "label": 0,
                "category": "normal"
            })


# 2. Load malicious requests
attack_categories = [
    "sqli",
    "xss",
    "path_traversal",
    "command_injection",
    "crlf"
]

for category in attack_categories:

    attack_file = (
        DATA_PATH / "attacks" / category / f"{category}.txt"
    )

    with open(attack_file, "r", encoding="utf-8") as file:
        for line in file:
            payload = line.strip()

            if payload:
                samples.append({
                    "text": payload,
                    "label": 1,
                    "category": category
                })


# 3. Convert to DataFrame
df = pd.DataFrame(samples)

# 4. Display dataset information
print("===== TRANSFORMER DATASET =====")
print("Total samples:", len(df))

print("\nCategory distribution:")
print(df["category"].value_counts())

print("\nLabel distribution:")
print(df["label"].value_counts())

# 5. Save dataset
output_dir = Path("transformer/data")
output_dir.mkdir(parents=True, exist_ok=True)

output_file = output_dir / "waf_dataset.csv"

df.to_csv(output_file, index=False)

print("\nDataset saved successfully:", output_file)
