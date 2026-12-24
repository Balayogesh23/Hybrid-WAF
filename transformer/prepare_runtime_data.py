
import re
import html
import urllib.parse
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data" / "cleaned"
OUTPUT_DIR = BASE_DIR / "transformer" / "data"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def normalize(text):
    if not text:
        return ""

    for _ in range(5):
        decoded = urllib.parse.unquote_plus(text)
        if decoded == text:
            break
        text = decoded

    text = html.unescape(text)

    text = re.sub(
        r"%u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        text,
        flags=re.IGNORECASE
    )

    return text.lower()


records = []
normal_contexts = []

# ------------------------------------------
# NORMAL REQUESTS
# ------------------------------------------

normal_file = DATA_DIR / "normal" / "normal.txt"

with open(normal_file, "r", encoding="utf-8") as file:
    for line in file:
        request_line = line.strip()

        if not request_line:
            continue

        parts = request_line.split()

        if len(parts) < 2:
            continue

        method = parts[0].lower()
        target = parts[1]

        parsed = urllib.parse.urlsplit(target)

        path = parsed.path or "/"

        query_values = []

        for values in urllib.parse.parse_qs(
            parsed.query,
            keep_blank_values=True
        ).values():
            query_values.extend(values)

        payload = normalize(" ".join(query_values))

        complete_text = normalize(
            f"{payload} {path} {method}"
        )

        records.append({
            "payload": payload,
            "text": complete_text,
            "label": 0,
            "category": "normal"
        })

        normal_contexts.append({
            "path": path,
            "method": method
        })


if not normal_contexts:
    raise ValueError("No normal request contexts found")


# ------------------------------------------
# MALICIOUS REQUESTS
# ------------------------------------------

attack_categories = [
    "sqli",
    "xss",
    "path_traversal",
    "command_injection",
    "crlf"
]

attack_index = 0

for category in attack_categories:

    attack_file = (
        DATA_DIR / "attacks" / category / f"{category}.txt"
    )

    with open(attack_file, "r", encoding="utf-8") as file:

        for line in file:

            raw_payload = line.rstrip("\r\n")

            if not raw_payload:
                continue

            context = normal_contexts[
                attack_index % len(normal_contexts)
            ]

            payload = normalize(raw_payload)

            complete_text = normalize(
                f"{payload} {context['path']} {context['method']}"
            )

            records.append({
                "payload": payload,
                "text": complete_text,
                "label": 1,
                "category": category
            })

            attack_index += 1


# ------------------------------------------
# DATAFRAME AND CLEANING
# ------------------------------------------

df = pd.DataFrame(records)

df["payload"] = df["payload"].fillna("").astype(str)
df["text"] = df["text"].fillna("").astype(str)

df = df[
    (df["payload"].str.strip() != "") |
    (df["label"] == 0)
]

duplicate_count = df.duplicated(
    subset=["payload", "label"],
    keep=False
).sum()

print("Duplicate payload/label rows:", duplicate_count)

df = df.drop_duplicates(
    subset=["payload", "label"]
).reset_index(drop=True)


# ------------------------------------------
# SUMMARY
# ------------------------------------------

print("\n===== STRUCTURED RUNTIME DATASET =====")
print("Total samples:", len(df))

print("\nLabel distribution:")
print(df["label"].value_counts().sort_index())

print("\nCategory distribution:")
print(df["category"].value_counts())

print("\nSample records:")
print(df.head(15).to_string(index=False))

output_file = OUTPUT_DIR / "runtime_dataset_structured.csv"

df.to_csv(output_file, index=False)

print("\nSaved:", output_file)
