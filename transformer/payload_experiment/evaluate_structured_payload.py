
import json
import time
import joblib
import pandas as pd
import urllib.parse

from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

BASE_DIR = Path(__file__).resolve().parents[2]

DATA_FILE = BASE_DIR / "transformer" / "data" / "extended_test.csv"

MODEL_DIR = (
    BASE_DIR / "transformer" / "payload_experiment"
    / "structured_model"
)

model = joblib.load(MODEL_DIR / "payload_model.pkl")
vectorizer = joblib.load(MODEL_DIR / "payload_vectorizer.pkl")

df = pd.read_csv(DATA_FILE).fillna("")


def extract_actual_payload(row):

    payloads = []

    # Extract query parameter values.
    query = str(row["query_string"])

    if query.strip():
        parsed = urllib.parse.parse_qs(
            query,
            keep_blank_values=True
        )

        for values in parsed.values():
            payloads.extend(values)

    # Extract request body.
    body = str(row["body"])

    if body.strip():
        payloads.append(body)

    # Match the model's payload-only training format.
    payload = " ".join(payloads)

    # Apply the same normalization.
    payload = urllib.parse.unquote_plus(payload)
    payload = payload.lower()

    return payload


df["actual_payload"] = df.apply(
    extract_actual_payload,
    axis=1
)

# Inspect samples before prediction.
print("\n===== ACTUAL PAYLOAD SAMPLES =====")

for _, row in df.head(12).iterrows():
    print("\nCategory:", row["category"])
    print("Payload:", repr(row["actual_payload"]))

# Measure model inference time.
start = time.perf_counter()

features = vectorizer.transform(df["actual_payload"])
predictions = model.predict(features)

end = time.perf_counter()

df["prediction"] = predictions

y_true = df["label"].astype(int)
y_pred = df["prediction"].astype(int)

print("\n===== INDEPENDENT PAYLOAD EVALUATION =====")

print("Total samples:", len(df))
print("Accuracy:", round(accuracy_score(y_true, y_pred), 4))
print("Precision:", round(precision_score(y_true, y_pred, zero_division=0), 4))
print("Recall:", round(recall_score(y_true, y_pred, zero_division=0), 4))
print("F1:", round(f1_score(y_true, y_pred, zero_division=0), 4))
print("Macro F1:", round(f1_score(y_true, y_pred, average="macro"), 4))

print("\nConfusion Matrix:")
print(confusion_matrix(y_true, y_pred))

print("\nClassification Report:")
print(classification_report(
    y_true,
    y_pred,
    target_names=["Normal", "Malicious"],
    zero_division=0
))

print("\n===== CATEGORY-WISE ACCURACY =====")

for category, group in df.groupby("category"):
    accuracy = (
        group["label"].astype(int)
        == group["prediction"]
    ).mean()

    print(category, ":", round(accuracy * 100, 2), "%")

print("\nAverage inference time per request:",
      round((end - start) / len(df) * 1000, 4), "ms")

output_file = (
    BASE_DIR / "transformer" / "data"
    / "structured_payload_independent_results.csv"
)

df.to_csv(output_file, index=False)

print("\nResults saved to:")
print(output_file)

