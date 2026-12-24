
import sys
import json
import time
from pathlib import Path

import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# ==========================================
# 1. PROJECT SETUP
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent

sys.path.insert(0, str(PROJECT_DIR))

import waf as waf_module

DATA_PATH = BASE_DIR / "data" / "extended_test.csv"

MODEL_PATH = (
    BASE_DIR / "runtime_tfidf_candidate" / "model.pkl"
)

VECTORIZER_PATH = (
    BASE_DIR / "runtime_tfidf_candidate" / "vectorizer.pkl"
)

OUTPUT_PATH = (
    BASE_DIR / "data" / "candidate_extended_results.csv"
)

# Load candidate model separately.
# Do not use waf_module.ml_predict() because it
# uses the active WAF model.

model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)

df = pd.read_csv(DATA_PATH)

if len(df) != 120:
    raise ValueError(
        f"Expected 120 independent samples, found {len(df)}"
    )

required_columns = [
    "method", "path", "query_string", "body",
    "content_type", "headers", "category", "label"
]

for column in required_columns:
    if column not in df.columns:
        raise ValueError(f"Missing required column: {column}")

labels = df["label"].astype(int).tolist()
categories = df["category"].astype(str).tolist()

print("\n========================================")
print(" CANDIDATE TF-IDF INDEPENDENT EVALUATION")
print("========================================")

print("Total samples:", len(df))
print("Normal samples:", labels.count(0))
print("Malicious samples:", labels.count(1))


# ==========================================
# 2. REQUEST CONTEXT HELPER
# ==========================================

def request_context_for_row(row):

    method = str(row["method"])
    path = str(row["path"])

    query_string = (
        str(row["query_string"])
        if pd.notna(row["query_string"])
        else ""
    )

    body = (
        str(row["body"])
        if pd.notna(row["body"])
        else ""
    )

    content_type = (
        str(row["content_type"])
        if pd.notna(row["content_type"])
        and str(row["content_type"]).strip()
        else None
    )

    headers = json.loads(row["headers"])

    headers.pop("Content-Type", None)

    kwargs = {
        "path": path,
        "method": method,
        "query_string": query_string,
        "headers": headers
    }

    if body:
        kwargs["data"] = body

    if content_type:
        kwargs["content_type"] = content_type

    return waf_module.app.test_request_context(**kwargs)


# ==========================================
# 3. COLLECT ACTUAL WAF INPUTS
# ==========================================

print("\nCollecting actual Flask request inputs...")

ml_payloads = []

for _, row in df.iterrows():

    with request_context_for_row(row):

        ml_payload = waf_module.normalize(
            waf_module.collect_ml_data()
        )

        ml_payloads.append(ml_payload)


# ==========================================
# 4. CANDIDATE MODEL PREDICTIONS
# ==========================================

print("\nRunning candidate TF-IDF model...")

start = time.perf_counter()

features = vectorizer.transform(ml_payloads)

predictions = model.predict(features).astype(int).tolist()

prediction_time = (
    time.perf_counter() - start
) * 1000

# Malicious probability, if supported.
if hasattr(model, "predict_proba"):

    probabilities = model.predict_proba(features)

    malicious_index = list(model.classes_).index(1)

    malicious_probabilities = (
        probabilities[:, malicious_index].tolist()
    )

else:
    malicious_probabilities = [None] * len(predictions)


# ==========================================
# 5. OVERALL METRICS
# ==========================================

print("\n========================================")
print("INDEPENDENT EVALUATION RESULTS")
print("========================================")

print("Accuracy:",
      round(accuracy_score(labels, predictions), 4))

print("Precision:",
      round(precision_score(labels, predictions, zero_division=0), 4))

print("Recall:",
      round(recall_score(labels, predictions, zero_division=0), 4))

print("F1 Score:",
      round(f1_score(labels, predictions, zero_division=0), 4))

print("\nConfusion Matrix:")
print(confusion_matrix(labels, predictions, labels=[0, 1]))

print("\nClassification Report:")
print(
    classification_report(
        labels,
        predictions,
        labels=[0, 1],
        target_names=["Normal", "Malicious"],
        zero_division=0
    )
)


# ==========================================
# 6. CATEGORY-WISE ACCURACY
# ==========================================

print("\n========================================")
print("CATEGORY-WISE ACCURACY")
print("========================================")

results = df.copy()

results["actual_prediction"] = labels
results["prediction"] = predictions
results["ml_payload"] = ml_payloads
results["malicious_probability"] = malicious_probabilities

for category, group in results.groupby("category"):

    accuracy = (
        group["label"] == group["prediction"]
    ).mean()

    print(f"{category}: {accuracy:.2%}")


# ==========================================
# 7. FALSE POSITIVES AND FALSE NEGATIVES
# ==========================================

false_positives = results[
    (results["label"] == 0) &
    (results["prediction"] == 1)
]

false_negatives = results[
    (results["label"] == 1) &
    (results["prediction"] == 0)
]

print("\n========================================")
print("ERROR ANALYSIS")
print("========================================")

print("False positives:", len(false_positives))
print("False negatives:", len(false_negatives))

print("\nFALSE POSITIVES:")

for _, row in false_positives.iterrows():
    print(
        f"Category: {row['category']} | "
        f"Input: {row['ml_payload']}"
    )

print("\nFALSE NEGATIVES:")

for _, row in false_negatives.iterrows():
    print(
        f"Category: {row['category']} | "
        f"Input: {row['ml_payload']}"
    )


# ==========================================
# 8. PERFORMANCE
# ==========================================

print("\n========================================")
print("MODEL PERFORMANCE")
print("========================================")

print("Total prediction time:",
      round(prediction_time, 3), "ms")

print("Average time per request:",
      round(prediction_time / len(df), 4), "ms")


# ==========================================
# 9. SAVE RESULTS
# ==========================================

results.to_csv(OUTPUT_PATH, index=False)

print("\nResults saved to:")
print(OUTPUT_PATH)

print("\nCandidate evaluation completed.")

