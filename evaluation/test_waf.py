
import sys
from pathlib import Path

# Access the main project directory
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from utils import load_all_data
from waf import app

from contextlib import redirect_stdout
from io import StringIO


# ==========================================
# 1. LOAD THE ORIGINAL DATASET
# ==========================================

data = load_all_data()

payloads = [payload for payload, label in data]
labels = [label for payload, label in data]

print("===== DATASET INFORMATION =====")
print("Total samples:", len(data))


# ==========================================
# 2. RECREATE THE ORIGINAL TRAIN/TEST SPLIT
# ==========================================

X_train, X_test, y_train, y_test = train_test_split(
    payloads,
    labels,
    test_size=0.30,
    random_state=42,
    stratify=labels
)

print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))


# ==========================================
# 3. CREATE FLASK TEST CLIENT
# ==========================================

client = app.test_client()

actual_labels = []
predicted_labels = []

false_negatives = []
false_positives = []

print("\n===== HYBRID WAF EVALUATION =====")


# ==========================================
# 4. TEST EACH HELD-OUT SAMPLE
# ==========================================

for index, (sample, expected) in enumerate(
    zip(X_test, y_test), start=1
):

    sample = sample.strip()

    # --------------------------------------
    # NORMAL REQUEST
    # --------------------------------------

    if expected == 0:

        parts = sample.split(maxsplit=2)

        method = parts[0].upper()
        target = parts[1] if len(parts) > 1 else "/"

        body = ""

        if len(parts) > 2 and not parts[2].startswith("HTTP/"):
            body = parts[2]

        if method == "GET":
            request_data = client.get(target)

        elif method == "POST":
            request_data = client.post(target, data=body)

        else:
            request_data = client.open(
                target,
                method=method,
                data=body
            )

    # --------------------------------------
    # MALICIOUS REQUEST
    # --------------------------------------

    else:

        request_data = client.get(
            "/test",
            query_string={"payload": sample}
        )

    # --------------------------------------
    # DETERMINE WAF DECISION
    # --------------------------------------

    # Suppress repeated internal WAF print statements
    with redirect_stdout(StringIO()):
        response_status = request_data.status_code

    # HTTP 403 means blocked
    predicted = 1 if response_status == 403 else 0

    actual_labels.append(expected)
    predicted_labels.append(predicted)

    # --------------------------------------
    # RECORD INCORRECT PREDICTIONS
    # --------------------------------------

    if expected == 1 and predicted == 0:
        false_negatives.append({
            "index": index,
            "payload": sample,
            "status": response_status
        })

    elif expected == 0 and predicted == 1:
        false_positives.append({
            "index": index,
            "payload": sample,
            "status": response_status
        })


# ==========================================
# 5. CALCULATE PERFORMANCE METRICS
# ==========================================

accuracy = accuracy_score(
    actual_labels, predicted_labels
)

precision = precision_score(
    actual_labels, predicted_labels, zero_division=0
)

recall = recall_score(
    actual_labels, predicted_labels, zero_division=0
)

f1 = f1_score(
    actual_labels, predicted_labels, zero_division=0
)


# ==========================================
# 6. CONFUSION MATRIX
# ==========================================

tn, fp, fn, tp = confusion_matrix(
    actual_labels,
    predicted_labels,
    labels=[0, 1]
).ravel()

false_positive_rate = (
    fp / (fp + tn) if (fp + tn) else 0
)


# ==========================================
# 7. DISPLAY FINAL RESULTS
# ==========================================

print("\n===== HYBRID WAF PERFORMANCE =====")

print(f"Accuracy:  {accuracy:.4f} ({accuracy * 100:.2f}%)")
print(f"Precision: {precision:.4f} ({precision * 100:.2f}%)")
print(f"Recall:    {recall:.4f} ({recall * 100:.2f}%)")
print(f"F1 Score:  {f1:.4f} ({f1 * 100:.2f}%)")

print("\n===== CONFUSION MATRIX =====")

print("                 Predicted Normal  Predicted Malicious")
print(f"Actual Normal          {tn:5d}              {fp:5d}")
print(f"Actual Malicious       {fn:5d}              {tp:5d}")

print("\nTrue Negatives:", int(tn))
print("False Positives:", int(fp))
print("False Negatives:", int(fn))
print("True Positives:", int(tp))

print(
    f"False Positive Rate: {false_positive_rate:.4f} "
    f"({false_positive_rate * 100:.2f}%)"
)


# ==========================================
# 8. CLASSIFICATION REPORT
# ==========================================

print("\n===== CLASSIFICATION REPORT =====")

print(classification_report(
    actual_labels,
    predicted_labels,
    labels=[0, 1],
    target_names=["Normal", "Malicious"],
    zero_division=0
))


# ==========================================
# 9. DISPLAY MISSED MALICIOUS REQUESTS
# ==========================================

print("\n===== MISSED MALICIOUS REQUESTS =====")

print("Total missed:", len(false_negatives))

if false_negatives:

    for item in false_negatives:
        print(f"\nTest number: {item['index']}")
        print(f"Payload: {item['payload']}")
        print(f"HTTP Status: {item['status']}")

else:
    print("No malicious requests were missed.")


# ==========================================
# 10. DISPLAY INCORRECTLY BLOCKED NORMAL REQUESTS
# ==========================================

print("\n===== INCORRECTLY BLOCKED NORMAL REQUESTS =====")

print("Total incorrectly blocked:", len(false_positives))

if false_positives:

    for item in false_positives:
        print(f"\nTest number: {item['index']}")
        print(f"Payload: {item['payload']}")
        print(f"HTTP Status: {item['status']}")

else:
    print("No normal requests were incorrectly blocked.")


print("\n===== EVALUATION COMPLETED =====")
