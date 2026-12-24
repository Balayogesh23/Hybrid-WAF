
import sys
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from waf import app


# Independent dataset location
DATA_PATH = Path("data/independent_test")

# Load normal samples
normal_file = DATA_PATH / "normal" / "normal.txt"

# Load attack samples
attack_categories = [
    "sqli",
    "xss",
    "crlf",
    "path_traversal",
    "command_injection"
]


def load_samples(file_path):
    with open(file_path, "r", encoding="utf-8") as file:
        return [
            line.strip()
            for line in file
            if line.strip()
        ]


# Prepare dataset
test_samples = []

for sample in load_samples(normal_file):
    test_samples.append((sample, 0, "Normal"))

for category in attack_categories:
    file_path = DATA_PATH / "attacks" / f"{category}.txt"

    for sample in load_samples(file_path):
        test_samples.append((sample, 1, category))


print("===== INDEPENDENT DATASET =====")
print("Total samples:", len(test_samples))
print("Normal samples:", sum(label == 0 for _, label, _ in test_samples))
print("Malicious samples:", sum(label == 1 for _, label, _ in test_samples))


# Start Flask test client
client = app.test_client()

actual_labels = []
predicted_labels = []

false_negatives = []
false_positives = []


print("\n===== RUNNING INDEPENDENT TESTS =====")

for index, (sample, expected, category) in enumerate(
    test_samples, start=1
):

    with redirect_stdout(StringIO()):

        if expected == 0:
            parts = sample.split(maxsplit=2)

            method = parts[0].upper()
            target = parts[1] if len(parts) > 1 else "/"

            body = ""
            if len(parts) > 2 and not parts[2].startswith("HTTP/"):
                body = parts[2]

            if method == "GET":
                response = client.get(target)

            elif method == "POST":
                response = client.post(target, data=body)

            else:
                response = client.open(
                    target,
                    method=method,
                    data=body
                )

        else:
            response = client.get(
                "/test",
                query_string={"payload": sample}
            )

    predicted = 1 if response.status_code == 403 else 0

    actual_labels.append(expected)
    predicted_labels.append(predicted)

    if expected == 1 and predicted == 0:
        false_negatives.append((category, sample))

    elif expected == 0 and predicted == 1:
        false_positives.append(sample)


# Calculate metrics
accuracy = accuracy_score(actual_labels, predicted_labels)

precision = precision_score(
    actual_labels,
    predicted_labels,
    zero_division=0
)

recall = recall_score(
    actual_labels,
    predicted_labels,
    zero_division=0
)

f1 = f1_score(
    actual_labels,
    predicted_labels,
    zero_division=0
)

tn, fp, fn, tp = confusion_matrix(
    actual_labels,
    predicted_labels,
    labels=[0, 1]
).ravel()

fpr = fp / (fp + tn) if (fp + tn) else 0


# Display results
print("\n===== INDEPENDENT WAF PERFORMANCE =====")

print(f"Accuracy:  {accuracy:.4f} ({accuracy * 100:.2f}%)")
print(f"Precision: {precision:.4f} ({precision * 100:.2f}%)")
print(f"Recall:    {recall:.4f} ({recall * 100:.2f}%)")
print(f"F1 Score:  {f1:.4f} ({f1 * 100:.2f}%)")


print("\n===== CONFUSION MATRIX =====")

print("                 Predicted Normal  Predicted Malicious")
print(f"Actual Normal          {tn:5d}              {fp:5d}")
print(f"Actual Malicious       {fn:5d}              {tp:5d}")


print("\nTrue Negatives:", tn)
print("False Positives:", fp)
print("False Negatives:", fn)
print("True Positives:", tp)

print(f"False Positive Rate: {fpr:.4f} ({fpr * 100:.2f}%)")


print("\n===== CLASSIFICATION REPORT =====")

print(classification_report(
    actual_labels,
    predicted_labels,
    labels=[0, 1],
    target_names=["Normal", "Malicious"],
    zero_division=0
))


print("\n===== MISSED ATTACKS =====")

print("Total missed:", len(false_negatives))

for category, sample in false_negatives:
    print(f"\nCategory: {category}")
    print("Payload:", sample)


print("\n===== INCORRECTLY BLOCKED NORMAL REQUESTS =====")

print("Total incorrectly blocked:", len(false_positives))

for sample in false_positives:
    print("Request:", sample)


print("\n===== INDEPENDENT TEST COMPLETED =====")
