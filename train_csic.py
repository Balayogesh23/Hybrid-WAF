import csv
import json
import os
import tempfile
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.svm import LinearSVC


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "data" / "csic_database.csv"
MODEL_DIR = (
    BASE_DIR
    / "transformer"
    / "payload_experiment"
    / "structured_model"
)


def extract_runtime_payload(row):
    """Match the payload fields consumed by waf.collect_payload_only()."""
    raw_url = row["URL"].strip()
    request_parts = raw_url.rsplit(maxsplit=1)
    if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
        raw_url = request_parts[0]

    query = urlsplit(raw_url).query
    parts = [
        f"{key}={value}"
        for key, value in parse_qsl(query, keep_blank_values=True)
    ]

    body = row.get("content", "")
    if body:
        parts.append(body)

    return unquote_plus(" ".join(parts)).lower()


def load_csic_dataset():
    samples = set()

    with DATASET_PATH.open(encoding="utf-8-sig", newline="") as dataset_file:
        reader = csv.DictReader(dataset_file)
        required_columns = {"URL", "content", "classification"}
        missing_columns = required_columns.difference(reader.fieldnames or [])
        if missing_columns:
            raise ValueError(
                f"CSIC dataset is missing columns: {sorted(missing_columns)}"
            )

        for row_number, row in enumerate(reader, start=2):
            try:
                label = int(row["classification"])
            except (TypeError, ValueError) as error:
                raise ValueError(
                    f"Invalid classification at CSV row {row_number}"
                ) from error

            if label not in (0, 1):
                raise ValueError(
                    f"Expected classification 0 or 1 at CSV row {row_number}"
                )

            samples.add((extract_runtime_payload(row), label))

    if not samples:
        raise ValueError(f"No samples found in {DATASET_PATH}")

    ordered_samples = sorted(samples)
    payloads = [payload for payload, _ in ordered_samples]
    labels = [label for _, label in ordered_samples]

    if set(labels) != {0, 1}:
        raise ValueError("CSIC dataset must contain both normal and malicious rows")

    return payloads, labels


def save_artifacts(model, vectorizer, metrics):
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=MODEL_DIR) as staging_directory:
        staging_path = Path(staging_directory)
        staged_model = staging_path / "payload_model.pkl"
        staged_vectorizer = staging_path / "payload_vectorizer.pkl"
        staged_report = staging_path / "csic_training_report.json"

        joblib.dump(model, staged_model)
        joblib.dump(vectorizer, staged_vectorizer)
        staged_report.write_text(
            json.dumps(metrics, indent=2) + "\n",
            encoding="utf-8",
        )

        os.replace(staged_model, MODEL_DIR / "payload_model.pkl")
        os.replace(staged_vectorizer, MODEL_DIR / "payload_vectorizer.pkl")
        os.replace(
            staged_report,
            MODEL_DIR / "csic_training_report.json",
        )


def main():
    payloads, labels = load_csic_dataset()
    groups = payloads
    labels_by_payload = defaultdict(set)
    for payload, label in zip(payloads, labels):
        labels_by_payload[payload].add(label)

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )
    train_indices, test_indices = next(
        splitter.split(payloads, labels, groups=groups)
    )

    train_groups = {groups[index] for index in train_indices}
    test_groups = {groups[index] for index in test_indices}
    if train_groups.intersection(test_groups):
        raise RuntimeError("Identical payloads leaked across the train/test split")

    X_train = [payloads[index] for index in train_indices]
    y_train = [labels[index] for index in train_indices]
    X_test = [payloads[index] for index in test_indices]
    y_test = [labels[index] for index in test_indices]

    vectorizer = TfidfVectorizer(
        analyzer="char",
        ngram_range=(2, 6),
        sublinear_tf=True,
    )
    X_train_vectorized = vectorizer.fit_transform(X_train)
    X_test_vectorized = vectorizer.transform(X_test)

    model = LinearSVC(
        C=2.0,
        class_weight="balanced",
        random_state=42,
    )
    model.fit(X_train_vectorized, y_train)

    predictions = model.predict(X_test_vectorized)
    report = {
        "dataset": str(DATASET_PATH.relative_to(BASE_DIR)),
        "model": "LinearSVC",
        "features": "query parameter names and values, plus request body",
        "ngram_range": [2, 6],
        "C": 2.0,
        "test_split": "StratifiedGroupKFold, fold 1 of 5, random_state=42",
        "unique_payload_label_pairs": len(payloads),
        "unique_payload_groups": len(labels_by_payload),
        "conflicting_payload_groups": sum(
            len(group_labels) > 1 for group_labels in labels_by_payload.values()
        ),
        "training_samples": len(X_train),
        "test_samples": len(X_test),
        "training_payload_groups": len(train_groups),
        "test_payload_groups": len(test_groups),
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(y_test, predictions, zero_division=0),
        "recall": recall_score(y_test, predictions, zero_division=0),
        "f1": f1_score(y_test, predictions, zero_division=0),
        "confusion_matrix": confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1],
        ).tolist(),
    }

    save_artifacts(model, vectorizer, report)

    print("===== CSIC WAF MODEL TRAINING =====")
    print(f"Unique payload/label pairs: {len(payloads)}")
    print(f"Training samples: {len(X_train)}")
    print(f"Held-out test samples: {len(X_test)}")
    print(f"Accuracy:  {report['accuracy']:.4f}")
    print(f"Precision: {report['precision']:.4f}")
    print(f"Recall:    {report['recall']:.4f}")
    print(f"F1 score:  {report['f1']:.4f}")
    print("Confusion matrix [normal, malicious]:")
    print(report["confusion_matrix"])
    print("\nClassification report:")
    print(
        classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=["Normal", "Malicious"],
            zero_division=0,
        )
    )
    print(f"Active WAF model saved to: {MODEL_DIR}")
    print(f"Training report saved to: {MODEL_DIR / 'csic_training_report.json'}")


if __name__ == "__main__":
    main()
