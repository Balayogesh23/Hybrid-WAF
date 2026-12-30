import argparse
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


def save_artifacts(
    model,
    vectorizer,
    metrics,
    output_dir=MODEL_DIR,
    report_filename="csic_training_report.json",
):
    output_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=output_dir) as staging_directory:
        staging_path = Path(staging_directory)
        staged_model = staging_path / "payload_model.pkl"
        staged_vectorizer = staging_path / "payload_vectorizer.pkl"
        staged_report = staging_path / report_filename

        joblib.dump(model, staged_model)
        joblib.dump(vectorizer, staged_vectorizer)
        staged_report.write_text(
            json.dumps(metrics, indent=2) + "\n",
            encoding="utf-8",
        )

        os.replace(staged_model, output_dir / "payload_model.pkl")
        os.replace(staged_vectorizer, output_dir / "payload_vectorizer.pkl")
        os.replace(
            staged_report,
            output_dir / report_filename,
        )


def load_supplement_partitions(supplement_dirs):
    if isinstance(supplement_dirs, Path):
        supplement_dirs = [supplement_dirs]
    else:
        supplement_dirs = list(supplement_dirs)

    partitions = {}
    seen_payloads = {}
    template_splits = {}

    for split_name in ("train", "validation", "locked_test"):
        payloads = []
        labels = []
        scenario_labels = defaultdict(set)

        for supplement_dir in supplement_dirs:
            dataset_path = supplement_dir / f"{split_name}.csv"

            with dataset_path.open(encoding="utf-8-sig", newline="") as dataset_file:
                reader = csv.DictReader(dataset_file)
                required_columns = {
                    "URL", "content", "classification",
                    "scenario_group", "template_group",
                }
                missing_columns = required_columns.difference(reader.fieldnames or [])
                if missing_columns:
                    raise ValueError(
                        f"{dataset_path} is missing columns: {sorted(missing_columns)}"
                    )

                for row_number, row in enumerate(reader, start=2):
                    try:
                        label = int(row["classification"])
                    except (TypeError, ValueError) as error:
                        raise ValueError(
                            f"Invalid label at {dataset_path}:{row_number}"
                        ) from error
                    if label not in (0, 1):
                        raise ValueError(
                            f"Expected label 0 or 1 at {dataset_path}:{row_number}"
                        )

                    payload = extract_runtime_payload(row)
                    if payload in seen_payloads:
                        raise ValueError(
                            f"Duplicate SVM input across supplemental partitions: "
                            f"{seen_payloads[payload]} and {dataset_path}:{row_number}"
                        )
                    seen_payloads[payload] = f"{dataset_path}:{row_number}"

                    template_group = row["template_group"]
                    prior_split = template_splits.setdefault(template_group, split_name)
                    if prior_split != split_name:
                        raise ValueError(
                            f"Template group {template_group} leaks across partitions"
                        )

                    payloads.append(payload)
                    labels.append(label)
                    scenario_labels[row["scenario_group"]].add(label)

        if not payloads or set(labels) != {0, 1}:
            raise ValueError(
                f"{dataset_path} must contain both labels and at least one sample"
            )
        if any(group_labels != {0, 1} for group_labels in scenario_labels.values()):
            raise ValueError(
                f"Every matched scenario in {dataset_path} must contain both labels"
            )

        partitions[split_name] = (payloads, labels)

    return partitions


def classification_metrics(y_true, predictions):
    matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "samples": len(y_true),
        "benign": int(sum(label == 0 for label in y_true)),
        "malicious": int(sum(label == 1 for label in y_true)),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": accuracy_score(y_true, predictions),
        "precision": precision_score(y_true, predictions, zero_division=0),
        "recall": recall_score(y_true, predictions, zero_division=0),
        "f1": f1_score(y_true, predictions, zero_division=0),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion_matrix": matrix.tolist(),
    }


def train_supplement_candidate(supplement_dirs, output_dir):
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite candidate artifacts at {output_dir}"
        )
    if isinstance(supplement_dirs, Path):
        supplement_dirs = [supplement_dirs]
    else:
        supplement_dirs = list(supplement_dirs)

    payloads, labels = load_csic_dataset()
    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )
    train_indices, held_out_indices = next(
        splitter.split(payloads, labels, groups=payloads)
    )
    csic_training_payloads = [payloads[index] for index in train_indices]
    csic_training_labels = [labels[index] for index in train_indices]
    csic_held_out_payloads = {payloads[index] for index in held_out_indices}

    partitions = load_supplement_partitions(supplement_dirs)
    supplement_inputs = {
        payload
        for partition_payloads, _ in partitions.values()
        for payload in partition_payloads
    }
    csic_inputs = set(payloads)
    if supplement_inputs & csic_inputs:
        raise ValueError(
            "Supplemental SVM features overlap the full CSIC input corpus"
        )

    train_payloads, train_labels = partitions["train"]
    validation_payloads, validation_labels = partitions["validation"]
    test_payloads, test_labels = partitions["locked_test"]
    X_train = csic_training_payloads + train_payloads
    y_train = csic_training_labels + train_labels
    held_out_payload_set = csic_held_out_payloads
    training_payload_set = set(X_train)
    if held_out_payload_set & training_payload_set:
        raise ValueError(
            "CSIC SVM held-out payload leaked into candidate training"
        )

    vectorizer = TfidfVectorizer(
        analyzer="char",
        ngram_range=(2, 6),
        sublinear_tf=True,
    )
    X_train_vectorized = vectorizer.fit_transform(X_train)
    model = LinearSVC(
        C=2.0,
        class_weight="balanced",
        random_state=42,
    )
    model.fit(X_train_vectorized, y_train)

    supplement_source_counts = {}
    supplement_validation_metrics = {}
    supplement_locked_test_metrics = {}
    for supplement_dir in supplement_dirs:
        source_partitions = load_supplement_partitions([supplement_dir])
        source_validation_payloads, source_validation_labels = (
            source_partitions["validation"]
        )
        source_test_payloads, source_test_labels = (
            source_partitions["locked_test"]
        )
        source_validation_predictions = model.predict(
            vectorizer.transform(source_validation_payloads)
        )
        source_test_predictions = model.predict(
            vectorizer.transform(source_test_payloads)
        )
        supplement_source_counts[str(supplement_dir.name)] = {
            "train": {
                "requests": len(source_partitions["train"][0]),
                "benign": sum(
                    label == 0 for label in source_partitions["train"][1]
                ),
                "malicious": sum(
                    label == 1 for label in source_partitions["train"][1]
                ),
            },
            "validation": {
                "requests": len(source_partitions["validation"][0]),
                "benign": sum(
                    label == 0 for label in source_partitions["validation"][1]
                ),
                "malicious": sum(
                    label == 1 for label in source_partitions["validation"][1]
                ),
            },
            "locked_test": {
                "requests": len(source_partitions["locked_test"][0]),
                "benign": sum(
                    label == 0 for label in source_partitions["locked_test"][1]
                ),
                "malicious": sum(
                    label == 1 for label in source_partitions["locked_test"][1]
                ),
            },
        }
        supplement_validation_metrics[
            supplement_dir.name
        ] = classification_metrics(
            source_validation_labels,
            source_validation_predictions,
        )
        supplement_locked_test_metrics[
            supplement_dir.name
        ] = classification_metrics(
            source_test_labels,
            source_test_predictions,
        )
    validation_predictions = model.predict(
        vectorizer.transform(validation_payloads)
    )
    test_predictions = model.predict(vectorizer.transform(test_payloads))
    report = {
        "dataset": (
            "CSIC training fold plus "
            + " + ".join(directory.name for directory in supplement_dirs)
            + " train partitions"
        ),
        "model": "LinearSVC",
        "features": "query parameter names and values, plus request body",
        "ngram_range": [2, 6],
        "C": 2.0,
        "class_weight": "balanced",
        "seed": 42,
        "csic_training_samples": len(csic_training_payloads),
        "csic_held_out_samples_excluded_from_fit": len(held_out_indices),
        "csic_held_out_unique_payload_groups_excluded_from_fit": len(
            csic_held_out_payloads
        ),
        "supplement_directories": [
            str(directory.relative_to(BASE_DIR))
            if directory.is_relative_to(BASE_DIR)
            else str(directory)
            for directory in supplement_dirs
        ],
        "supplement_source_counts": supplement_source_counts,
        "supplement_train_samples": len(train_payloads),
        "supplement_validation_samples": len(validation_payloads),
        "supplement_locked_test_samples": len(test_payloads),
        "supplement_validation_metrics_by_source": (
            supplement_validation_metrics
        ),
        "supplement_locked_test_metrics_by_source": (
            supplement_locked_test_metrics
        ),
        "validation_metrics": classification_metrics(
            validation_labels, validation_predictions
        ),
        "locked_test_metrics": classification_metrics(
            test_labels, test_predictions
        ),
        "supplement_csic_input_overlap_count": 0,
        "test_partition_used_for_selection": False,
    }
    save_artifacts(
        model,
        vectorizer,
        report,
        output_dir=output_dir,
        report_filename="candidate_training_report.json",
    )
    print(json.dumps(report, indent=2))
    print(f"Candidate SVM artifacts saved to: {output_dir}")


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
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--supplement-dir",
        type=Path,
        action="append",
        dest="supplement_dirs",
        help="Supplement directory; repeat for v2 and v3",
    )
    parser.add_argument("--candidate-output-dir", type=Path)
    arguments = parser.parse_args()

    if bool(arguments.supplement_dirs) != bool(arguments.candidate_output_dir):
        parser.error(
            "--supplement-dir and --candidate-output-dir must be supplied together"
        )
    if arguments.supplement_dirs:
        train_supplement_candidate(
            arguments.supplement_dirs,
            arguments.candidate_output_dir,
        )
    else:
        main()
