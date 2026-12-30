import argparse
import csv
import html
import json
import os
import re
import shutil
import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import numpy as np
from datasets import Dataset
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedGroupKFold
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    Trainer,
    TrainingArguments,
    set_seed,
)


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR.parent / "data" / "csic_database.csv"
MODEL_NAME = "distilbert/distilbert-base-uncased"
ACTIVE_MODEL_DIR = BASE_DIR / "runtime_distilbert"
MAX_LENGTH = 128
SEED = 42


def normalize(text):
    if not text:
        return ""

    for _ in range(5):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded

    text = html.unescape(text)
    text = re.sub(
        r"%u([0-9a-fA-F]{4})",
        lambda match: chr(int(match.group(1), 16)),
        text,
        flags=re.IGNORECASE,
    )
    return text.lower()


def extract_runtime_text(row):
    """Mirror the text assembled by waf.collect_transformer_data()."""
    raw_url = row["URL"].strip()
    request_parts = raw_url.rsplit(maxsplit=1)
    if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
        raw_url = request_parts[0]

    parsed_url = urlsplit(raw_url)
    parts = [
        f"{key}={value}"
        for key, value in parse_qsl(
            parsed_url.query,
            keep_blank_values=True,
        )
    ]
    body = row.get("content", "")
    if body:
        parts.append(body)

    parts.append(parsed_url.path or "/")
    parts.append(row["Method"].strip().upper())
    return normalize(" ".join(parts))


def load_csic_dataset():
    samples = set()

    with DATASET_PATH.open(encoding="utf-8-sig", newline="") as dataset_file:
        reader = csv.DictReader(dataset_file)
        required_columns = {"URL", "content", "Method", "classification"}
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

            samples.add((extract_runtime_text(row), label))

    if not samples:
        raise ValueError(f"No samples found in {DATASET_PATH}")

    ordered_samples = sorted(samples)
    texts = [text for text, _ in ordered_samples]
    labels = [label for _, label in ordered_samples]
    if set(labels) != {0, 1}:
        raise ValueError("CSIC dataset must contain both normal and malicious rows")

    return texts, labels


def split_dataset(texts, labels):
    groups = texts
    labels_by_text = defaultdict(set)
    for text, label in zip(texts, labels):
        labels_by_text[text].add(label)

    train_validation_indices, test_indices = next(
        StratifiedGroupKFold(
            n_splits=5,
            shuffle=True,
            random_state=SEED,
        ).split(texts, labels, groups=groups)
    )

    train_validation_texts = [texts[index] for index in train_validation_indices]
    train_validation_labels = [
        labels[index] for index in train_validation_indices
    ]
    relative_train_indices, relative_validation_indices = next(
        StratifiedGroupKFold(
            n_splits=4,
            shuffle=True,
            random_state=SEED,
        ).split(
            train_validation_texts,
            train_validation_labels,
            groups=train_validation_texts,
        )
    )

    train_indices = [
        train_validation_indices[index]
        for index in relative_train_indices
    ]
    validation_indices = [
        train_validation_indices[index]
        for index in relative_validation_indices
    ]

    train_groups = {groups[index] for index in train_indices}
    validation_groups = {groups[index] for index in validation_indices}
    test_groups = {groups[index] for index in test_indices}
    if (
        train_groups.intersection(validation_groups)
        or train_groups.intersection(test_groups)
        or validation_groups.intersection(test_groups)
    ):
        raise RuntimeError("Identical transformer inputs leaked across data splits")

    split_indices = {
        "train": train_indices,
        "validation": validation_indices,
        "test": list(test_indices),
    }
    return split_indices, labels_by_text


def make_dataset(texts, labels, indices, tokenizer):
    dataset = Dataset.from_dict({
        "text": [texts[index] for index in indices],
        "labels": [labels[index] for index in indices],
    })

    def tokenize_batch(batch):
        return tokenizer(
            batch["text"],
            truncation=True,
            max_length=MAX_LENGTH,
        )

    return dataset.map(
        tokenize_batch,
        batched=True,
        remove_columns=["text"],
    )


def load_supplement_partitions(supplement_dirs):
    if isinstance(supplement_dirs, Path):
        supplement_dirs = [supplement_dirs]
    else:
        supplement_dirs = list(supplement_dirs)

    partitions = {}
    seen_texts = {}
    template_splits = {}

    for split_name in ("train", "validation", "locked_test"):
        texts = []
        labels = []
        scenario_labels = defaultdict(set)

        for supplement_dir in supplement_dirs:
            dataset_path = supplement_dir / f"{split_name}.csv"

            with dataset_path.open(encoding="utf-8-sig", newline="") as dataset_file:
                reader = csv.DictReader(dataset_file)
                required_columns = {
                    "Method", "URL", "content", "classification",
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

                    text = extract_runtime_text(row)
                    if text in seen_texts:
                        raise ValueError(
                            f"Duplicate DistilBERT input across supplemental partitions: "
                            f"{seen_texts[text]} and {dataset_path}:{row_number}"
                        )
                    seen_texts[text] = f"{dataset_path}:{row_number}"

                    template_group = row["template_group"]
                    prior_split = template_splits.setdefault(template_group, split_name)
                    if prior_split != split_name:
                        raise ValueError(
                            f"Template group {template_group} leaks across partitions"
                        )

                    texts.append(text)
                    labels.append(label)
                    scenario_labels[row["scenario_group"]].add(label)

        if not texts or set(labels) != {0, 1}:
            raise ValueError(
                f"{dataset_path} must contain both labels and at least one sample"
            )
        if any(group_labels != {0, 1} for group_labels in scenario_labels.values()):
            raise ValueError(
                f"Every matched scenario in {dataset_path} must contain both labels"
            )

        partitions[split_name] = (texts, labels)

    return partitions


def compute_metrics(prediction):
    logits = prediction.predictions
    if isinstance(logits, tuple):
        logits = logits[0]
    predicted_labels = np.argmax(logits, axis=-1)
    precision, recall, f1, _ = precision_recall_fscore_support(
        prediction.label_ids,
        predicted_labels,
        average="binary",
        zero_division=0,
    )
    return {
        "accuracy": accuracy_score(prediction.label_ids, predicted_labels),
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def detailed_metrics(labels, predictions):
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    tn, fp, fn, tp = (int(value) for value in matrix.ravel())
    return {
        "samples": len(labels),
        "benign": int(sum(label == 0 for label in labels)),
        "malicious": int(sum(label == 1 for label in labels)),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": accuracy_score(labels, predictions),
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "f1": (
            2 * tp / (2 * tp + fp + fn)
            if 2 * tp + fp + fn else 0.0
        ),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion_matrix": matrix.tolist(),
    }


def promote_model(candidate_directory):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_directory = (
        BASE_DIR / f"runtime_distilbert_before_csic_{timestamp}"
    )
    if backup_directory.exists():
        raise FileExistsError(f"Refusing to overwrite {backup_directory}")

    os.replace(ACTIVE_MODEL_DIR, backup_directory)
    try:
        os.replace(candidate_directory, ACTIVE_MODEL_DIR)
    except Exception:
        os.replace(backup_directory, ACTIVE_MODEL_DIR)
        raise

    return backup_directory


def train_supplement_candidate(supplement_dirs, output_dir):
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite candidate artifacts at {output_dir}"
        )
    if isinstance(supplement_dirs, Path):
        supplement_dirs = [supplement_dirs]
    else:
        supplement_dirs = list(supplement_dirs)

    set_seed(SEED)
    csic_texts, csic_labels = load_csic_dataset()
    csic_splits, _ = split_dataset(csic_texts, csic_labels)
    csic_train_texts = [csic_texts[index] for index in csic_splits["train"]]
    csic_train_labels = [csic_labels[index] for index in csic_splits["train"]]
    csic_nontraining_texts = {
        csic_texts[index]
        for split_name in ("validation", "test")
        for index in csic_splits[split_name]
    }
    csic_nontraining_sample_count = sum(
        len(csic_splits[split_name])
        for split_name in ("validation", "test")
    )

    partitions = load_supplement_partitions(supplement_dirs)
    supplement_source_counts = {}
    source_validation_metrics = {}
    source_locked_test_metrics = {}
    for supplement_dir in supplement_dirs:
        source_partitions = load_supplement_partitions([supplement_dir])
        source_train_texts, source_train_labels = source_partitions["train"]
        source_validation_texts, source_validation_labels = (
            source_partitions["validation"]
        )
        source_test_texts, source_test_labels = (
            source_partitions["locked_test"]
        )
        supplement_source_counts[supplement_dir.name] = {
            "train": {
                "requests": len(source_train_texts),
                "benign": sum(label == 0 for label in source_train_labels),
                "malicious": sum(label == 1 for label in source_train_labels),
            },
            "validation": {
                "requests": len(source_validation_texts),
                "benign": sum(label == 0 for label in source_validation_labels),
                "malicious": sum(label == 1 for label in source_validation_labels),
            },
            "locked_test": {
                "requests": len(source_test_texts),
                "benign": sum(label == 0 for label in source_test_labels),
                "malicious": sum(label == 1 for label in source_test_labels),
            },
        }
    supplement_texts = {
        text
        for split_texts, _ in partitions.values()
        for text in split_texts
    }
    if supplement_texts & set(csic_texts):
        raise ValueError(
            "Supplemental DistilBERT inputs overlap the full CSIC input corpus"
        )

    supplement_train_texts, supplement_train_labels = partitions["train"]
    validation_texts, validation_labels = partitions["validation"]
    test_texts, test_labels = partitions["locked_test"]
    train_texts = csic_train_texts + supplement_train_texts
    train_labels = csic_train_labels + supplement_train_labels
    if csic_nontraining_texts & set(train_texts):
        raise ValueError(
            "CSIC DistilBERT validation/test text leaked into candidate training"
        )

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    train_dataset = make_dataset(
        train_texts,
        train_labels,
        list(range(len(train_texts))),
        tokenizer,
    )
    validation_dataset = make_dataset(
        validation_texts,
        validation_labels,
        list(range(len(validation_texts))),
        tokenizer,
    )
    test_dataset = make_dataset(
        test_texts,
        test_labels,
        list(range(len(test_texts))),
        tokenizer,
    )

    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_NAME,
        num_labels=2,
    )
    data_collator = DataCollatorWithPadding(tokenizer=tokenizer)

    with tempfile.TemporaryDirectory(
        prefix="query_supplement_distilbert_",
        dir=BASE_DIR,
    ) as temporary_directory:
        temporary_path = Path(temporary_directory)
        training_arguments = TrainingArguments(
            output_dir=str(temporary_path / "checkpoints"),
            num_train_epochs=3,
            per_device_train_batch_size=8,
            per_device_eval_batch_size=8,
            learning_rate=2e-5,
            weight_decay=0.01,
            eval_strategy="epoch",
            save_strategy="epoch",
            load_best_model_at_end=True,
            metric_for_best_model="f1",
            greater_is_better=True,
            logging_strategy="steps",
            logging_steps=100,
            report_to="none",
            save_total_limit=2,
            seed=SEED,
            data_seed=SEED,
            dataloader_pin_memory=False,
        )
        trainer = Trainer(
            model=model,
            args=training_arguments,
            train_dataset=train_dataset,
            eval_dataset=validation_dataset,
            data_collator=data_collator,
            compute_metrics=compute_metrics,
        )

        print(f"Using training device: {training_arguments.device}")
        print(f"CSIC training samples: {len(csic_train_texts)}")
        print(
            "CSIC validation/test samples excluded: "
            f"{csic_nontraining_sample_count}"
        )
        print(f"Supplemental train/validation/test sizes: "
              f"{len(supplement_train_texts)}/{len(validation_texts)}/{len(test_texts)}")
        print("\n===== STARTING DISTILBERT CANDIDATE FINE-TUNING =====")

        trainer.train()
        validation_result = trainer.predict(
            validation_dataset,
            metric_key_prefix="validation",
        )
        test_result = trainer.predict(
            test_dataset,
            metric_key_prefix="test",
        )
        test_predictions = np.argmax(test_result.predictions, axis=-1)
        for supplement_dir in supplement_dirs:
            source_partitions = load_supplement_partitions([supplement_dir])
            source_validation_texts, source_validation_labels = (
                source_partitions["validation"]
            )
            source_test_texts, source_test_labels = (
                source_partitions["locked_test"]
            )
            source_validation_dataset = make_dataset(
                source_validation_texts,
                source_validation_labels,
                list(range(len(source_validation_texts))),
                tokenizer,
            )
            source_test_dataset = make_dataset(
                source_test_texts,
                source_test_labels,
                list(range(len(source_test_texts))),
                tokenizer,
            )
            source_validation_result = trainer.predict(
                source_validation_dataset,
                metric_key_prefix="validation",
            )
            source_test_result = trainer.predict(
                source_test_dataset,
                metric_key_prefix="test",
            )
            source_validation_metrics[
                supplement_dir.name
            ] = detailed_metrics(
                source_validation_labels,
                np.argmax(source_validation_result.predictions, axis=-1),
            )
            source_locked_test_metrics[
                supplement_dir.name
            ] = detailed_metrics(
                source_test_labels,
                np.argmax(source_test_result.predictions, axis=-1),
            )

        report = {
            "dataset": (
                "CSIC training fold plus "
                + " + ".join(directory.name for directory in supplement_dirs)
                + " train partitions"
            ),
            "base_model": MODEL_NAME,
            "fine_tuning_epochs": 3,
            "max_sequence_length": MAX_LENGTH,
            "seed": SEED,
            "training_samples": len(train_texts),
            "csic_training_samples": len(csic_train_texts),
            "csic_validation_test_samples_excluded_from_fit": (
                csic_nontraining_sample_count
            ),
            "csic_validation_test_unique_input_groups_excluded_from_fit": len(
                csic_nontraining_texts
            ),
            "supplement_train_samples": len(supplement_train_texts),
            "supplement_validation_samples": len(validation_texts),
            "supplement_locked_test_samples": len(test_texts),
            "supplement_directories": [
                str(directory.relative_to(BASE_DIR.parent))
                if directory.is_relative_to(BASE_DIR.parent)
                else str(directory)
                for directory in supplement_dirs
            ],
            "supplement_source_counts": supplement_source_counts,
            "supplement_validation_metrics_by_source": (
                source_validation_metrics
            ),
            "supplement_locked_test_metrics_by_source": (
                source_locked_test_metrics
            ),
            "best_validation_f1": trainer.state.best_metric,
            "validation_metrics": detailed_metrics(
                validation_labels,
                np.argmax(validation_result.predictions, axis=-1),
            ),
            "locked_test_metrics": detailed_metrics(
                test_labels,
                test_predictions,
            ),
            "confusion_matrix": confusion_matrix(
                test_labels,
                test_predictions,
                labels=[0, 1],
            ).tolist(),
            "classification_report": classification_report(
                test_labels,
                test_predictions,
                labels=[0, 1],
                target_names=["Normal", "Malicious"],
                zero_division=0,
                output_dict=True,
            ),
            "supplement_csic_input_overlap_count": 0,
            "test_partition_used_for_selection": False,
        }

        candidate_directory = temporary_path / "candidate_model"
        trainer.save_model(str(candidate_directory))
        tokenizer.save_pretrained(str(candidate_directory))
        (candidate_directory / "candidate_training_report.json").write_text(
            json.dumps(report, indent=2) + "\n",
            encoding="utf-8",
        )

        AutoTokenizer.from_pretrained(
            str(candidate_directory),
            local_files_only=True,
        )
        AutoModelForSequenceClassification.from_pretrained(
            str(candidate_directory),
            local_files_only=True,
        )
        output_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(candidate_directory, output_dir)

    print("\n===== DISTILBERT CANDIDATE LOCKED TEST =====")
    print(json.dumps(report["locked_test_metrics"], indent=2))
    print("Candidate DistilBERT artifacts saved to:", output_dir)


def main():
    set_seed(SEED)
    texts, labels = load_csic_dataset()
    split_indices, labels_by_text = split_dataset(texts, labels)

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    train_dataset = make_dataset(
        texts, labels, split_indices["train"], tokenizer
    )
    validation_dataset = make_dataset(
        texts, labels, split_indices["validation"], tokenizer
    )
    test_dataset = make_dataset(
        texts, labels, split_indices["test"], tokenizer
    )

    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_NAME,
        num_labels=2,
    )
    data_collator = DataCollatorWithPadding(tokenizer=tokenizer)

    with tempfile.TemporaryDirectory(
        prefix="csic_distilbert_",
        dir=BASE_DIR,
    ) as temporary_directory:
        temporary_path = Path(temporary_directory)
        training_arguments = TrainingArguments(
            output_dir=str(temporary_path / "checkpoints"),
            num_train_epochs=3,
            per_device_train_batch_size=8,
            per_device_eval_batch_size=8,
            learning_rate=2e-5,
            weight_decay=0.01,
            eval_strategy="epoch",
            save_strategy="epoch",
            load_best_model_at_end=True,
            metric_for_best_model="f1",
            greater_is_better=True,
            logging_strategy="steps",
            logging_steps=100,
            report_to="none",
            save_total_limit=2,
            seed=SEED,
            data_seed=SEED,
            dataloader_pin_memory=False,
        )
        trainer = Trainer(
            model=model,
            args=training_arguments,
            train_dataset=train_dataset,
            eval_dataset=validation_dataset,
            data_collator=data_collator,
            compute_metrics=compute_metrics,
        )

        print(f"Using training device: {training_arguments.device}")
        print(f"Unique payload/text-label pairs: {len(texts)}")
        print(f"Unique input groups: {len(labels_by_text)}")
        print(
            "Conflicting-label input groups:",
            sum(len(group_labels) > 1 for group_labels in labels_by_text.values()),
        )
        print("Train/validation/test sizes:", [
            len(split_indices[name])
            for name in ("train", "validation", "test")
        ])
        print("\n===== STARTING CSIC DISTILBERT FINE-TUNING =====")

        trainer.train()
        test_result = trainer.predict(test_dataset, metric_key_prefix="test")
        test_predictions = np.argmax(test_result.predictions, axis=-1)
        test_metrics = compute_metrics(test_result)
        report = {
            "dataset": str(DATASET_PATH.relative_to(BASE_DIR.parent)),
            "base_model": MODEL_NAME,
            "fine_tuning_epochs": 3,
            "max_sequence_length": MAX_LENGTH,
            "split": "StratifiedGroupKFold: 60% train, 20% validation, 20% test",
            "seed": SEED,
            "unique_text_label_pairs": len(texts),
            "unique_input_groups": len(labels_by_text),
            "conflicting_label_input_groups": sum(
                len(group_labels) > 1
                for group_labels in labels_by_text.values()
            ),
            "training_samples": len(split_indices["train"]),
            "validation_samples": len(split_indices["validation"]),
            "test_samples": len(split_indices["test"]),
            "best_validation_f1": trainer.state.best_metric,
            "test_metrics": {
                name.removeprefix("test_"): float(value)
                for name, value in test_result.metrics.items()
                if name.startswith("test_")
                and name not in ("test_loss", "test_runtime", "test_samples_per_second", "test_steps_per_second")
            },
            "confusion_matrix": confusion_matrix(
                test_result.label_ids,
                test_predictions,
                labels=[0, 1],
            ).tolist(),
            "classification_report": classification_report(
                test_result.label_ids,
                test_predictions,
                labels=[0, 1],
                target_names=["Normal", "Malicious"],
                zero_division=0,
                output_dict=True,
            ),
        }

        candidate_directory = temporary_path / "candidate_model"
        trainer.save_model(str(candidate_directory))
        tokenizer.save_pretrained(str(candidate_directory))
        (candidate_directory / "csic_training_report.json").write_text(
            json.dumps(report, indent=2) + "\n",
            encoding="utf-8",
        )

        # Verify the exported artifact can be loaded before replacing production.
        AutoTokenizer.from_pretrained(
            str(candidate_directory),
            local_files_only=True,
        )
        AutoModelForSequenceClassification.from_pretrained(
            str(candidate_directory),
            local_files_only=True,
        )

        backup_directory = promote_model(candidate_directory)

    print("\n===== CSIC DISTILBERT HELD-OUT TEST =====")
    print(f"Accuracy:  {test_metrics['accuracy']:.4f}")
    print(f"Precision: {test_metrics['precision']:.4f}")
    print(f"Recall:    {test_metrics['recall']:.4f}")
    print(f"F1 score:  {test_metrics['f1']:.4f}")
    print("Confusion matrix [normal, malicious]:")
    print(report["confusion_matrix"])
    print("Active model saved to:", ACTIVE_MODEL_DIR)
    print("Previous model backed up to:", backup_directory)
    print(
        "Training report saved to:",
        ACTIVE_MODEL_DIR / "csic_training_report.json",
    )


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
