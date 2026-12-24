import csv
import html
import json
import os
import re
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
    main()
