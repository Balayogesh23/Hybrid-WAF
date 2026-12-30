import csv
import io
import json
import os
import platform
import statistics
import sys
import time
from collections import Counter, defaultdict
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import sklearn
import torch
import transformers
from sklearn.metrics import confusion_matrix as sklearn_confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold


PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from train_csic import (  # noqa: E402
    DATASET_PATH,
    extract_runtime_payload,
    load_csic_dataset as load_svm_dataset,
)
from transformer.train_csic_distilbert import (  # noqa: E402
    extract_runtime_text,
    load_csic_dataset as load_distilbert_dataset,
    split_dataset as split_distilbert_dataset,
)
import waf  # noqa: E402


PREDICTIONS_PATH = OUTPUT_DIR / "csic_common_holdout_predictions.csv"
SUMMARY_PATH = OUTPUT_DIR / "csic_common_holdout_summary.json"
POSITIVE_LABEL = 1
SEED = 42


def build_request(row):
    raw_url = row["URL"].strip()
    request_parts = raw_url.rsplit(maxsplit=1)
    if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
        raw_url = request_parts[0]

    parsed_url = urlsplit(raw_url)
    target = parsed_url.path or "/"
    if parsed_url.query:
        target = f"{target}?{parsed_url.query}"

    excluded_columns = {"", "Method", "content", "URL", "classification"}
    header_names = {
        "User-Agent": "User-Agent",
        "Accept-encoding": "Accept-Encoding",
        "Accept-charset": "Accept-Charset",
        "host": "Host",
        "cookie": "Cookie",
        "content-type": "Content-Type",
        "connection": "Connection",
    }
    headers = {
        header_names.get(name, name): value
        for name, value in row.items()
        if name not in excluded_columns and value
    }

    return {
        "method": row["Method"].strip().upper(),
        "target": target,
        "body": row.get("content") or None,
        "headers": headers,
    }


def request_signature(row):
    request = build_request(row)
    return (
        request["method"],
        request["target"],
        request["body"] or "",
        tuple(sorted(
            (key.lower(), value)
            for key, value in request["headers"].items()
        )),
    )


def load_common_holdout():
    svm_payloads, svm_labels = load_svm_dataset()
    svm_indices = list(range(len(svm_labels)))
    svm_train_indices, svm_test_indices = next(
        StratifiedGroupKFold(
            n_splits=5,
            shuffle=True,
            random_state=SEED,
        ).split(
            svm_indices,
            svm_labels,
            groups=svm_payloads,
        )
    )
    svm_train_payloads = {svm_payloads[index] for index in svm_train_indices}
    svm_test_payloads = {svm_payloads[index] for index in svm_test_indices}
    if svm_train_payloads.intersection(svm_test_payloads):
        raise RuntimeError("SVM payload group leakage in saved fold")

    distilbert_texts, distilbert_labels = load_distilbert_dataset()
    distilbert_splits, _ = split_distilbert_dataset(
        distilbert_texts,
        distilbert_labels,
    )
    distilbert_train_validation = {
        distilbert_texts[index]
        for index in (
            distilbert_splits["train"] + distilbert_splits["validation"]
        )
    }
    distilbert_test_keys = {
        (distilbert_texts[index], distilbert_labels[index])
        for index in distilbert_splits["test"]
    }
    distilbert_test_texts = {
        text for text, _ in distilbert_test_keys
    }
    if distilbert_train_validation.intersection(distilbert_test_texts):
        raise RuntimeError("DistilBERT request text leakage in saved splits")

    payloads_by_text = defaultdict(set)
    source_rows = []
    with DATASET_PATH.open(encoding="utf-8-sig", newline="") as dataset_file:
        for row_number, row in enumerate(csv.DictReader(dataset_file), start=2):
            label = int(row["classification"])
            payload = extract_runtime_payload(row)
            text = extract_runtime_text(row)
            payloads_by_text[text].add(payload)
            source_rows.append((row_number, row, payload, text, label))

    distilbert_train_validation_payloads = set()
    for text in distilbert_train_validation:
        distilbert_train_validation_payloads.update(payloads_by_text[text])

    selected = {}
    for row_number, row, payload, text, label in source_rows:
        if payload not in svm_test_payloads:
            continue
        if (text, label) not in distilbert_test_keys:
            continue
        if payload in distilbert_train_validation_payloads:
            continue

        signature = request_signature(row)
        selected.setdefault(
            signature,
            {
                "source_row": row_number,
                "row": row,
                "payload": payload,
                "text": text,
                "label": label,
            },
        )

    samples = sorted(selected.values(), key=lambda sample: sample["source_row"])
    if not samples or {sample["label"] for sample in samples} != {0, 1}:
        raise ValueError("Common held-out set is empty or missing a class")

    sample_payloads = {sample["payload"] for sample in samples}
    sample_texts = {sample["text"] for sample in samples}
    if sample_payloads.intersection(svm_train_payloads):
        raise RuntimeError("Common holdout contains an SVM training payload")
    if sample_payloads.intersection(distilbert_train_validation_payloads):
        raise RuntimeError(
            "Common holdout contains a DistilBERT training/validation payload"
        )
    if sample_texts.intersection(distilbert_train_validation):
        raise RuntimeError(
            "Common holdout contains a DistilBERT training/validation text"
        )

    split_details = {
        "svm_unique_payload_label_pairs": len(svm_labels),
        "svm_train_pairs": len(svm_train_indices),
        "svm_test_pairs": len(svm_test_indices),
        "svm_train_payload_groups": len(svm_train_payloads),
        "svm_test_payload_groups": len(svm_test_payloads),
        "distilbert_unique_text_label_pairs": len(distilbert_labels),
        "distilbert_train_pairs": len(distilbert_splits["train"]),
        "distilbert_validation_pairs": len(distilbert_splits["validation"]),
        "distilbert_test_pairs": len(distilbert_splits["test"]),
        "distilbert_train_validation_text_groups": len(
            distilbert_train_validation
        ),
        "distilbert_train_validation_payload_groups": len(
            distilbert_train_validation_payloads
        ),
        "common_test_requests": len(samples),
        "common_test_unique_payloads": len(sample_payloads),
        "common_test_unique_transformer_texts": len(sample_texts),
        "common_test_benign": sum(sample["label"] == 0 for sample in samples),
        "common_test_malicious": sum(sample["label"] == 1 for sample in samples),
    }
    return samples, split_details


def confusion_metrics(actual, predicted):
    if len(actual) != len(predicted):
        raise ValueError("Actual and predicted sample counts differ")

    tn = sum(
        truth == 0 and guess == 0
        for truth, guess in zip(actual, predicted)
    )
    fp = sum(
        truth == 0 and guess == 1
        for truth, guess in zip(actual, predicted)
    )
    fn = sum(
        truth == 1 and guess == 0
        for truth, guess in zip(actual, predicted)
    )
    tp = sum(
        truth == 1 and guess == 1
        for truth, guess in zip(actual, predicted)
    )
    total = tn + fp + fn + tp
    if total != len(actual):
        raise AssertionError("Confusion matrix does not total test sample count")

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )
    metrics = {
        "n": total,
        "benign": tn + fp,
        "malicious": tp + fn,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion_matrix_actual_rows_predicted_columns": [
            [tn, fp],
            [fn, tp],
        ],
    }

    library_matrix = sklearn_confusion_matrix(
        actual,
        predicted,
        labels=[0, 1],
    ).tolist()
    if library_matrix != metrics["confusion_matrix_actual_rows_predicted_columns"]:
        raise AssertionError("Independent confusion matrix verification failed")

    return metrics


def calculate_latency(latencies_ms):
    if not latencies_ms:
        return None
    ordered = sorted(latencies_ms)
    return {
        "n_requests": len(ordered),
        "mean_ms": statistics.fmean(ordered),
        "median_ms": statistics.median(ordered),
        "min_ms": ordered[0],
        "max_ms": ordered[-1],
        "p95_ms_linear_interpolation": float(np.percentile(ordered, 95)),
    }


def main():
    if PREDICTIONS_PATH.exists() or SUMMARY_PATH.exists():
        raise FileExistsError(
            "Refusing to overwrite an existing CSIC evaluation output"
        )

    samples, split_details = load_common_holdout()
    actual = [sample["label"] for sample in samples]

    # Keep runtime logging away from the project's persistent WAF log.
    waf.LOG_FILE = Path(os.devnull)
    client = waf.app.test_client()

    # Excluded synthetic warm-up; no CSIC sample is used for warm-up.
    original_ml_predict = waf.ml_predict
    original_transformer_predict = waf.transformer_predict
    original_collect_transformer_data = waf.collect_transformer_data
    original_evaluate_rules = waf.evaluate_rules
    original_collect_payload_only = waf.collect_payload_only
    active_sample = {}

    original_ml_predict("warmup=synthetic")
    original_transformer_predict("synthetic warmup request")
    with redirect_stdout(io.StringIO()):
        client.get("/warmup?probe=synthetic")
    if waf.device.type == "mps":
        torch.mps.synchronize()

    rule_scores = []
    svm_predictions = []
    svm_inference_performed = []
    selective_distilbert_predictions = []
    selective_distilbert_called = []
    hybrid_predictions = []
    statuses = []
    latencies_ms = []
    request_feature_matches = []
    invocation_summary = Counter()
    def observe_rule(payload, raw_payload):
        invocation_summary["rule_engine_calls"] += 1
        score, reasons = original_evaluate_rules(payload, raw_payload)
        active_sample["rule_score"] = score
        return score, reasons

    def observe_payload():
        payload = original_collect_payload_only()
        expected = active_sample.get("payload")
        if expected is not None and payload != expected:
            raise AssertionError("Live WAF SVM input differs from CSIC extractor")
        active_sample["payload_matches"] = expected is None or payload == expected
        return payload

    def observe_svm(payload):
        invocation_summary["svm_predict_function_calls"] += 1
        active_sample["svm_inference_performed"] = bool(payload.strip())
        if payload.strip():
            invocation_summary["svm_classifier_inferences"] += 1
        result = original_ml_predict(payload)
        active_sample["svm_prediction"] = int(result[0])
        return result

    def observe_transformer_input():
        text = original_collect_transformer_data()
        normalized = waf.normalize(text)
        expected = active_sample.get("text")
        if expected is not None and normalized != expected:
            raise AssertionError(
                "Live WAF DistilBERT input differs from CSIC extractor"
            )
        active_sample["transformer_input_matches"] = (
            expected is None or normalized == expected
        )
        return text

    def observe_transformer(payload):
        invocation_summary["selective_distilbert_calls"] += 1
        expected = active_sample.get("text")
        if expected is not None and payload != expected:
            raise AssertionError(
                "Live WAF selective DistilBERT input differs from CSIC extractor"
            )
        prediction = int(original_transformer_predict(payload))
        active_sample["selective_distilbert_prediction"] = prediction
        return prediction

    waf.evaluate_rules = observe_rule
    waf.collect_payload_only = observe_payload
    waf.ml_predict = observe_svm
    waf.collect_transformer_data = observe_transformer_input
    waf.transformer_predict = observe_transformer

    rows = []
    try:
        for sample in samples:
            active_sample.clear()
            active_sample.update(
                payload=sample["payload"],
                text=sample["text"],
            )
            request = build_request(sample["row"])
            start = time.perf_counter()
            with redirect_stdout(io.StringIO()):
                response = client.open(
                    request["target"],
                    method=request["method"],
                    data=request["body"],
                    headers=request["headers"],
                )
            elapsed_ms = (time.perf_counter() - start) * 1000

            if "rule_score" not in active_sample:
                raise AssertionError("Rule engine was not called for a request")
            if "svm_prediction" not in active_sample:
                raise AssertionError("SVM stage was not called for a request")
            if "transformer_input_matches" not in active_sample:
                raise AssertionError("DistilBERT input was not collected")

            blocked = response.status_code == 403
            rule_prediction = int(
                active_sample["rule_score"] >= waf.BLOCK_THRESHOLD
            )
            svm_prediction = active_sample["svm_prediction"]
            selective_called = (
                "selective_distilbert_prediction" in active_sample
            )

            rule_scores.append(active_sample["rule_score"])
            svm_predictions.append(svm_prediction)
            svm_inference_performed.append(
                active_sample["svm_inference_performed"]
            )
            selective_distilbert_called.append(selective_called)
            selective_distilbert_predictions.append(
                active_sample.get("selective_distilbert_prediction")
            )
            hybrid_predictions.append(int(blocked))
            statuses.append(response.status_code)
            latencies_ms.append(elapsed_ms)
            request_feature_matches.append(
                active_sample["payload_matches"]
                and active_sample["transformer_input_matches"]
            )
            rows.append({
                "source_csv_row": sample["source_row"],
                "actual_label": sample["label"],
                "rule_score": active_sample["rule_score"],
                "rule_prediction": rule_prediction,
                "svm_inference_performed": int(
                    active_sample["svm_inference_performed"]
                ),
                "svm_prediction": svm_prediction,
                "selective_distilbert_invoked": int(selective_called),
                "selective_distilbert_prediction": (
                    active_sample.get("selective_distilbert_prediction", "")
                ),
                "final_http_status": response.status_code,
                "hybrid_prediction": int(blocked),
                "request_latency_ms": elapsed_ms,
                "feature_extraction_matched_training": int(
                    request_feature_matches[-1]
                ),
            })
    finally:
        waf.evaluate_rules = original_evaluate_rules
        waf.collect_payload_only = original_collect_payload_only
        waf.ml_predict = original_ml_predict
        waf.collect_transformer_data = original_collect_transformer_data
        waf.transformer_predict = original_transformer_predict

    if invocation_summary["rule_engine_calls"] != len(samples):
        raise AssertionError("Rule invocation count differs from test size")
    if invocation_summary["svm_predict_function_calls"] != len(samples):
        raise AssertionError("SVM function invocation count differs from test size")
    if sum(selective_distilbert_called) != invocation_summary[
        "selective_distilbert_calls"
    ]:
        raise AssertionError("Selective DistilBERT invocation count mismatch")
    if not all(request_feature_matches):
        raise AssertionError("Feature extraction did not match for all requests")

    # Standalone DistilBERT component predictions are separate from the
    # selective calls made by the integrated WAF and are excluded from latency.
    distilbert_predictions = []
    for sample, selective_called, selective_prediction in zip(
        samples,
        selective_distilbert_called,
        selective_distilbert_predictions,
    ):
        if selective_called:
            distilbert_predictions.append(selective_prediction)
        else:
            distilbert_predictions.append(
                int(original_transformer_predict(sample["text"]))
            )

    rule_predictions = [
        int(score >= waf.BLOCK_THRESHOLD)
        for score in rule_scores
    ]

    component_results = {
        "rule_engine": confusion_metrics(actual, rule_predictions),
        "linear_svm": confusion_metrics(actual, svm_predictions),
        "distilbert_standalone": confusion_metrics(
            actual,
            distilbert_predictions,
        ),
        "complete_hybrid_final_http_403_decision": confusion_metrics(
            actual,
            hybrid_predictions,
        ),
    }

    invoked_indices = [
        index
        for index, called in enumerate(selective_distilbert_called)
        if called
    ]
    selective_outcomes = Counter()
    selective_predictions = Counter()
    for index in invoked_indices:
        selective_predictions[str(
            selective_distilbert_predictions[index]
        )] += 1
        selective_outcomes[
            "blocked" if hybrid_predictions[index] else "not_blocked"
        ] += 1

    if len(statuses) != len(samples):
        raise AssertionError("Missing final HTTP outcome for test requests")

    latency = calculate_latency(latencies_ms)
    summary = {
        "evaluation": {
            "dataset": "CSIC 2010",
            "source": str(DATASET_PATH.relative_to(PROJECT_ROOT)),
            "positive_class": "malicious",
            "test_set_construction": (
                "Intersection of the saved SVM test payload groups and "
                "DistilBERT test request-text groups; additionally excludes "
                "payloads present in DistilBERT train or validation rows."
            ),
            "seed": SEED,
            "request_decision": (
                "HTTP 403 means blocked/malicious; any other status means "
                "not blocked/benign for the WAF decision metric."
            ),
            "zero_denominator_convention": "Metric set to 0.0",
        },
        "split_and_leakage_checks": split_details,
        "component_results": component_results,
        "selective_distilbert": {
            "rule_engine_requests": invocation_summary["rule_engine_calls"],
            "svm_predict_function_calls": invocation_summary[
                "svm_predict_function_calls"
            ],
            "svm_classifier_inferences_nonempty_input": invocation_summary[
                "svm_classifier_inferences"
            ],
            "selective_distilbert_invocations": len(invoked_indices),
            "selective_distilbert_invocation_percent": (
                100 * len(invoked_indices) / len(samples)
            ),
            "standalone_distilbert_component_predictions": len(samples),
            "selective_distilbert_prediction_counts": dict(
                selective_predictions
            ),
            "hybrid_final_outcomes_for_selective_calls": dict(
                selective_outcomes
            ),
        },
        "latency": {
            "method": (
                "time.perf_counter around Flask test_client.open for each "
                "request; includes in-process WAF pipeline and response, "
                "excludes model loading and explicit synthetic warm-up."
            ),
            "device": str(waf.device),
            **latency,
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "scikit_learn": sklearn.__version__,
            "device": str(waf.device),
        },
        "validation": {
            "all_predictions_generated_by_actual_waf_pipeline": True,
            "hybrid_prediction_source": "Flask response status == 403",
            "component_standalone_distilbert_is_separate_from_hybrid": True,
            "feature_extraction_matches_training_helpers_for_every_request": (
                all(request_feature_matches)
            ),
            "confusion_matrix_totals_match_sample_count": all(
                result["n"] == len(samples)
                for result in component_results.values()
            ),
            "persistent_waf_log_modified": False,
            "existing_code_or_model_artifacts_modified": False,
            "retrained_models": False,
        },
    }

    with PREDICTIONS_PATH.open("x", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    with SUMMARY_PATH.open("x", encoding="utf-8") as output:
        json.dump(summary, output, indent=2)
        output.write("\n")

    print(json.dumps(summary, indent=2))
    print(f"\nPredictions saved to: {PREDICTIONS_PATH}")
    print(f"Summary saved to: {SUMMARY_PATH}")


if __name__ == "__main__":
    main()
