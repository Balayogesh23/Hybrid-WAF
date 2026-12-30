import argparse
import contextlib
import csv
import hashlib
import io
import json
import math
import platform
import statistics
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
import sklearn
import torch
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from transformers import AutoModelForSequenceClassification, AutoTokenizer
import transformers


ROOT = Path(__file__).resolve().parents[1]
SUPPLEMENT_DIR = ROOT / "data" / "supplemental" / "query_false_positive_v2"
CSIC_PATH = ROOT / "data" / "csic_database.csv"
HISTORICAL_ROOT = ROOT / "evaluation_report" / "hybrid_complete_csic"
CANDIDATE_ROOT = ROOT / "transformer" / "candidate_models" / "query_supplement_v2"
DEFAULT_OUTPUT_DIR = ROOT / "evaluation_report" / "query_supplement_v2"


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def request_path(raw_url):
    value = raw_url.strip()
    request_parts = value.rsplit(maxsplit=1)
    if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
        value = request_parts[0]
    parsed = urlsplit(value)
    path = parsed.path or "/"
    return f"{path}?{parsed.query}" if parsed.query else path


def load_supplement_test():
    rows = read_csv(SUPPLEMENT_DIR / "locked_test.csv")
    if len(rows) != 240 or sum(
        int(row["classification"]) == 0 for row in rows
    ) != 120 or sum(int(row["classification"]) == 1 for row in rows) != 120:
        raise ValueError("The supplemental locked test has unexpected composition")
    return [
        {
            "request_id": row["request_id"],
            "scenario_group": row["scenario_group"],
            "path": request_path(row["URL"]),
            "method": row["Method"].upper(),
            "content": row.get("content", ""),
            "headers": json.loads(row.get("headers_json") or "{}"),
            "label": int(row["classification"]),
            "targeted_regression_case": (
                row.get("targeted_regression_case", "").lower() == "true"
            ),
        }
        for row in rows
    ]


def load_csic_holdout():
    original_rows = read_csv(CSIC_PATH)
    by_csv_row = {
        row_number: row
        for row_number, row in enumerate(original_rows, start=2)
    }

    original_predictions = read_csv(
        HISTORICAL_ROOT / "csic_common_holdout_predictions.csv"
    )
    threshold5_predictions = read_csv(
        HISTORICAL_ROOT
        / "threshold_5_test"
        / "csic_common_holdout_predictions_threshold_5.csv"
    )

    original_ids = {
        int(row["source_csv_row"]): int(row["actual_label"])
        for row in original_predictions
    }
    threshold5_ids = {
        int(row["source_csv_row"]): int(row["actual_label"])
        for row in threshold5_predictions
    }
    if original_ids != threshold5_ids:
        raise ValueError(
            "The historical threshold-8 and threshold-5 CSIC holdouts differ"
        )
    if len(original_ids) != 1088 or sum(
        label == 0 for label in original_ids.values()
    ) != 436 or sum(label == 1 for label in original_ids.values()) != 652:
        raise ValueError("The saved common CSIC holdout has unexpected composition")

    rows = []
    for source_row, label in sorted(original_ids.items()):
        if source_row not in by_csv_row:
            raise ValueError(f"Unknown CSIC source row in holdout: {source_row}")
        source = by_csv_row[source_row]
        if int(source["classification"]) != label:
            raise ValueError(
                f"CSIC source label does not match holdout row {source_row}"
            )
        headers = {}
        for field in (
            "User-Agent", "Pragma", "Cache-Control", "Accept",
            "Accept-encoding", "Accept-charset", "language", "host",
            "cookie", "content-type", "connection",
        ):
            value = (source.get(field) or "").strip()
            if value:
                headers[field] = value
        rows.append({
            "request_id": f"CSIC-row-{source_row}",
            "scenario_group": f"CSIC-row-{source_row}",
            "path": request_path(source["URL"]),
            "method": source["Method"].strip().upper(),
            "content": source.get("content", ""),
            "headers": headers,
            "label": label,
            "targeted_regression_case": False,
        })
    return rows


def load_known_cases():
    return [
        {
            "request_id": "known-products-id",
            "scenario_group": "known-user-example",
            "path": "/products?id=10",
            "method": "GET",
            "content": "",
            "headers": {},
            "label": 0,
            "targeted_regression_case": True,
        },
        {
            "request_id": "known-search-query",
            "scenario_group": "known-user-example",
            "path": "/search?q=mobile",
            "method": "GET",
            "content": "",
            "headers": {},
            "label": 0,
            "targeted_regression_case": True,
        },
        {
            "request_id": "known-profile-name",
            "scenario_group": "known-user-example",
            "path": "/profile?name=John",
            "method": "GET",
            "content": "",
            "headers": {},
            "label": 0,
            "targeted_regression_case": True,
        },
        {
            "request_id": "known-products-category",
            "scenario_group": "known-user-example",
            "path": "/products?category=electronics",
            "method": "GET",
            "content": "",
            "headers": {},
            "label": 0,
            "targeted_regression_case": True,
        },
    ]


def metrics(labels, predictions):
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
        "precision": precision_score(labels, predictions, zero_division=0),
        "recall": recall_score(labels, predictions, zero_division=0),
        "f1": f1_score(labels, predictions, zero_division=0),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "confusion_matrix": matrix.tolist(),
    }


def synchronize(device):
    if device.type == "mps":
        torch.mps.synchronize()
    elif device.type == "cuda":
        torch.cuda.synchronize(device)


def load_candidates(device):
    svm_dir = CANDIDATE_ROOT / "svm"
    bert_dir = CANDIDATE_ROOT / "distilbert"
    return {
        "model": joblib.load(svm_dir / "payload_model.pkl"),
        "vectorizer": joblib.load(svm_dir / "payload_vectorizer.pkl"),
        "tokenizer": AutoTokenizer.from_pretrained(
            str(bert_dir),
            local_files_only=True,
        ),
        "transformer_model": AutoModelForSequenceClassification.from_pretrained(
            str(bert_dir),
            local_files_only=True,
        ).to(device).eval(),
        "device": device,
    }


def activate_models(waf, models):
    for key, value in models.items():
        setattr(waf, key, value)


def active_models(waf):
    return {
        "model": waf.model,
        "vectorizer": waf.vectorizer,
        "tokenizer": waf.tokenizer,
        "transformer_model": waf.transformer_model,
        "device": waf.device,
    }


def warm_models(waf):
    train_rows = read_csv(SUPPLEMENT_DIR / "train.csv")
    with waf.app.test_request_context(
        request_path(train_rows[0]["URL"]),
        method=train_rows[0]["Method"],
    ):
        waf.ml_predict(waf.collect_payload_only())
        waf.transformer_predict(
            waf.normalize(waf.collect_transformer_data())
        )
    synchronize(waf.device)


def component_predictions(waf, row):
    with waf.app.test_request_context(
        row["path"],
        method=row["method"],
        data=row["content"] or None,
        headers=row["headers"],
    ):
        svm_payload = waf.collect_payload_only()
        svm_prediction, _, _ = waf.ml_predict(svm_payload)
        bert_payload = waf.normalize(waf.collect_transformer_data())
        bert_prediction = waf.transformer_predict(bert_payload)
    return svm_prediction, bert_prediction


def evaluate_suite(waf, rows, suite_name, client, console):
    labels = [row["label"] for row in rows]
    svm_predictions = []
    bert_predictions = []

    with contextlib.redirect_stdout(console):
        for row in rows:
            svm_prediction, bert_prediction = component_predictions(waf, row)
            svm_predictions.append(svm_prediction)
            bert_predictions.append(bert_prediction)

    original_transformer_predict = waf.transformer_predict
    invocation_count = 0

    def tracked_transformer_predict(payload):
        nonlocal invocation_count
        invocation_count += 1
        return original_transformer_predict(payload)

    waf.transformer_predict = tracked_transformer_predict
    hybrid_predictions = []
    latency_ms = []
    details = []
    try:
        with contextlib.redirect_stdout(console):
            for index, row in enumerate(rows):
                invocation_count = 0
                synchronize(waf.device)
                started = time.perf_counter()
                response = client.open(
                    row["path"],
                    method=row["method"],
                    data=row["content"] or None,
                    headers=row["headers"],
                )
                synchronize(waf.device)
                elapsed_ms = (time.perf_counter() - started) * 1000
                hybrid_prediction = int(response.status_code == 403)
                hybrid_predictions.append(hybrid_prediction)
                latency_ms.append(elapsed_ms)
                details.append({
                    "request_id": row["request_id"],
                    "scenario_group": row["scenario_group"],
                    "actual_label": row["label"],
                    "svm_prediction": svm_predictions[index],
                    "distilbert_prediction": bert_predictions[index],
                    "selective_distilbert_invoked": invocation_count > 0,
                    "hybrid_prediction": hybrid_prediction,
                    "final_http_status": response.status_code,
                    "request_latency_ms": elapsed_ms,
                    "targeted_regression_case": row["targeted_regression_case"],
                })
    finally:
        waf.transformer_predict = original_transformer_predict

    sorted_latency = sorted(latency_ms)
    percentile_index = max(0, math.ceil(0.95 * len(sorted_latency)) - 1)
    return {
        "name": suite_name,
        "sample_count": len(rows),
        "svm": metrics(labels, svm_predictions),
        "distilbert_standalone": metrics(labels, bert_predictions),
        "complete_hybrid": metrics(labels, hybrid_predictions),
        "selective_distilbert": {
            "invoked_requests": sum(
                item["selective_distilbert_invoked"] for item in details
            ),
            "invocation_rate": (
                sum(item["selective_distilbert_invoked"] for item in details)
                / len(details)
                if details else 0.0
            ),
            "hybrid_blocked_after_invocation": sum(
                item["selective_distilbert_invoked"]
                and item["hybrid_prediction"] == 1
                for item in details
            ),
            "hybrid_allowed_after_invocation": sum(
                item["selective_distilbert_invoked"]
                and item["hybrid_prediction"] == 0
                for item in details
            ),
        },
        "targeted_benign_regression_cases": {
            "samples": sum(row["targeted_regression_case"] for row in rows),
            "blocked": sum(
                item["targeted_regression_case"]
                and item["hybrid_prediction"] == 1
                for item in details
            ),
            "allowed": sum(
                item["targeted_regression_case"]
                and item["hybrid_prediction"] == 0
                for item in details
            ),
        },
        "end_to_end_latency_ms": {
            "requests_measured": len(latency_ms),
            "mean": statistics.mean(latency_ms) if latency_ms else 0.0,
            "median": statistics.median(latency_ms) if latency_ms else 0.0,
            "minimum": min(latency_ms) if latency_ms else 0.0,
            "maximum": max(latency_ms) if latency_ms else 0.0,
            "p95": sorted_latency[percentile_index] if sorted_latency else 0.0,
            "method": (
                "Local Flask test-client wall-clock duration for the full middleware "
                "and route response; model loading excluded; device synchronized."
            ),
        },
        "predictions": details,
    }


def replay_known_cases(waf, rows, client, console):
    results = []
    original_transformer_predict = waf.transformer_predict
    try:
        for row in rows:
            svm_prediction, bert_prediction = component_predictions(waf, row)
            invocation_count = 0

            def tracked_transformer_predict(payload):
                nonlocal invocation_count
                invocation_count += 1
                return original_transformer_predict(payload)

            waf.transformer_predict = tracked_transformer_predict
            try:
                with contextlib.redirect_stdout(console):
                    response = client.open(
                        row["path"],
                        method=row["method"],
                        data=row["content"] or None,
                        headers=row["headers"],
                    )
            finally:
                waf.transformer_predict = original_transformer_predict

            results.append({
                "request_id": row["request_id"],
                "request_path": row["path"],
                "actual_label": 0,
                "svm_prediction": svm_prediction,
                "distilbert_prediction": bert_prediction,
                "selective_distilbert_invoked": invocation_count > 0,
                "hybrid_prediction": int(response.status_code == 403),
                "final_http_status": response.status_code,
            })
    finally:
        waf.transformer_predict = original_transformer_predict
    return results


def write_predictions(path, rows):
    fields = [
        "request_id",
        "scenario_group",
        "actual_label",
        "svm_prediction",
        "distilbert_prediction",
        "selective_distilbert_invoked",
        "hybrid_prediction",
        "final_http_status",
        "request_latency_ms",
        "targeted_regression_case",
    ]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def render_report(summary):
    partition_counts = summary["supplement_manifest"]["counts"]
    training_reports = summary["candidate_training_reports"]
    lines = [
        "# Supplemental Query-Traffic Candidate Evaluation",
        "",
        "## Method",
        "",
        "The candidate Linear SVM and DistilBERT were evaluated without modifying `waf.py`, "
        "the active threshold, or decision fusion. Candidate artifacts were loaded in memory "
        "into the existing WAF middleware. The final hybrid label is derived from the actual "
        "HTTP 403 block response; other route responses are counted as not blocked.",
        "",
        "The synthetic supplemental set is a 50/50 paired challenge set with template-family "
        "grouped train/validation/test partitions. Its locked test was not used for training or "
        "selection. Four benign held-out analogues cover the target routes and parameter "
        "families. The exact `/products?category=electronics` input was excluded because it "
        "occurs in prior CSV datasets. The existing 1,088-row CSIC common holdout is reported "
        "separately.",
        "",
        "## Supplemental Partition Counts",
        "",
        "| Partition | Requests | Benign | Malicious | Scenario groups |",
        "|---|---:|---:|---:|---:|",
    ]
    for split_name in ("train", "validation", "locked_test"):
        counts = partition_counts[split_name]
        lines.append(
            f"| {split_name} | {counts['requests']} | {counts['benign']} | "
            f"{counts['malicious']} | {counts['scenario_groups']} |"
        )
    lines.extend([
        "",
        "### Candidate Validation Results",
        "",
        "| Model | N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for model_name in ("svm", "distilbert"):
        result = training_reports[model_name]["validation_metrics"]
        lines.append(
            f"| {model_name} | {result['samples']} | {result['tp']} | "
            f"{result['tn']} | {result['fp']} | {result['fn']} | "
            f"{100 * result['accuracy']:.2f} | {100 * result['precision']:.2f} | "
            f"{100 * result['recall']:.2f} | {100 * result['f1']:.2f} | "
            f"{100 * result['false_positive_rate']:.2f} |"
        )
    lines.extend([
        "",
        "The SVM uses fixed existing hyperparameters. DistilBERT checkpoint selection uses "
        "validation F1 as in the existing training pipeline; the locked test is not used for "
        "selection.",
        "",
        "## Results",
        "",
        "| Dataset | Component | N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for system in summary["systems"]:
        for suite in system["suites"]:
            for component in ("svm", "distilbert_standalone", "complete_hybrid"):
                result = suite[component]
                lines.append(
                    f"| {system['name']} / {suite['name']} | {component} | "
                    f"{result['samples']} | {result['tp']} | {result['tn']} | "
                    f"{result['fp']} | {result['fn']} | "
                    f"{100 * result['accuracy']:.2f} | "
                    f"{100 * result['precision']:.2f} | "
                    f"{100 * result['recall']:.2f} | "
                    f"{100 * result['f1']:.2f} | "
                    f"{100 * result['false_positive_rate']:.2f} |"
                )
    lines.extend(["", "## Confusion Matrices", ""])
    for system in summary["systems"]:
        for suite in system["suites"]:
            lines.extend([f"### {system['name']} — {suite['name']}", ""])
            for component in ("svm", "distilbert_standalone", "complete_hybrid"):
                matrix = suite[component]["confusion_matrix"]
                lines.extend([
                    f"- **{component}** `[ [TN, FP], [FN, TP] ]`: "
                    f"`[[{matrix[0][0]}, {matrix[0][1]}], "
                    f"[{matrix[1][0]}, {matrix[1][1]}]]`"
                ])
            latency = suite["end_to_end_latency_ms"]
            invocation = suite["selective_distilbert"]
            targeted = suite["targeted_benign_regression_cases"]
            lines.extend([
                "",
                f"Selective DistilBERT was invoked for {invocation['invoked_requests']} of "
                f"{suite['sample_count']} requests ({100 * invocation['invocation_rate']:.2f}%).",
                f"Hybrid end-to-end latency: mean {latency['mean']:.2f} ms, median "
                f"{latency['median']:.2f} ms, min {latency['minimum']:.2f} ms, max "
                f"{latency['maximum']:.2f} ms, p95 {latency['p95']:.2f} ms "
                f"({latency['requests_measured']} requests).",
                f"Known benign regression cases: "
                f"{targeted['allowed']} not WAF-blocked, "
                f"{targeted['blocked']} WAF-blocked "
                f"({targeted['samples']} total).",
                "",
            ])
    lines.extend([
        "## Known-Request Diagnostic Replay (Excluded from Metrics)",
        "",
        "These four previously observed benign requests are replayed as a targeted diagnostic "
        "only. They are not part of the supplemental or CSIC test metrics; the category request "
        "also overlaps prior historical CSV data.",
        "",
        "| Request | Active baseline WAF-blocked? | Candidate WAF-blocked? | Candidate HTTP status |",
        "|---|---:|---:|---:|",
    ])
    baseline_cases = summary["systems"][0]["known_case_replay"]
    candidate_cases = summary["systems"][1]["known_case_replay"]
    for baseline, candidate in zip(baseline_cases, candidate_cases):
        lines.append(
            f"| `{baseline['request_path']}` | "
            f"{'Yes' if baseline['hybrid_prediction'] else 'No'} | "
            f"{'Yes' if candidate['hybrid_prediction'] else 'No'} | "
            f"{candidate['final_http_status']} |"
        )
    lines.extend([
        "",
        "A request is counted as WAF-blocked only when the middleware returns HTTP 403. "
        "A non-403 response is not necessarily a successful application response; in this "
        "diagnostic replay, non-blocked requests returned HTTP 404 because no matching Flask "
        "route was available.",
        "## Environment and Limitations",
        "",
        f"- Platform: {summary['environment']['platform']}",
        f"- Python: {summary['environment']['python']}",
        f"- PyTorch: {summary['environment']['torch']}",
        f"- scikit-learn: {summary['environment']['scikit_learn']}",
        f"- Transformers: {summary['environment']['transformers']}",
        f"- Device: {summary['environment']['device']}",
        "- Supplemental examples are curated synthetic requests; results do not establish "
        "production traffic prevalence.",
        "- The test is a locked, template-family held-out evaluation of the candidate run. "
        "No threshold or fusion tuning was performed.",
        "- The superseded v1 supplemental candidate was excluded because an exact input "
        "overlap with prior evaluation data was found; all candidate results here use v2.",
        "- Latencies are single-run local Flask test-client measurements with device "
        "synchronization and model loading excluded; they are descriptive, not production "
        "network latency estimates.",
        "- Historical reports and active model artifacts were not overwritten.",
        "",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    arguments = parser.parse_args()
    output_dir = arguments.output_dir.resolve()
    if output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite evaluation results at {output_dir}"
        )
    output_dir.mkdir(parents=True)

    sys.path.insert(0, str(ROOT))
    import waf

    device = waf.device
    if waf.BLOCK_THRESHOLD != 5 or waf.ML_SCORE != 5:
        raise RuntimeError(
            "The evaluation requires the approved BLOCK_THRESHOLD=5 and ML_SCORE=5"
        )
    baselines = active_models(waf)
    candidates = load_candidates(device)

    suite_rows = [
        ("Supplemental locked test", load_supplement_test()),
        ("Existing CSIC common holdout", load_csic_holdout()),
    ]
    known_cases = load_known_cases()
    systems = []
    for system_name, models in (
        ("Active baseline", baselines),
        ("Supplement candidate", candidates),
    ):
        activate_models(waf, models)
        with contextlib.redirect_stdout(io.StringIO()):
            warm_models(waf)
        waf.LOG_FILE = output_dir / (
            "active_baseline_waf_logs.jsonl"
            if system_name == "Active baseline"
            else "candidate_waf_logs.jsonl"
        )
        client = waf.app.test_client()
        suites = []
        with (output_dir / "waf_console.txt").open(
            "a",
            encoding="utf-8",
        ) as console:
            for suite_name, rows in suite_rows:
                suites.append(
                    evaluate_suite(waf, rows, suite_name, client, console)
                )
            known_case_replay = replay_known_cases(
                waf,
                known_cases,
                client,
                console,
            )
        systems.append({
            "name": system_name,
            "suites": suites,
            "known_case_replay": known_case_replay,
        })

    summary = {
        "candidate_dir": str(CANDIDATE_ROOT),
        "supplement_dir": str(SUPPLEMENT_DIR),
        "threshold": waf.BLOCK_THRESHOLD,
        "ml_score": waf.ML_SCORE,
        "confusion_matrix_order": "[[TN, FP], [FN, TP]]",
        "positive_class": "malicious (1)",
        "threshold_or_fusion_changed": False,
        "waf_source_modified": False,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "torch": torch.__version__,
            "scikit_learn": sklearn.__version__,
            "transformers": transformers.__version__,
            "device": str(device),
        },
        "dataset_sha256": {
            f"{split}.csv": sha256_file(SUPPLEMENT_DIR / f"{split}.csv")
            for split in ("train", "validation", "locked_test")
        },
        "supplement_manifest": json.loads(
            (SUPPLEMENT_DIR / "dataset_manifest.json").read_text(
                encoding="utf-8"
            )
        ),
        "candidate_training_reports": {
            "svm": json.loads(
                (CANDIDATE_ROOT / "svm" / "candidate_training_report.json").read_text(
                    encoding="utf-8"
                )
            ),
            "distilbert": json.loads(
                (CANDIDATE_ROOT / "distilbert" / "candidate_training_report.json").read_text(
                    encoding="utf-8"
                )
            ),
        },
        "systems": systems,
    }
    for system in systems:
        system_prefix = (
            "active_baseline"
            if system["name"] == "Active baseline"
            else "supplement_candidate"
        )
        for suite in system["suites"]:
            safe_name = (
                "supplemental"
                if suite["name"] == "Supplemental locked test"
                else "csic_common_holdout"
            )
            write_predictions(
                output_dir / f"{system_prefix}_{safe_name}_predictions.csv",
                suite.pop("predictions"),
            )
        with (output_dir / f"{system_prefix}_known_cases.csv").open(
            "w",
            encoding="utf-8",
            newline="",
        ) as stream:
            fields = [
                "request_id",
                "request_path",
                "actual_label",
                "svm_prediction",
                "distilbert_prediction",
                "selective_distilbert_invoked",
                "hybrid_prediction",
                "final_http_status",
            ]
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(system["known_case_replay"])
    (output_dir / "evaluation_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )
    (output_dir / "candidate_evaluation_report.md").write_text(
        render_report(summary) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "output_dir": str(output_dir),
        "threshold": summary["threshold"],
        "systems": [
            {
                "name": system["name"],
                "suites": [
                    {
                        "name": suite["name"],
                        "hybrid": suite["complete_hybrid"],
                        "latency": suite["end_to_end_latency_ms"],
                        "selective_distilbert": suite["selective_distilbert"],
                    }
                    for suite in system["suites"]
                ],
            }
            for system in systems
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
