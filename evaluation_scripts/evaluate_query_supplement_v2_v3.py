import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import joblib
import torch
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from transformers import AutoModelForSequenceClassification, AutoTokenizer


ROOT = Path(__file__).resolve().parents[1]
CSIC_PATH = ROOT / "data" / "csic_database.csv"
HISTORICAL_ROOT = ROOT / "evaluation_report" / "hybrid_complete_csic"
V2_DIR = ROOT / "data" / "supplemental" / "query_false_positive_v2"
V3_DIR = ROOT / "data" / "supplemental" / "query_false_positive_v3"
DEFAULT_CANDIDATE_ROOT = (
    ROOT / "transformer" / "candidate_models"
    / "query_supplement_v2_v3"
)
DEFAULT_OUTPUT_DIR = (
    ROOT / "evaluation_report" / "query_supplement_v2_v3"
)

sys.path.insert(0, str(ROOT))
import waf
from rule_engine import evaluate_rules


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024)):
            digest.update(chunk)
    return digest.hexdigest()


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def request_path(raw_url):
    value = str(raw_url).strip()
    parts = value.rsplit(maxsplit=1)
    if len(parts) == 2 and parts[1].startswith("HTTP/"):
        value = parts[0]
    parsed = urlsplit(value)
    path = parsed.path or "/"
    return f"{path}?{parsed.query}" if parsed.query else path


def load_supplement(directory):
    result = {}
    for split_name in ("train", "validation", "locked_test"):
        rows = read_csv(directory / f"{split_name}.csv")
        result[split_name] = [
            {
                "request_id": row["request_id"],
                "scenario_group": row["scenario_group"],
                "path": request_path(row["URL"]),
                "method": row["Method"].strip().upper(),
                "content": row.get("content", ""),
                "headers": json.loads(row.get("headers_json") or "{}"),
                "label": int(row["classification"]),
                "targeted_regression_case": (
                    row.get("targeted_regression_case", "").lower() == "true"
                ),
            }
            for row in rows
        ]
    return result


def supplement_representation_sets(directory):
    svm_set = set()
    bert_set = set()

    if directory == CSIC_PATH:
        with CSIC_PATH.open(
            encoding="utf-8-sig", newline=""
        ) as stream:
            rows = []
            for row in csv.DictReader(stream):
                raw_url = (row.get("URL") or "").strip()
                request_parts = raw_url.rsplit(maxsplit=1)
                if (
                    len(request_parts) == 2
                    and request_parts[1].startswith("HTTP/")
                ):
                    raw_url = request_parts[0]
                parsed = urlsplit(raw_url)
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                rows.append({
                    "URL": path,
                    "Method": row.get("Method", "GET"),
                    "content": row.get("content", ""),
                    "headers_json": "{}",
                })
    else:
        rows = []
        for split_name in (
            "train",
            "validation",
            "locked_test",
        ):
            rows.extend(
                read_csv(directory / f"{split_name}.csv")
            )

    for row in rows:
        headers = json.loads(row.get("headers_json") or "{}")
        with waf.app.test_request_context(
            path=request_path(row["URL"]),
            method=row["Method"].strip().upper(),
            data=row.get("content") or None,
            headers=headers,
        ):
            svm_set.add(waf.collect_payload_only())
            bert_set.add(
                waf.normalize(
                    waf.collect_transformer_data()
                )
            )
    return svm_set, bert_set


SUPPLEMENT_FIELDS = [
    "request_id",
    "scenario_group",
    "template_group",
    "request_shape",
    "source",
    "targeted_regression_case",
    "label_rationale",
    "Method",
    "URL",
    "content",
    "classification",
    "headers_json",
]


def verify_actual_partitions(directory, expected_counts):
    result = {}
    for split_name, (expected_total, expected_benign, expected_malicious) in expected_counts.items():
        path = directory / f"{split_name}.csv"
        if not path.is_file():
            raise ValueError(f"Missing partition file: {path}")

        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != SUPPLEMENT_FIELDS:
                raise ValueError(
                    f"{path} schema mismatch: "
                    f"expected {SUPPLEMENT_FIELDS}, got {reader.fieldnames}"
                )
            rows = list(reader)

        benign = sum(int(row["classification"]) == 0 for row in rows)
        malicious = sum(int(row["classification"]) == 1 for row in rows)
        scenario_groups = len({
            row["scenario_group"] for row in rows
        })
        expected_scenarios = (
            expected_benign
        )
        if len(rows) != expected_total:
            raise ValueError(
                f"{path}: {len(rows)} rows, expected {expected_total}"
            )
        if (benign, malicious) != (expected_benign, expected_malicious):
            raise ValueError(
                f"{path}: benign/malicious={(benign, malicious)}, "
                f"expected={(expected_benign, expected_malicious)}"
            )
        if scenario_groups != expected_scenarios:
            raise ValueError(
                f"{path}: {scenario_groups} scenario groups, "
                f"expected {expected_scenarios}"
            )

        result[split_name] = {
            "requests": len(rows),
            "benign": benign,
            "malicious": malicious,
            "scenario_groups": scenario_groups,
        }
    return result


def runtime_svm_bert_for_row(row):
    url = str(row["URL"]).strip()
    parsed = urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    method = str(row["Method"]).strip().upper()
    body = str(row.get("content") or "")
    headers = json.loads(row.get("headers_json") or "{}")
    kwargs = {
        "path": path,
        "method": method,
        "headers": headers,
    }
    if body:
        kwargs["data"] = body
        kwargs["content_type"] = headers.get("Content-Type")
    with waf.app.test_request_context(**kwargs):
        svm = waf.collect_payload_only()
        bert = waf.normalize(waf.collect_transformer_data())
    return svm, bert


def verify_v3_exact_cases():
    expected = {
        "hello_world_standalone": (
            "hello world",
            "hello world /test post",
        ),
        "hello_world_message": (
            "text=hello world&source=web",
            "text=hello world&source=web /message post",
        ),
        "login_credentials": (
            "username=john&password=secret",
            "username=john&password=secret /login post",
        ),
        "mobile_standalone": (
            "mobile",
            "mobile /test post",
        ),
        "mobile_search": (
            "q=mobile",
            "q=mobile /search get",
        ),
        "john_standalone": (
            "john",
            "john /test post",
        ),
        "john_profile": (
            "name=john",
            "name=john /profile get",
        ),
    }

    partition_rows = {}
    for split_name in ("train", "validation", "locked_test"):
        path = V3_DIR / f"{split_name}.csv"
        with path.open(encoding="utf-8-sig", newline="") as stream:
            partition_rows[split_name] = list(csv.DictReader(stream))

    result = {}
    for name, (expected_svm, expected_bert) in expected.items():
        found = {
            split_name: [
                row
                for row in rows
                if row["scenario_group"].endswith(name)
                or (
                    row["targeted_regression_case"].lower() == "true"
                    and runtime_svm_bert_for_row(row)[0] == expected_svm
                    and runtime_svm_bert_for_row(row)[1] == expected_bert
                )
            ]
            for split_name, rows in partition_rows.items()
        }

        locked_benign = [
            row for row in found["locked_test"]
            if int(row["classification"]) == 0
        ]
        train_matches = found["train"]
        validation_matches = found["validation"]

        locked_matches = []
        for row in locked_benign:
            svm, bert = runtime_svm_bert_for_row(row)
            if svm == expected_svm and bert == expected_bert:
                locked_matches.append(row)

        if len(locked_matches) != 1:
            raise ValueError(
                f"{name}: expected one exact locked benign row, "
                f"found {len(locked_matches)}"
            )
        if train_matches or validation_matches:
            raise ValueError(
                f"{name}: exact representation found outside locked_test"
            )

        result[name] = {
            "svm": expected_svm,
            "svm_sha256": hashlib.sha256(
                expected_svm.encode("utf-8")
            ).hexdigest(),
            "distilbert": expected_bert,
            "distilbert_sha256": hashlib.sha256(
                expected_bert.encode("utf-8")
            ).hexdigest(),
            "partition": "locked_test",
            "request_id": locked_matches[0]["request_id"],
        }
    return result


def recompute_historical_overlap():
    four_files = (
        ROOT / "transformer" / "data" / "runtime_dataset_augmented.csv",
        ROOT / "transformer" / "data" / "runtime_dataset_structured.csv",
        ROOT / "transformer" / "data" / "runtime_dataset.csv",
        ROOT / "transformer" / "data" / "waf_dataset.csv",
    )
    historical_svm = set()
    historical_bert = set()
    checked_files = []

    for path in four_files:
        if not path.is_file():
            raise ValueError(f"Missing historical CSV: {path}")
        checked_files.append(str(path.relative_to(ROOT)))
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            for row in reader:
                for field in ("payload", "text", "ml_payload", "actual_payload"):
                    value = str(row.get(field) or "").strip()
                    if value:
                        historical_svm.add(waf.normalize(value))
                        historical_bert.add(waf.normalize(value))

                raw_url = str(
                    row.get("URL")
                    or row.get("url")
                    or row.get("path")
                    or ""
                ).strip()
                if raw_url:
                    parsed = urlsplit(raw_url)
                    path_value = parsed.path or raw_url.split("?", 1)[0]
                    if parsed.query:
                        path_value = f"{path_value}?{parsed.query}"
                    method = str(
                        row.get("Method")
                        or row.get("method")
                        or "GET"
                    ).strip().upper()
                    body = str(
                        row.get("content")
                        or row.get("body")
                        or ""
                    )
                    with waf.app.test_request_context(
                        path=request_path(path_value),
                        method=method,
                        data=body or None,
                    ):
                        historical_svm.add(waf.collect_payload_only())
                        historical_bert.add(
                            waf.normalize(
                                waf.collect_transformer_data()
                            )
                        )

    v2_svm, v2_bert = supplement_representation_sets(V2_DIR)
    v3_svm, v3_bert = supplement_representation_sets(V3_DIR)

    svm_other = (
        (v2_svm | v3_svm)
        & historical_svm
    ) - {"mobile"}
    bert_other = (
        (v2_bert | v3_bert)
        & historical_bert
    )
    return {
        "checked_files": checked_files,
        "approved_mobile_match": (
            "mobile" in historical_svm
            and "mobile" in (v2_svm | v3_svm)
        ),
        "unexpected_svm_overlap": sorted(svm_other),
        "unexpected_distilbert_overlap": sorted(bert_other),
    }


def verify_dataset_integrity():
    v2_manifest_path = (
        V2_DIR / "dataset_manifest.json"
    )
    v3_manifest_path = (
        V3_DIR / "dataset_manifest.json"
    )
    v3_validation_path = (
        V3_DIR / "validation_summary.json"
    )
    v3_leakage_path = (
        V3_DIR / "leakage_report.json"
    )
    v3_duplicate_path = (
        V3_DIR / "duplicate_report.json"
    )

    for path in (
        v2_manifest_path,
        v3_manifest_path,
        v3_validation_path,
        v3_leakage_path,
        v3_duplicate_path,
    ):
        if not path.is_file():
            raise ValueError(f"Missing required audit file: {path}")

    v2_manifest = json.loads(
        v2_manifest_path.read_text(encoding="utf-8")
    )
    v3_manifest = json.loads(
        v3_manifest_path.read_text(encoding="utf-8")
    )
    v3_validation = json.loads(
        v3_validation_path.read_text(encoding="utf-8")
    )
    v3_leakage = json.loads(
        v3_leakage_path.read_text(encoding="utf-8")
    )
    v3_duplicate = json.loads(
        v3_duplicate_path.read_text(encoding="utf-8")
    )

    expected_v2_counts = {
        "train": (720, 360, 360),
        "validation": (240, 120, 120),
        "locked_test": (240, 120, 120),
    }
    expected_v3_counts = {
        "train": (1080, 540, 540),
        "validation": (360, 180, 180),
        "locked_test": (360, 180, 180),
    }

    v2_actual = verify_actual_partitions(
        V2_DIR,
        expected_v2_counts,
    )
    v3_actual = verify_actual_partitions(
        V3_DIR,
        expected_v3_counts,
    )
    exact_v3_cases = verify_v3_exact_cases()
    historical_overlap = recompute_historical_overlap()
    if historical_overlap["unexpected_svm_overlap"]:
        raise ValueError(
            "Unexpected historical SVM overlap: "
            + repr(
                historical_overlap["unexpected_svm_overlap"]
            )
        )
    if historical_overlap["unexpected_distilbert_overlap"]:
        raise ValueError(
            "Unexpected historical DistilBERT overlap: "
            + repr(
                historical_overlap[
                    "unexpected_distilbert_overlap"
                ]
            )
        )
    if not historical_overlap["approved_mobile_match"]:
        raise ValueError(
            "Approved historical mobile overlap not found"
        )

    for directory, manifest, expected in (
        (V2_DIR, v2_manifest, expected_v2_counts),
        (V3_DIR, v3_manifest, expected_v3_counts),
    ):
        counts = manifest.get("counts")
        if not isinstance(counts, dict):
            raise ValueError(
                f"Missing partition counts in {directory.name}"
            )
        for split_name, (total, benign, malicious) in expected.items():
            split_counts = counts.get(split_name)
            if split_counts is None:
                raise ValueError(
                    f"Missing {directory.name} partition {split_name}"
                )
            actual = (
                int(split_counts.get("requests", -1)),
                int(split_counts.get("benign", -1)),
                int(split_counts.get("malicious", -1)),
            )
            if actual != (total, benign, malicious):
                raise ValueError(
                    f"{directory.name}/{split_name} count mismatch: "
                    f"{actual}, expected {(total, benign, malicious)}"
                )

    if v3_validation.get("status") != "passed":
        raise ValueError(
            "V3 validation_summary is not marked passed"
        )
    if v3_leakage.get("status") != "passed":
        raise ValueError(
            "V3 leakage_report is not marked passed"
        )
    if v3_duplicate.get("status") != "passed":
        raise ValueError(
            "V3 duplicate_report is not marked passed"
        )
    required_duplicate_fields = (
        "within_partition_duplicates",
        "cross_partition_duplicates",
        "label_conflicts",
        "resolved_duplicates",
        "problems",
    )
    missing_duplicate_fields = [
        field
        for field in required_duplicate_fields
        if field not in v3_duplicate
    ]
    if missing_duplicate_fields:
        raise ValueError(
            "V3 duplicate report missing fields: "
            + repr(missing_duplicate_fields)
        )
    if v3_duplicate.get("within_partition_duplicates") != {
        "svm": [],
        "distilbert": [],
    }:
        raise ValueError(
            "V3 within-partition duplicates are not zero"
        )
    if v3_duplicate.get("cross_partition_duplicates") != {
        "svm": {
            "train::validation": [],
            "train::locked_test": [],
            "validation::locked_test": [],
        },
        "distilbert": {
            "train::validation": [],
            "train::locked_test": [],
            "validation::locked_test": [],
        },
    }:
        raise ValueError(
            "V3 cross-partition duplicates are not zero"
        )
    if v3_duplicate.get("label_conflicts") != []:
        raise ValueError("V3 label conflicts are present")
    if v3_duplicate.get("resolved_duplicates") != []:
        raise ValueError("Unexpected resolved V3 duplicates")
    if v3_duplicate.get("problems") != []:
        raise ValueError("V3 duplicate report has problems")
    if v3_leakage.get("template_leakage"):
        raise ValueError("V3 template leakage is present")
    if v3_leakage.get("scenario_leakage"):
        raise ValueError("V3 scenario leakage is present")
    if v3_leakage.get("csic_overlap"):
        raise ValueError("V3 CSIC overlap is present")
    if v3_leakage.get("v2_overlap"):
        raise ValueError("V3/v2 overlap is present")

    historical = v3_leakage.get("historical")
    if not isinstance(historical, dict):
        raise ValueError(
            "V3 leakage report has no historical section"
        )
    if historical.get("other_overlap") != []:
        raise ValueError(
            "Unexpected non-mobile historical overlap"
        )
    approved = historical.get("approved_exception")
    if not isinstance(approved, dict):
        raise ValueError(
            "V3 leakage report has no approved exception"
        )
    mobile_sha = hashlib.sha256(b"mobile").hexdigest()
    if (
        approved.get("exact_svm_representation") != "mobile"
        or approved.get("sha256") != mobile_sha
        or approved.get("allowed") is not True
    ):
        raise ValueError(
            "Approved historical exception is not exactly mobile"
        )

    v2_eval_summary = (
        ROOT / "evaluation_report" / "query_supplement_v2"
        / "evaluation_summary.json"
    )
    expected_v2_hashes = {}
    if v2_eval_summary.is_file():
        evaluation_summary = json.loads(
            v2_eval_summary.read_text(encoding="utf-8")
        )
        expected_v2_hashes = (
            evaluation_summary.get("dataset_sha256") or {}
        )

    source_hashes = {}
    v3_independent_baseline = None
    for directory, expected_hashes in (
        (V2_DIR, expected_v2_hashes),
        (V3_DIR, {}),
    ):
        source_hashes[directory.name] = {}
        for split_name in (
            "train",
            "validation",
            "locked_test",
        ):
            path = directory / f"{split_name}.csv"
            actual_hash = sha256_file(path)
            source_hashes[directory.name][split_name] = actual_hash
            if split_name + ".csv" in expected_hashes:
                expected_hash = expected_hashes[
                    split_name + ".csv"
                ]
                if actual_hash != expected_hash:
                    raise ValueError(
                        f"V2 source hash mismatch: "
                        f"{path}"
                    )
    if V3_DIR == directory:
        v3_independent_baseline = {
            "available": False,
            "reason": (
                "No independently recorded V3 partition SHA-256 "
                "baseline exists in the repository audit evidence"
            ),
        }

    v2_svm, v2_bert = supplement_representation_sets(V2_DIR)
    v3_svm, v3_bert = supplement_representation_sets(V3_DIR)
    csic_svm, csic_bert = supplement_representation_sets(CSIC_PATH)
    cross_svm = (v2_svm & v3_svm)
    cross_bert = (v2_bert & v3_bert)
    if cross_svm or cross_bert:
        raise ValueError(
            "Unexpected v2/v3 normalized representation overlap"
        )
    if v2_svm & csic_svm or v2_bert & csic_bert:
        raise ValueError(
            "V2 representation overlaps CSIC"
        )
    if v3_svm & csic_svm or v3_bert & csic_bert:
        raise ValueError(
            "V3 representation overlaps CSIC"
        )

    return {
        "source_partition_hashes": source_hashes,
        "v3_independent_partition_hash_baseline": (
            v3_independent_baseline
        ),
        "actual_partition_counts": {
            "v2": v2_actual,
            "v3": v3_actual,
        },
        "exact_v3_regression_cases": exact_v3_cases,
        "historical_overlap_recomputed": historical_overlap,
    }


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
    if (
        len(original_ids) != 1088
        or sum(label == 0 for label in original_ids.values()) != 436
        or sum(label == 1 for label in original_ids.values()) != 652
    ):
        raise ValueError(
            "The saved common CSIC holdout has unexpected composition"
        )

    rows = []
    for source_row, label in sorted(original_ids.items()):
        if source_row not in by_csv_row:
            raise ValueError(
                f"Unknown CSIC source row in holdout: {source_row}"
            )
        source = by_csv_row[source_row]
        if int(source["classification"]) != label:
            raise ValueError(
                f"CSIC source label does not match holdout row {source_row}"
            )

        headers = {}
        for field in (
            "User-Agent",
            "Pragma",
            "Cache-Control",
            "Accept",
            "Accept-encoding",
            "Accept-charset",
            "language",
            "host",
            "cookie",
            "content-type",
            "connection",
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


def extract_svm_payload(row):
    raw_url = str(row["URL"]).strip()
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


def load_svm_holdout():
    samples = set()
    with CSIC_PATH.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        required = {"URL", "content", "classification"}
        missing = required.difference(reader.fieldnames or [])
        if missing:
            raise ValueError(
                f"CSIC dataset is missing columns: {sorted(missing)}"
            )

        for row in reader:
            label = int(row["classification"])
            samples.add((extract_svm_payload(row), label))

    ordered_samples = sorted(samples)
    payloads = [payload for payload, _ in ordered_samples]
    labels = [label for _, label in ordered_samples]
    groups = payloads
    labels_by_payload = {}
    for payload, label in zip(payloads, labels):
        labels_by_payload.setdefault(payload, set()).add(label)

    if len(payloads) != 23759:
        raise ValueError(
            f"Unexpected unique SVM payload/label pairs: {len(payloads)}"
        )

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42,
    )
    _, held_out_indices = next(
        splitter.split(payloads, labels, groups=groups)
    )

    held_out_payloads = [
        payloads[index] for index in held_out_indices
    ]
    held_out_labels = [
        labels[index] for index in held_out_indices
    ]
    if len(held_out_payloads) != 4757:
        raise ValueError(
            "Unexpected CSIC SVM held-out entry count: "
            f"{len(held_out_payloads)}"
        )

    held_out_benign = sum(
        label == 0 for label in held_out_labels
    )
    held_out_malicious = sum(
        label == 1 for label in held_out_labels
    )
    held_out_unique_payload_groups = len(set(held_out_payloads))
    if held_out_benign != 1962:
        raise ValueError(
            "Unexpected CSIC SVM held-out benign count: "
            f"{held_out_benign}"
        )
    if held_out_malicious != 2795:
        raise ValueError(
            "Unexpected CSIC SVM held-out malicious count: "
            f"{held_out_malicious}"
        )
    if held_out_unique_payload_groups != 4748:
        raise ValueError(
            "Unexpected CSIC SVM held-out unique payload groups: "
            f"{held_out_unique_payload_groups}"
        )

    return {
        "entries": held_out_payloads,
        "labels": held_out_labels,
        "entry_count": len(held_out_payloads),
        "benign": held_out_benign,
        "malicious": held_out_malicious,
        "unique_payload_representations": len(set(held_out_payloads)),
        "training_payload_groups_excluded": len(
            {payloads[index] for index in held_out_indices}
        ),
        "conflicting_payload_groups": sum(
            len(group_labels) > 1
            for group_labels in labels_by_payload.values()
        ),
    }


def evaluate_svm_holdout(model, vectorizer):
    holdout = load_svm_holdout()
    features = vectorizer.transform(holdout["entries"])
    predictions = model.predict(features)
    return {
        "entries": holdout["entry_count"],
        "benign": holdout["benign"],
        "malicious": holdout["malicious"],
        "unique_payload_representations": (
            holdout["unique_payload_representations"]
        ),
        "conflicting_payload_groups": (
            holdout["conflicting_payload_groups"]
        ),
        "svm": metrics(
            holdout["labels"],
            predictions.astype(int).tolist(),
        ),
    }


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
        "precision": precision_score(
            labels, predictions, zero_division=0
        ),
        "recall": recall_score(
            labels, predictions, zero_division=0
        ),
        "f1": f1_score(labels, predictions, zero_division=0),
        "false_positive_rate": (
            fp / (fp + tn) if fp + tn else 0.0
        ),
        "confusion_matrix": matrix.tolist(),
    }


def load_candidate(candidate_root, device):
    svm_dir = candidate_root / "svm"
    bert_dir = candidate_root / "distilbert"
    transformer_model = AutoModelForSequenceClassification.from_pretrained(
        str(bert_dir),
        local_files_only=True,
    ).to(device).eval()
    return {
        "model": joblib.load(svm_dir / "payload_model.pkl"),
        "vectorizer": joblib.load(svm_dir / "payload_vectorizer.pkl"),
        "tokenizer": AutoTokenizer.from_pretrained(
            str(bert_dir),
            local_files_only=True,
        ),
        "transformer_model": transformer_model,
        "device": device,
    }


def activate_models(models):
    for key, value in models.items():
        setattr(waf, key, value)


def component_predictions(row):
    with waf.app.test_request_context(
        row["path"],
        method=row["method"],
        data=row["content"] or None,
        headers=row["headers"],
    ):
        svm_payload = waf.collect_payload_only()
        svm_features = waf.vectorizer.transform([svm_payload])
        svm_prediction = int(waf.model.predict(svm_features)[0])
        svm_margin = float(
            waf.model.decision_function(svm_features)[0]
        )

        bert_payload = waf.normalize(
            waf.collect_transformer_data()
        )
        inputs = waf.tokenizer(
            bert_payload,
            return_tensors="pt",
            truncation=True,
            padding=True,
            max_length=128,
        )
        inputs = {
            key: value.to(waf.device)
            for key, value in inputs.items()
        }
        with torch.inference_mode():
            logits = waf.transformer_model(**inputs).logits
            probabilities = torch.softmax(logits, dim=1)[0].tolist()
        bert_prediction = int(
            max(range(len(probabilities)), key=probabilities.__getitem__)
        )

        raw_payload = waf.collect_request_data()
        normalized_rule_payload = waf.normalize(raw_payload)
        rule_score, rule_reasons = evaluate_rules(
            normalized_rule_payload,
            raw_payload,
        )
    return {
        "svm_payload": svm_payload,
        "svm_prediction": svm_prediction,
        "svm_decision_margin": svm_margin,
        "distilbert_payload": bert_payload,
        "distilbert_prediction": bert_prediction,
        "distilbert_softmax_probabilities": [
            float(probability) for probability in probabilities
        ],
        "rule_score": rule_score,
        "rule_reasons": rule_reasons,
    }


def hybrid_ml_score(component):
    disagreement = (
        (
            component["rule_score"] > 0
            and component["svm_prediction"] == 0
        )
        or
        (
            component["rule_score"] == 0
            and component["svm_prediction"] == 1
        )
    )
    if disagreement:
        final_prediction = int(
            component["svm_prediction"] == 1
            or component["distilbert_prediction"] == 1
        )
    else:
        final_prediction = component["svm_prediction"]
    return 5 if final_prediction == 1 else 0


def evaluate_suite(rows):
    labels = [row["label"] for row in rows]
    details = []
    svm_predictions = []
    bert_predictions = []
    hybrid_predictions = []
    client = waf.app.test_client()

    for row in rows:
        component = component_predictions(row)
        svm_predictions.append(component["svm_prediction"])
        bert_predictions.append(component["distilbert_prediction"])

        response = client.open(
            row["path"],
            method=row["method"],
            data=row["content"] or None,
            headers=row["headers"],
        )
        hybrid_prediction = int(response.status_code == 403)
        hybrid_predictions.append(hybrid_prediction)
        details.append({
            "request_id": row["request_id"],
            "scenario_group": row["scenario_group"],
            "actual_label": row["label"],
            **component,
            "ml_score": hybrid_ml_score(component),
            "hybrid_prediction": hybrid_prediction,
            "final_http_status": response.status_code,
            "targeted_regression_case": row[
                "targeted_regression_case"
            ],
        })

    for detail in details:
        detail["risk_score"] = (
            detail["rule_score"] + detail["ml_score"]
        )

    return {
        "samples": len(rows),
        "svm": metrics(labels, svm_predictions),
        "distilbert_standalone": metrics(
            labels, bert_predictions
        ),
        "complete_hybrid": metrics(
            labels, hybrid_predictions
        ),
        "predictions": details,
    }


def exact_regression_cases():
    return [
        {
            "name": "hello_world_standalone",
            "path": "/test",
            "method": "POST",
            "content": "hello world",
            "headers": {},
            "label": 0,
        },
        {
            "name": "hello_world_message",
            "path": "/message",
            "method": "POST",
            "content": "text=hello world&source=web",
            "headers": {
                "Content-Type": "application/x-www-form-urlencoded"
            },
            "label": 0,
        },
        {
            "name": "login_credentials",
            "path": "/login",
            "method": "POST",
            "content": "username=john&password=secret",
            "headers": {
                "Content-Type": "application/x-www-form-urlencoded"
            },
            "label": 0,
        },
        {
            "name": "mobile_standalone",
            "path": "/test",
            "method": "POST",
            "content": "mobile",
            "headers": {},
            "label": 0,
        },
        {
            "name": "mobile_search",
            "path": "/search?q=mobile",
            "method": "GET",
            "content": "",
            "headers": {},
            "label": 0,
        },
        {
            "name": "john_standalone",
            "path": "/test",
            "method": "POST",
            "content": "John",
            "headers": {},
            "label": 0,
        },
        {
            "name": "john_profile",
            "path": "/profile?name=John",
            "method": "GET",
            "content": "",
            "headers": {},
            "label": 0,
        },
    ]


def evaluate_exact_cases():
    client = waf.app.test_client()
    results = []
    for row in exact_regression_cases():
        component = component_predictions(row)
        response = client.open(
            row["path"],
            method=row["method"],
            data=row["content"] or None,
            headers=row["headers"],
        )
        disagreement = (
            (component["rule_score"] > 0
             and component["svm_prediction"] == 0)
            or
            (component["rule_score"] == 0
             and component["svm_prediction"] == 1)
        )
        final_prediction = (
            int(
                component["svm_prediction"] == 1
                or component["distilbert_prediction"] == 1
            )
            if disagreement
            else component["svm_prediction"]
        )
        ml_score = 5 if final_prediction == 1 else 0
        results.append({
            "name": row["name"],
            "method": row["method"],
            "path": row["path"],
            "body": row["content"],
            **component,
            "ml_score": ml_score,
            "risk_score": component["rule_score"] + ml_score,
            "final_http_status": response.status_code,
            "final_decision": (
                "BLOCK" if response.status_code == 403 else "ALLOW"
            ),
        })
    return results


def write_report(output_dir, summary):
    output_dir.mkdir(parents=True, exist_ok=False)
    (output_dir / "candidate_evaluation_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--candidate-root",
        type=Path,
        default=DEFAULT_CANDIDATE_ROOT,
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
    )
    args = parser.parse_args()

    if not args.candidate_root.exists():
        raise FileNotFoundError(
            f"Candidate root does not exist: {args.candidate_root}"
        )
    if args.output_dir.exists():
        raise FileExistsError(
            f"Refusing to overwrite candidate evaluation output: "
            f"{args.output_dir}"
        )

    integrity = verify_dataset_integrity()
    args.output_dir.mkdir(parents=True, exist_ok=False)

    original_log_path = waf.LOG_FILE
    candidate_log_path = (
        args.output_dir / "candidate_evaluation_waf_logs.jsonl"
    )
    waf.LOG_FILE = candidate_log_path

    try:
        device = waf.device
        candidates = load_candidate(args.candidate_root, device)
        activate_models(candidates)

        v2 = load_supplement(V2_DIR)
        v3 = load_supplement(V3_DIR)
        common_holdout = load_csic_holdout()

        common_svm_payloads = set()
        common_bert_inputs = set()
        for row in common_holdout:
            with waf.app.test_request_context(
                row["path"],
                method=row["method"],
                data=row["content"] or None,
                headers=row["headers"],
            ):
                common_svm_payloads.add(
                    waf.collect_payload_only()
                )
                common_bert_inputs.add(
                    waf.normalize(
                        waf.collect_transformer_data()
                    )
                )

        svms_holdout = load_svm_holdout()
        svms_holdout_result = evaluate_svm_holdout(
            waf.model,
            waf.vectorizer,
        )

        summary = {
            "candidate_root": str(args.candidate_root),
            "threshold": waf.BLOCK_THRESHOLD,
            "ml_score": waf.ML_SCORE,
            "dataset_integrity": integrity,
            "csic_svm_heldout": svms_holdout_result,
            "suites": {
                "v2_validation": evaluate_suite(v2["validation"]),
                "v2_locked_test": evaluate_suite(v2["locked_test"]),
                "v3_validation": evaluate_suite(v3["validation"]),
                "v3_locked_test": evaluate_suite(v3["locked_test"]),
                "common_csic_holdout": evaluate_suite(common_holdout),
            },
            "common_csic_holdout_counts": {
                "requests": 1088,
                "unique_svm_payload_representations": len(
                    common_svm_payloads
                ),
                "unique_distilbert_input_texts": len(
                    common_bert_inputs
                ),
            },
            "exact_v3_regression_cases": evaluate_exact_cases(),
            "provenance": {
                "v2_train": "data/supplemental/query_false_positive_v2/train.csv",
                "v2_validation": "data/supplemental/query_false_positive_v2/validation.csv",
                "v2_locked_test": "data/supplemental/query_false_positive_v2/locked_test.csv",
                "v3_train": "data/supplemental/query_false_positive_v3/train.csv",
                "v3_validation": "data/supplemental/query_false_positive_v3/validation.csv",
                "v3_locked_test": "data/supplemental/query_false_positive_v3/locked_test.csv",
                "csic": "data/csic_database.csv",
            },
        }
    finally:
        waf.LOG_FILE = original_log_path

    write_report(args.output_dir, summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
