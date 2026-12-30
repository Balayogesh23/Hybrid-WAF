import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = Path(__file__).resolve().parent
V2_DIR = ROOT / "data" / "supplemental" / "query_false_positive_v2"
CSIC_PATH = ROOT / "data" / "csic_database.csv"
FIELDS = [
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

sys.path.insert(0, str(ROOT))
import waf


def representations(row):
    parsed = urlsplit(str(row["URL"]).strip())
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


def read_partition(name):
    path = DATA_DIR / name
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != FIELDS:
            raise RuntimeError(f"{name} schema mismatch")
        return list(reader)


def audit():
    partitions = {
        name.removesuffix(".csv"): read_partition(name)
        for name in ("train.csv", "validation.csv", "locked_test.csv")
    }
    expected_counts = {
        "train": (1080, 540, 540),
        "validation": (360, 180, 180),
        "locked_test": (360, 180, 180),
    }

    problems = []
    partition_audits = []
    sets = {"svm": {}, "distilbert": {}}
    seen_template = {}
    seen_scenario = {}
    scenario_labels = defaultdict(set)

    svm_seen = defaultdict(list)
    bert_seen = defaultdict(list)

    for partition_name, rows in partitions.items():
        labels = Counter()
        template_groups = set()
        svm_set = set()
        bert_set = set()
        invalid_pairs = []
        for row in rows:
            label = int(row["classification"])
            labels[label] += 1
            template_groups.add(row["template_group"])
            scenario_labels[row["scenario_group"]].add(label)
            svm, bert = representations(row)
            svm_set.add(svm)
            bert_set.add(bert)
            svm_seen[svm].append((partition_name, label, row["request_id"]))
            bert_seen[bert].append((partition_name, label, row["request_id"]))

            prior_template = seen_template.setdefault(
                row["template_group"], partition_name
            )
            if prior_template != partition_name:
                problems.append(
                    f"Template leakage: {row['template_group']} "
                    f"{prior_template}/{partition_name}"
                )
            prior_scenario = seen_scenario.setdefault(
                row["scenario_group"], partition_name
            )
            if prior_scenario != partition_name:
                problems.append(
                    f"Scenario leakage: {row['scenario_group']} "
                    f"{prior_scenario}/{partition_name}"
                )

        invalid_pairs = [
            scenario
            for scenario, values in scenario_labels.items()
            if scenario in {row["scenario_group"] for row in rows}
            and values != {0, 1}
        ]

        total, benign, malicious = expected_counts[partition_name]
        if (
            len(rows) != total
            or labels[0] != benign
            or labels[1] != malicious
        ):
            problems.append(
                f"Unexpected count in {partition_name}: "
                f"{len(rows)} rows, {labels[0]} benign, {labels[1]} malicious"
            )

        if invalid_pairs:
            problems.extend(
                f"Invalid scenario pair: {scenario}"
                for scenario in invalid_pairs
            )

        sets["svm"][partition_name] = svm_set
        sets["distilbert"][partition_name] = bert_set
        partition_audits.append({
            "partition": partition_name,
            "requests": len(rows),
            "benign": labels[0],
            "malicious": labels[1],
            "scenario_groups": len({
                row["scenario_group"] for row in rows
            }),
            "template_groups": sorted(template_groups),
            "svm_duplicates": {
                value: ids
                for value, ids in (
                    (value, [item[2] for item in occurrences])
                    for value, occurrences in svm_seen.items()
                    if any(item[0] == partition_name for item in occurrences)
                )
                if len(ids) > 1
            },
            "distilbert_duplicates": {
                value: ids
                for value, ids in (
                    (value, [item[2] for item in occurrences])
                    for value, occurrences in bert_seen.items()
                    if any(item[0] == partition_name for item in occurrences)
                )
                if len(ids) > 1
            },
        })

    if len(partitions["locked_test"]) and len({
        row["scenario_group"] for row in partitions["locked_test"]
    }) != 180:
        problems.append("Locked test does not contain 180 scenario groups")

    cross_svm = {}
    cross_bert = {}
    for left, right in (
        ("train", "validation"),
        ("train", "locked_test"),
        ("validation", "locked_test"),
    ):
        cross_svm[f"{left}::{right}"] = sorted(
            sets["svm"][left] & sets["svm"][right]
        )
        cross_bert[f"{left}::{right}"] = sorted(
            sets["distilbert"][left] & sets["distilbert"][right]
        )

    if any(cross_svm.values()):
        problems.append("Cross-partition SVM overlap")
    if any(cross_bert.values()):
        problems.append("Cross-partition DistilBERT overlap")

    csic_svm = set()
    csic_bert = set()
    with CSIC_PATH.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            raw_url = (row.get("URL") or "").strip()
            request_parts = raw_url.rsplit(maxsplit=1)
            if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
                raw_url = request_parts[0]
            parsed = urlsplit(raw_url)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            with waf.app.test_request_context(
                path=path,
                method=row.get("Method", "GET"),
                data=row.get("content") or None,
            ):
                csic_svm.add(waf.collect_payload_only())
                csic_bert.add(waf.normalize(waf.collect_transformer_data()))

    candidate_svm = set().union(*sets["svm"].values())
    candidate_bert = set().union(*sets["distilbert"].values())
    csic_overlap = sorted(
        (candidate_svm & csic_svm) | (candidate_bert & csic_bert)
    )
    if csic_overlap:
        problems.append("CSIC overlap")

    v2_svm = set()
    v2_bert = set()
    for name in ("train.csv", "validation.csv", "locked_test.csv"):
        path = V2_DIR / name
        if not path.exists():
            continue
        with path.open(encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream):
                headers = json.loads(row.get("headers_json") or "{}")
                with waf.app.test_request_context(
                    path=row["URL"],
                    method=row["Method"],
                    data=row.get("content") or None,
                    headers=headers,
                ):
                    v2_svm.add(waf.collect_payload_only())
                    v2_bert.add(waf.normalize(waf.collect_transformer_data()))
    v2_overlap = sorted(
        (candidate_svm & v2_svm) | (candidate_bert & v2_bert)
    )
    if v2_overlap:
        problems.append("v2 overlap")

    exact_expected = {
        "hello_world_standalone": ("hello world", "hello world /test post"),
        "hello_world_message": (
            "text=hello world&source=web",
            "text=hello world&source=web /message post",
        ),
        "login_credentials": (
            "username=john&password=secret",
            "username=john&password=secret /login post",
        ),
        "mobile_standalone": ("mobile", "mobile /test post"),
        "mobile_search": ("q=mobile", "q=mobile /search get"),
        "john_standalone": ("john", "john /test post"),
        "john_profile": ("name=john", "name=john /profile get"),
    }
    exact_results = {}
    exact_ok = True
    for name, (expected_svm, expected_bert) in exact_expected.items():
        in_locked = (
            expected_svm in sets["svm"]["locked_test"]
            and expected_bert in sets["distilbert"]["locked_test"]
        )
        in_train = (
            expected_svm in sets["svm"]["train"]
            or expected_bert in sets["distilbert"]["train"]
        )
        in_validation = (
            expected_svm in sets["svm"]["validation"]
            or expected_bert in sets["distilbert"]["validation"]
        )
        exact_results[name] = {
            "in_locked_test": in_locked,
            "in_train": in_train,
            "in_validation": in_validation,
        }
        exact_ok &= in_locked and not in_train and not in_validation
    if not exact_ok:
        problems.append("Exact regression coverage invalid")

    duplicate_count = sum(
        len({
            value
            for value, ids in audit["svm_duplicates"].items()
            if len(ids) > 1
        })
        for audit in partition_audits
        if "svm_duplicates" in audit
    ) + sum(
        len({
            value
            for value, ids in audit["distilbert_duplicates"].items()
            if len(ids) > 1
        })
        for audit in partition_audits
        if "distilbert_duplicates" in audit
    )

    return {
        "status": "passed" if not problems else "rejected",
        "partition_audits": partition_audits,
        "cross_partition_svm_overlap": cross_svm,
        "cross_partition_distilbert_overlap": cross_bert,
        "csic_overlap": csic_overlap,
        "v2_overlap": v2_overlap,
        "historical_overlap_exception": {
            "exact_svm_representation": "mobile",
            "allowed": True,
        },
        "exact_regression_cases": exact_results,
        "duplicate_count": duplicate_count,
        "problems": problems,
    }


if __name__ == "__main__":
    print(json.dumps(audit(), indent=2))
