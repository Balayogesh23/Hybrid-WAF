import csv
import hashlib
import html
import json
import random
import re
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit


ROOT = Path(__file__).resolve().parents[2]
VERSION = "v2"
OUTPUT_DIR = ROOT / "data" / "supplemental" / f"query_false_positive_{VERSION}"
CSIC_PATH = ROOT / "data" / "csic_database.csv"
SEED = 20261225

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

CONTEXTS = [
    ("products_id", "/products", "id"),
    ("search_q", "/search", "q"),
    ("profile_name", "/profile", "name"),
    ("products_category", "/products", "category"),
]

FAMILIES = (
    "sql_injection",
    "cross_site_scripting",
    "path_traversal",
    "command_injection",
    "template_injection",
    "header_injection",
)

ATTACK_TEMPLATES = {
    "sql_injection": (
        "' OR 'x'='x' -- {n}",
        "\" OR \"x\"=\"x\" -- {n}",
        "' AND SLEEP({n}) --",
        "1) UNION SELECT {n},NULL --",
        "') OR ({n}={n} AND 'a'='a' --",
    ),
    "cross_site_scripting": (
        "<details open ontoggle=alert({n})>",
        "<body onpageshow=alert({n})>",
        "<video><source onerror=alert({n})>",
        "<a href=javascript:alert({n})>open</a>",
        "<math><mtext><img src=x onerror=alert({n})></mtext></math>",
    ),
    "path_traversal": (
        "..%2f..%2fvar%2fwww%2fapp{suffix}",
        "%2e%2e%5c%2e%2e%5cboot.ini{suffix}",
        "....%2f....%2fprivate%2fdata{suffix}",
        "..%252f..%252fopt%252fservice%252fconfig{suffix}",
        "..\\..\\ProgramData\\app.ini{suffix}",
    ),
    "command_injection": (
        "| printf {n}",
        "&& ping -c {n} localhost",
        "; uname -a # {n}",
        "$(printf {n})",
        "`printf {n}`",
    ),
    "template_injection": (
        "{{{n}+{n}}}",
        "${{7*7}}{suffix}",
        "{{namespace}}{suffix}",
        "{{settings}}{suffix}",
        "{{range(1,{n})}}{suffix}",
    ),
    "header_injection": (
        "%0d%0aX-Injected:{n}",
        "%0d%0aSet-Cookie:session{n}",
        "%0aX-Redirect:/account{n}",
        "%0d%0aCache-Control:no-store{n}",
        "%0d%0aContent-Disposition:inline{n}",
    ),
}

CATEGORY_WORDS = (
    "baby care", "baking", "bicycles", "craft supplies", "fitness",
    "luggage", "musical instruments", "office furniture", "pet supplies",
    "photography", "smart home", "stationery", "tableware", "tools",
    "vehicle accessories",
)
CATEGORY_MODIFIERS = (
    "bundle deals", "customer favorites", "eco friendly", "for beginners",
    "for small spaces", "limited edition", "made locally", "new collection",
    "premium range", "weekend offers",
)
SEARCH_TOPICS = (
    "camping lantern", "compact espresso maker", "cotton bath towels",
    "ergonomic office chair", "foldable phone stand", "indoor herb planter",
    "kids rain boots", "linen duvet cover", "mesh laundry hamper",
    "portable monitor", "reusable lunch container", "robot vacuum",
    "solar garden lights", "walking sandals", "yoga mat",
)
SEARCH_MODIFIERS = (
    "for apartment living", "for everyday use", "gift selection",
    "in neutral colors", "made for travel", "popular this month",
    "quick delivery", "recently added", "top reviewed", "under budget",
)
FIRST_NAMES = (
    "Arden", "Bailey", "Casey", "Drew", "Emery",
    "Frankie", "Gray", "Jules", "Kendall", "Lane",
    "Micah", "Noel", "Reese", "Shiloh", "Toby",
)
LAST_NAMES = (
    "Adams", "Basu", "Clarke", "Desai", "Ellis",
    "Fern", "Ghosh", "Iyer", "Lopez", "Patel",
)


def benign_value(context_index, group_index):
    if context_index == 0:
        return str(83000 + group_index)
    if context_index == 1:
        topic = SEARCH_TOPICS[group_index // len(SEARCH_MODIFIERS)]
        modifier = SEARCH_MODIFIERS[group_index % len(SEARCH_MODIFIERS)]
        return f"{topic} {modifier}"
    if context_index == 2:
        first = FIRST_NAMES[group_index // len(LAST_NAMES)]
        last = LAST_NAMES[group_index % len(LAST_NAMES)]
        return f"{first} {last}"
    category = CATEGORY_WORDS[group_index // len(CATEGORY_MODIFIERS)]
    modifier = CATEGORY_MODIFIERS[group_index % len(CATEGORY_MODIFIERS)]
    return f"{category} {modifier}"


def attack_value(family, template_index, variant):
    template = ATTACK_TEMPLATES[family][template_index]
    return template.format(
        n=variant + 1003,
        suffix=f"-{variant + 1001}",
    )


def request_shape(context_index, family_index, template_index, variant):
    return (context_index + family_index + template_index + variant) % 4


def build_request(path, key, value, shape_index, group_index):
    method = "GET"
    query = []
    body = ""
    headers = {}
    shape_names = (
        "single_query_empty_body",
        "multi_query_empty_body",
        "form_body_only",
        "query_and_ordinary_form_body",
    )

    if shape_index == 0:
        query = [(key, value)]
    elif shape_index == 1:
        query = [(key, value), ("sort", "relevance"), ("page", "1")]
    elif shape_index == 2:
        method = "POST"
        body = urlencode([(key, value), ("source", "web")])
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
    else:
        method = "POST"
        query = [(key, value), ("page", "1")]
        body = urlencode([
            ("note", f"catalog request {group_index + 1}"),
            ("source", "web"),
        ])
        headers = {"Content-Type": "application/x-www-form-urlencoded"}

    url = path
    if query:
        url = f"{path}?{urlencode(query)}"

    return {
        "Method": method,
        "URL": url,
        "content": body,
        "headers_json": json.dumps(headers, sort_keys=True),
        "request_shape": shape_names[shape_index],
    }


def assign_splits():
    template_splits = {}
    for family in FAMILIES:
        for template_index in range(5):
            template_splits[(family, template_index)] = (
                "train" if template_index < 3
                else "validation" if template_index == 3
                else "locked_test"
            )
    return template_splits


def generate_rows():
    template_splits = assign_splits()
    rows_by_split = {name: [] for name in ("train", "validation", "locked_test")}
    serial = 0

    for context_index, (context_name, path, key) in enumerate(CONTEXTS):
        for family_index, family in enumerate(FAMILIES):
            for template_index in range(5):
                split = template_splits[(family, template_index)]
                template_group = f"{family}:{template_index}"
                for variant in range(5):
                    group_index = (
                        context_index * 150
                        + family_index * 25
                        + template_index * 5
                        + variant
                    )
                    shape_index = request_shape(
                        context_index, family_index, template_index, variant
                    )
                    regression_case = None

                    if (
                        family_index == 0
                        and template_index == 4
                        and variant == 0
                    ):
                        shape_index = 0
                        regression_case = {
                            "products_id": "920001",
                            "search_q": "compact projector under twenty inches",
                            "profile_name": "Rowan Patel",
                            "products_category": "connected home starter bundle",
                        }[context_name]

                    benign = regression_case or benign_value(context_index, group_index % 150)
                    malicious = attack_value(family, template_index, variant)

                    for label, value, rationale in (
                        (0, benign, "Ordinary application value for the request field."),
                        (1, malicious, f"Controlled {family.replace('_', ' ')} value in the same request shape."),
                    ):
                        request = build_request(
                            path, key, value, shape_index, group_index
                        )
                        serial += 1
                        rows_by_split[split].append({
                            "request_id": f"QSUP-{serial:06d}",
                            "scenario_group": (
                                f"{context_name}:{family}:{template_index}:{variant}"
                            ),
                            "template_group": template_group,
                            "request_shape": request["request_shape"],
                            "source": "curated_synthetic",
                            "targeted_regression_case": bool(
                                regression_case and label == 0
                            ),
                            "label_rationale": rationale,
                            "Method": request["Method"],
                            "URL": request["URL"],
                            "content": request["content"],
                            "classification": label,
                            "headers_json": request["headers_json"],
                            "_context": context_name,
                            "_regression_case": bool(regression_case and label == 0),
                        })

    random.Random(SEED).shuffle(rows_by_split["train"])
    random.Random(SEED + 1).shuffle(rows_by_split["validation"])
    random.Random(SEED + 2).shuffle(rows_by_split["locked_test"])
    return rows_by_split


def canonical_svm(row):
    raw_url = row["URL"].strip()
    request_parts = raw_url.rsplit(maxsplit=1)
    if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
        raw_url = request_parts[0]
    query = urlsplit(raw_url).query
    parts = [f"{key}={value}" for key, value in parse_qsl(query, keep_blank_values=True)]
    if row["content"]:
        parts.append(row["content"])
    return unquote_plus(" ".join(parts)).lower()


def canonical_distilbert(row):
    raw_url = row["URL"].strip()
    request_parts = raw_url.rsplit(maxsplit=1)
    if len(request_parts) == 2 and request_parts[1].startswith("HTTP/"):
        raw_url = request_parts[0]
    parsed_url = urlsplit(raw_url)
    query = parsed_url.query
    parts = [f"{key}={value}" for key, value in parse_qsl(query, keep_blank_values=True)]
    if row["content"]:
        parts.append(row["content"])
    parts.extend((parsed_url.path or "/", row["Method"].strip().upper()))
    text = " ".join(parts).lower()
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
    return text


def audit_existing_csvs(candidate_svm, candidate_distilbert):
    paths = sorted(
        set((ROOT / "transformer" / "data").glob("*.csv"))
        | set((ROOT / "evaluation_report").rglob("*.csv"))
        | set((ROOT / "data" / "supplemental").rglob("*.csv"))
    )
    paths = [
        path for path in paths
        if not path.resolve().is_relative_to(OUTPUT_DIR.resolve())
    ]
    overlaps = []

    for path in paths:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            for row_number, row in enumerate(csv.DictReader(stream), start=2):
                for field in ("payload", "ml_payload", "actual_payload", "text"):
                    value = (row.get(field) or "").strip()
                    if not value:
                        continue
                    normalized = value.lower()
                    for _ in range(5):
                        decoded = unquote_plus(normalized)
                        if decoded == normalized:
                            break
                        normalized = decoded
                    normalized = html.unescape(normalized)
                    normalized = re.sub(
                        r"%u([0-9a-fA-F]{4})",
                        lambda match: chr(int(match.group(1), 16)),
                        normalized,
                        flags=re.IGNORECASE,
                    )
                    if (
                        normalized in candidate_svm
                        or normalized in candidate_distilbert
                    ):
                        overlaps.append((path, row_number, field, normalized))

                raw_url = row.get("URL") or row.get("url") or row.get("path") or ""
                query = row.get("query_string") or ""
                if query:
                    base_path = urlsplit(raw_url).path or raw_url.split("?", 1)[0]
                    raw_url = f"{base_path}?{query.lstrip('?')}"
                record = {
                    "URL": raw_url,
                    "Method": row.get("Method") or row.get("method") or "GET",
                    "content": row.get("content") or row.get("body") or "",
                }
                if (
                    canonical_svm(record) in candidate_svm
                    or canonical_distilbert(record) in candidate_distilbert
                ):
                    overlaps.append((
                        path,
                        row_number,
                        "reconstructed",
                        canonical_svm(record),
                    ))

    if overlaps:
        details = [
            {
                "file": str(path.relative_to(ROOT)),
                "row": row_number,
                "field": field,
                "fingerprint": hashlib.sha256(
                    value.encode("utf-8")
                ).hexdigest()[:12],
            }
            for path, row_number, field, value in overlaps[:12]
        ]
        raise ValueError(
            "Supplemental model inputs overlap existing CSV corpora: "
            + json.dumps(details)
        )
    return len(paths)


def audit(rows_by_split):
    seen_svm = {}
    seen_distilbert = {}
    seen_groups = {}
    seen_template_groups = {}
    split_counts = {}
    regression_cases = []

    for split, rows in rows_by_split.items():
        labels = Counter()
        groups = set()
        for row in rows:
            label = int(row["classification"])
            labels[label] += 1
            groups.add(row["scenario_group"])

            for index, representation, seen in (
                ("svm", canonical_svm(row), seen_svm),
                ("distilbert", canonical_distilbert(row), seen_distilbert),
            ):
                if representation in seen:
                    prior_split, prior_label, prior_id = seen[representation]
                    raise ValueError(
                        f"Duplicate {index} representation in {split} and "
                        f"{prior_split} (labels {label}, {prior_label}; "
                        f"requests {row['request_id']}, {prior_id})"
                    )
                seen[representation] = (split, label, row["request_id"])

            prior_split = seen_groups.setdefault(row["scenario_group"], split)
            if prior_split != split:
                raise ValueError(f"Scenario group leaks across splits: {row['scenario_group']}")
            prior_split = seen_template_groups.setdefault(row["template_group"], split)
            if prior_split != split:
                raise ValueError(f"Template group leaks across splits: {row['template_group']}")
            if row["_regression_case"]:
                regression_cases.append({
                    "request_id": row["request_id"],
                    "scenario_group": row["scenario_group"],
                    "URL": row["URL"],
                })

        split_counts[split] = {
            "requests": len(rows),
            "scenario_groups": len(groups),
            "benign": labels[0],
            "malicious": labels[1],
        }

    if sum(values["requests"] for values in split_counts.values()) != 1200:
        raise ValueError(f"Unexpected total request count: {split_counts}")

    csic_svm = set()
    csic_distilbert = set()
    with CSIC_PATH.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            csic_svm.add(canonical_svm(row))
            csic_distilbert.add(canonical_distilbert(row))

    overlap = (set(seen_svm) & csic_svm) | (set(seen_distilbert) & csic_distilbert)
    if overlap:
        raise ValueError(f"Supplemental data overlaps CSIC model inputs: {len(overlap)}")

    existing_text = {}
    for path in (ROOT / "data").rglob("*.txt"):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            value = line.strip().lower()
            if value:
                existing_text.setdefault(value, []).append(str(path.relative_to(ROOT)))
    candidate_values = {}
    for rows in rows_by_split.values():
        for row in rows:
            values = {canonical_svm(row)}
            query = urlsplit(row["URL"]).query
            values.update(
                value.lower()
                for _, value in parse_qsl(query, keep_blank_values=True)
            )
            if row["content"]:
                values.add(unquote_plus(row["content"]).lower())
            for value in values:
                candidate_values.setdefault(value, []).append(row)
    line_overlaps = set(candidate_values) & set(existing_text)
    if line_overlaps:
        details = []
        for value in sorted(line_overlaps)[:12]:
            row = candidate_values[value][0]
            details.append({
                "request_id": row["request_id"],
                "scenario_group": row["scenario_group"],
                "corpus_files": existing_text[value],
                "fingerprint": hashlib.sha256(value.encode("utf-8")).hexdigest()[:12],
            })
        raise ValueError(
            "Supplemental data overlaps existing line corpora: "
            + json.dumps(details)
        )

    historical_csv_count = audit_existing_csvs(
        set(seen_svm),
        set(seen_distilbert),
    )

    return {
        "dataset_version": OUTPUT_DIR.name,
        "seed": SEED,
        "dataset_type": "curated synthetic, paired benign/malicious request scenarios",
        "label_mapping": {"0": "benign", "1": "malicious"},
        "split_method": (
            "Template-family grouped split: templates 0-2 train, 3 validation, "
            "4 locked test; all variants and request contexts for a template stay together."
        ),
        "counts": split_counts,
        "unique_svm_inputs": len(seen_svm),
        "unique_distilbert_inputs": len(seen_distilbert),
        "csic_input_overlap_count": 0,
        "line_corpus_exact_overlap_count": 0,
        "historical_csv_files_checked": historical_csv_count,
        "historical_csv_input_overlap_count": 0,
        "targeted_benign_regression_cases": regression_cases,
        "excluded_known_cases": [
            {
                "request": "/products?category=electronics",
                "reason": (
                    "Exact normalized input already appears in existing historical "
                    "CSV datasets and is excluded to prevent overlap."
                ),
            }
        ],
        "limitations": [
            "Synthetic labels and values require review against the target application's route contract.",
            "The locked test measures this curated request distribution, not production prevalence.",
        ],
    }


def write_rows(rows_by_split):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=False)
    for split, rows in rows_by_split.items():
        output_path = OUTPUT_DIR / f"{split}.csv"
        with output_path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            for row in rows:
                writer.writerow({field: row[field] for field in FIELDS})


def main():
    rows_by_split = generate_rows()
    summary = audit(rows_by_split)
    write_rows(rows_by_split)
    summary_path = OUTPUT_DIR / "dataset_manifest.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
