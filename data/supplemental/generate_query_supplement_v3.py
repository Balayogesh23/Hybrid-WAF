import csv
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlencode, urlsplit


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = ROOT / "data" / "supplemental" / "query_false_positive_v3"
CSIC_PATH = ROOT / "data" / "csic_database.csv"
V2_DIR = ROOT / "data" / "supplemental" / "query_false_positive_v2"
HISTORICAL_AUDIT = (
    ROOT / "evaluation_report" / "query_supplement_v3"
    / "historical_dataset_usage_audit.md"
)
SEED = 20261230

sys.path.insert(0, str(ROOT))
import waf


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

ATTACK_FAMILIES = (
    "sql_injection",
    "cross_site_scripting",
    "header_injection",
    "path_traversal",
    "command_injection",
    "template_injection",
)

CONTEXTS = (
    "plain",
    "credentials",
    "registration",
    "profile",
    "search",
    "product",
    "category",
    "combined",
)


def sha256(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def make_template(split, template, family, field, shape):
    split_code = {
        "train": "train",
        "validation": "val",
        "locked_test": "locked",
    }[split]
    return (
        f"v3::{split_code}-t{template:02d}::{family}::"
        f"{field}::{shape}"
    )


def runtime_representations(row):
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


def request(method, url, body, shape):
    headers = (
        {"Content-Type": "application/x-www-form-urlencoded"}
        if body
        else {}
    )
    return {
        "Method": method,
        "URL": url,
        "content": body,
        "headers_json": json.dumps(headers, sort_keys=True),
        "request_shape": shape,
    }


def attack_value(family, index):
    n = 1003 + index
    return {
        "sql_injection": (
            f"' OR 'x'='x' -- {n}",
            f"1) UNION SELECT {n},NULL --",
            f"' AND SLEEP({n}) --",
        ),
        "cross_site_scripting": (
            f"<img src=x onerror=alert({n})>",
            f"<details open ontoggle=alert({n})>",
            f"<svg onload=alert({n})>",
        ),
        "header_injection": (
            f"%0d%0aX-Injected:{n}",
            f"%0d%0aSet-Cookie:session{n}",
            f"%0aX-Redirect:/account{n}",
        ),
        "path_traversal": (
            f"..%2f..%2fvar%2fwww%2fapp{n}",
            f"..\\..\\ProgramData\\app.ini{n}",
            f"....%252f....%252fprivate%2fdata{n}",
        ),
        "command_injection": (
            f"; uname -a # {n}",
            f"&& ping -c {n} localhost",
            f"$(printf {n})",
        ),
        "template_injection": (
            f"${{{n}*7}}",
            f"{{{{namespace}}}}{n}",
            f"{{{{range(1,{n})}}}}",
        ),
    }[family][index % 3]


def benign_value(context, unique):
    names = ("Arden", "Bailey", "Casey", "Drew", "Emery", "Frankie")
    surnames = ("Adams", "Basu", "Clarke", "Desai", "Ellis", "Fern")
    cities = ("Chennai", "Coimbatore", "Bengaluru", "Mumbai", "Pune", "Kochi")
    searches = (
        "wireless mouse",
        "camping lantern",
        "cotton bath towels",
        "ergonomic office chair",
        "foldable phone stand",
        "indoor herb planter",
        "linen duvet cover",
        "portable monitor",
    )
    products = (
        "gaming keyboard",
        "office chair",
        "solar garden lights",
        "cotton towel set",
        "camping lantern",
    )
    categories = (
        "electronics",
        "office furniture",
        "pet supplies",
        "smart home",
        "tableware",
        "bicycles",
    )
    first = names[unique % len(names)]
    last = surnames[(unique // len(names)) % len(surnames)]
    city = cities[unique % len(cities)]

    if context == "plain":
        return f"ordinary application message {unique}"
    if context == "credentials":
        return f"username={first.lower()}&password=sample{unique}"
    if context == "registration":
        return (
            f"username={first.lower()}&email={first.lower()}@example.com"
            f"&phone=98765{unique:05d}&city={city}"
        )
    if context == "profile":
        return f"{first} {last}"
    if context == "search":
        return searches[unique % len(searchs)] if False else searches[unique % len(searches)]
    if context == "product":
        return str(1000 + unique) if unique % 2 else products[unique % len(products)]
    if context == "category":
        return categories[unique % len(categories)]
    return f"note={first} {last}&source=web&ref={unique}"


def pair_rows(
    split,
    template,
    family,
    context,
    variant,
    serial,
    exact_scenario=None,
):
    split_offset = {"train": 0, "validation": 10000, "locked_test": 20000}[split]
    family_offset = ATTACK_FAMILIES.index(family) * 100
    unique = split_offset + template * 1000 + family_offset + variant

    benign_value_text = benign_value(context, unique)
    attack_text = attack_value(family, unique)

    shape_options = (
        ("GET", "single_query_empty_body"),
        ("GET", "multi_query_empty_body"),
        ("POST", "form_body_only"),
        ("POST", "query_and_ordinary_form_body"),
    )
    method, shape = shape_options[variant % 4]

    if context == "plain":
        if shape == "form_body_only":
            method = "POST"
            benign_url = "/message"
            benign_body = f"message={benign_value_text}&source=web&ref={unique}"
            malicious_url = "/message"
            malicious_body = f"message={attack_text}&source=web&ref={unique}"
            field = "message"
        else:
            method = "GET"
            benign_url = "/message?" + urlencode(
                (("text", benign_value_text), ("ref", str(unique)))
            )
            benign_body = ""
            malicious_url = "/message?" + urlencode(
                (("text", attack_text), ("ref", str(unique)))
            )
            malicious_body = ""
            field = "text"
    elif context == "credentials":
        method = "POST"
        shape = "form_body_only"
        benign_url = "/login"
        benign_body = f"username={benign_value_text.split('=')[1].split('&')[0]}&password=sample{unique}"
        malicious_url = "/login"
        malicious_body = f"username={attack_text}&password=sample{unique}"
        field = "credentials"
    elif context == "registration":
        method = "POST"
        shape = "form_body_only"
        benign_url = "/register"
        benign_body = benign_value(context, unique)
        malicious_url = "/register"
        malicious_body = (
            f"username={attack_text}&email=user{unique}@example.com"
            f"&phone=98765{unique:05d}&city=Chennai"
        )
        field = "registration"
    elif context == "profile":
        if shape.startswith("POST"):
            method = "POST"
            benign_url = "/profile"
            benign_body = (
                f"name={benign_value_text}&city=Chennai"
                f"&source=web&ref={unique}"
            )
            malicious_url = "/profile"
            malicious_body = (
                f"name={attack_text}&city=Chennai"
                f"&source=web&ref={unique}"
            )
        else:
            method = "GET"
            benign_url = "/profile?" + urlencode(
                (("name", benign_value_text), ("ref", str(unique)))
            )
            benign_body = ""
            malicious_url = "/profile?" + urlencode(
                (("name", attack_text), ("ref", str(unique)))
            )
            malicious_body = ""
        field = "name_city"
    elif context == "search":
        if shape.startswith("POST"):
            method = "POST"
            benign_url = "/search"
            benign_body = (
                f"q={benign_value_text.replace(' ', '+')}"
                f"&source=web&ref={unique}"
            )
            malicious_url = "/search"
            malicious_body = (
                f"q={attack_text.replace(' ', '+')}"
                f"&source=web&ref={unique}"
            )
        else:
            method = "GET"
            benign_url = "/search?" + urlencode(
                (("q", benign_value_text), ("page", str(unique)))
            )
            benign_body = ""
            malicious_url = "/search?" + urlencode(
                (("q", attack_text), ("page", str(unique)))
            )
            malicious_body = ""
        field = "q"
    elif context == "product":
        if shape.startswith("POST"):
            method = "POST"
            benign_url = "/products"
            benign_body = f"id={benign_value_text}&source=web&ref={unique}"
            malicious_url = "/products"
            malicious_body = f"id={attack_text}&source=web&ref={unique}"
        else:
            method = "GET"
            benign_url = "/products?" + urlencode(
                (("id", benign_value_text), ("page", str(unique)))
            )
            benign_body = ""
            malicious_url = "/products?" + urlencode(
                (("id", attack_text), ("page", str(unique)))
            )
            malicious_body = ""
        field = "id"
    elif context == "category":
        if shape.startswith("POST"):
            method = "POST"
            benign_url = "/products"
            benign_body = (
                f"category={benign_value_text.replace(' ', '+')}"
                f"&source=web&ref={unique}"
            )
            malicious_url = "/products"
            malicious_body = (
                f"category={attack_text.replace(' ', '+')}"
                f"&source=web&ref={unique}"
            )
        else:
            method = "GET"
            benign_url = "/products?" + urlencode(
                (("category", benign_value_text), ("page", str(unique)))
            )
            benign_body = ""
            malicious_url = "/products?" + urlencode(
                (("category", attack_text), ("page", str(unique)))
            )
            malicious_body = ""
        field = "category"
    else:
        method = "POST"
        shape = "query_and_ordinary_form_body"
        benign_url = "/products?" + urlencode(
            (("source", "web"), ("ref", str(unique)))
        )
        benign_body = benign_value(context, unique)
        malicious_url = "/products?" + urlencode(
            (("source", "web"), ("ref", str(unique)))
        )
        malicious_body = f"note={attack_text}&source=web&ref={unique}"
        field = "query_body"

    split_template = {
        "train": f"v3::train-t{template:02d}",
        "validation": "v3::val-t03",
        "locked_test": "v3::locked-t04",
    }[split]
    scenario = (
        exact_scenario
        if exact_scenario
        else f"{split_template}::{context}::{family}:variant{variant:02d}"
    )
    template_group = make_template(
        split, template, family, field, shape
    )

    result = []
    for label, req_url, req_body, rationale in (
        (
            0,
            benign_url,
            benign_body,
            "Ordinary application value in a realistic HTTP request context.",
        ),
        (
            1,
            malicious_url,
            malicious_body,
            f"Controlled {family.replace('_', ' ')} in the matched benign request shape.",
        ),
    ):
        serial[0] += 1
        req = request(method, req_url, req_body, shape)
        result.append({
            "request_id": f"V3-{serial[0]:06d}",
            "scenario_group": scenario,
            "template_group": template_group,
            "request_shape": req["request_shape"],
            "source": "curated_synthetic",
            "targeted_regression_case": str(label == 0),
            "label_rationale": rationale,
            "Method": req["Method"],
            "URL": req["URL"],
            "content": req["content"],
            "classification": label,
            "headers_json": req["headers_json"],
        })
    return result


def add_exact_locked_cases(rows, serial):
    cases = [
        {
            "name": "hello_world_standalone",
            "method": "POST",
            "url": "/test",
            "body": "hello world",
            "family": "cross_site_scripting",
            "field": "standalone_body",
            "malicious_body": "<svg onload=alert(1001)>",
        },
        {
            "name": "hello_world_message",
            "method": "POST",
            "url": "/message",
            "body": "text=hello world&source=web",
            "family": "template_injection",
            "field": "message_body",
            "malicious_body": "text=${7*7}&source=web",
        },
        {
            "name": "login_credentials",
            "method": "POST",
            "url": "/login",
            "body": "username=john&password=secret",
            "family": "sql_injection",
            "field": "credentials",
            "malicious_body": "username=' OR 'z3'='z3' -- V3-1001&password=secret",
        },
        {
            "name": "mobile_standalone",
            "method": "POST",
            "url": "/test",
            "body": "mobile",
            "family": "sql_injection",
            "field": "standalone_body",
            "malicious_body": "' AND 'q3'='q3' -- V3-1002",
        },
        {
            "name": "mobile_search",
            "method": "GET",
            "url": "/search?q=mobile",
            "body": "",
            "family": "sql_injection",
            "field": "search_query",
            "malicious_url": "/search?" + urlencode((("q", "1) UNION SELECT 1001,NULL -- V3"),)),
        },
        {
            "name": "john_standalone",
            "method": "POST",
            "url": "/test",
            "body": "John",
            "family": "command_injection",
            "field": "standalone_body",
            "malicious_body": "; printf 1001",
        },
        {
            "name": "john_profile",
            "method": "GET",
            "url": "/profile?name=John",
            "body": "",
            "family": "path_traversal",
            "field": "profile_name",
            "malicious_url": "/profile?" + urlencode((("name", "..%2f..%2fetc/passwd"),)),
        },
    ]

    for case in cases:
        shape = "form_body_only" if case["method"] == "POST" else "single_query_empty_body"
        scenario = f"v3::locked-t04::exact::{case['name']}"
        template_group = make_template(
            "locked_test",
            4,
            case["family"],
            case["field"],
            shape,
        )
        benign_req = request(case["method"], case["url"], case["body"], shape)
        malicious_url = case.get("malicious_url", case["url"])
        malicious_body = case.get("malicious_body", "")
        malicious_req = request(
            case["method"], malicious_url, malicious_body, shape
        )

        for label, req, rationale in (
            (
                0,
                benign_req,
                "Exact benign regression case with a realistic HTTP request context.",
            ),
            (
                1,
                malicious_req,
                f"Matched malicious counterpart for {case['name']}.",
            ),
        ):
            serial[0] += 1
            rows.append({
                "request_id": f"V3-{serial[0]:06d}",
                "scenario_group": scenario,
                "template_group": template_group,
                "request_shape": req["request_shape"],
                "source": "curated_synthetic",
                "targeted_regression_case": str(label == 0),
                "label_rationale": rationale,
                "Method": req["Method"],
                "URL": req["URL"],
                "content": req["content"],
                "classification": label,
                "headers_json": req["headers_json"],
            })

    return cases


def csic_representations():
    svm_set = set()
    bert_set = set()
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
                svm_set.add(waf.collect_payload_only())
                bert_set.add(waf.normalize(waf.collect_transformer_data()))
    return svm_set, bert_set


def supplement_representations(directory):
    svm_set = set()
    bert_set = set()
    for name in ("train.csv", "validation.csv", "locked_test.csv"):
        path = directory / name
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
                    svm_set.add(waf.collect_payload_only())
                    bert_set.add(waf.normalize(waf.collect_transformer_data()))
    return svm_set, bert_set


def historical_representations():
    roots = (
        ROOT / "transformer" / "data",
        ROOT / "evaluation_report",
        ROOT / "data" / "supplemental",
    )
    csv_paths = set()
    for root in roots:
        csv_paths.update(root.rglob("*.csv"))
    csv_paths = [
        path for path in csv_paths
        if V2_DIR.resolve() not in path.resolve().parents
        and (ROOT / "data" / "supplemental" / "query_false_positive_v1").resolve()
        not in path.resolve().parents
        and path.resolve() != OUTPUT_DIR.resolve()
    ]

    svm_set = set()
    bert_set = set()
    checked = 0
    for path in sorted(csv_paths):
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            for row in reader:
                checked += 1
                raw_url = str(
                    row.get("URL")
                    or row.get("url")
                    or row.get("path")
                    or ""
                ).strip()
                method = str(
                    row.get("Method") or row.get("method") or "GET"
                ).strip().upper()
                body = str(row.get("content") or row.get("body") or "")
                if raw_url:
                    parsed = urlsplit(raw_url)
                    request_path = parsed.path or raw_url.split("?", 1)[0]
                    if parsed.query:
                        request_path = f"{request_path}?{parsed.query}"
                    query_string = str(row.get("query_string") or "")
                    if query_string:
                        request_path = (
                            f"{request_path.split('?', 1)[0]}?"
                            f"{query_string.lstrip('?')}"
                        )
                    with waf.app.test_request_context(
                        path=request_path,
                        method=method,
                        data=body or None,
                    ):
                        svm_set.add(waf.collect_payload_only())
                        bert_set.add(waf.normalize(waf.collect_transformer_data()))

                for field in ("payload", "text", "ml_payload", "actual_payload"):
                    value = str(row.get(field) or "").strip()
                    if value:
                        svm_set.add(waf.normalize(value))
                        bert_set.add(waf.normalize(value))
    return svm_set, bert_set, checked


def audit_dataset(rows_by_split):
    seen_svm = defaultdict(list)
    seen_bert = defaultdict(list)
    seen_template = {}
    seen_scenario = {}
    scenario_labels = defaultdict(set)
    template_labels = defaultdict(set)
    conflicts = []
    duplicates = {"svm": [], "distilbert": []}
    counts = {}

    representations = {"svm": {}, "distilbert": {}}
    for split, rows in rows_by_split.items():
        labels = Counter()
        split_svm = set()
        split_bert = set()
        for row in rows:
            label = int(row["classification"])
            labels[label] += 1
            scenario_labels[row["scenario_group"]].add(label)
            template_labels[row["template_group"]].add(label)
            svm, bert = runtime_representations(row)
            split_svm.add(svm)
            split_bert.add(bert)
            seen_svm[svm].append((split, label, row["request_id"], row["scenario_group"]))
            seen_bert[bert].append((split, label, row["request_id"], row["scenario_group"]))

            prior_template = seen_template.setdefault(row["template_group"], split)
            if prior_template != split:
                conflicts.append({
                    "type": "template_leakage",
                    "template_group": row["template_group"],
                    "partitions": [prior_template, split],
                })
            prior_scenario = seen_scenario.setdefault(row["scenario_group"], split)
            if prior_scenario != split:
                conflicts.append({
                    "type": "scenario_leakage",
                    "scenario_group": row["scenario_group"],
                    "partitions": [prior_scenario, split],
                })

        counts[split] = {
            "requests": len(rows),
            "scenario_groups": len({
                row["scenario_group"] for row in rows
            }),
            "benign": labels[0],
            "malicious": labels[1],
        }
        representations["svm"][split] = split_svm
        representations["distilbert"][split] = split_bert

    invalid_scenarios = [
        scenario
        for scenario, labels_set in scenario_labels.items()
        if labels_set != {0, 1}
    ]
    if invalid_scenarios:
        conflicts.append({
            "type": "scenario_pair_integrity",
            "scenario_groups": invalid_scenarios,
        })

    for representation, occurrences in seen_svm.items():
        if len(occurrences) > 1:
            labels = {item[1] for item in occurrences}
            duplicates["svm"].append({
                "representation": representation,
                "representation_sha256": sha256(representation),
                "label_conflict": len(labels) > 1,
                "occurrences": [
                    {
                        "partition": item[0],
                        "classification": item[1],
                        "request_id": item[2],
                        "scenario_group": item[3],
                    }
                    for item in occurrences
                ],
            })

    for representation, occurrences in seen_bert.items():
        if len(occurrences) > 1:
            labels = {item[1] for item in occurrences}
            duplicates["distilbert"].append({
                "representation": representation,
                "representation_sha256": sha256(representation),
                "label_conflict": len(labels) > 1,
                "occurrences": [
                    {
                        "partition": item[0],
                        "classification": item[1],
                        "request_id": item[2],
                        "scenario_group": item[3],
                    }
                    for item in occurrences
                ],
            })

    cross_svm = {}
    cross_bert = {}
    pair_names = (
        ("train", "validation"),
        ("train", "locked_test"),
        ("validation", "locked_test"),
    )
    for left, right in pair_names:
        cross_svm[f"{left}::{right}"] = sorted(
            representations["svm"][left] & representations["svm"][right]
        )
        cross_bert[f"{left}::{right}"] = sorted(
            representations["distilbert"][left]
            & representations["distilbert"][right]
        )

    csic_svm, csic_bert = csic_representations()
    v2_svm, v2_bert = supplement_representations(V2_DIR)
    historical_svm, historical_bert, historical_checked = (
        historical_representations()
    )

    candidate_svm = set().union(*representations["svm"].values())
    candidate_bert = set().union(*representations["distilbert"].values())

    csic_overlap = sorted(
        (candidate_svm & csic_svm) | (candidate_bert & csic_bert)
    )
    v2_overlap = sorted(
        (candidate_svm & v2_svm) | (candidate_bert & v2_bert)
    )

    historical_overlap = sorted(
        (candidate_svm & historical_svm)
        | (candidate_bert & historical_bert)
    )
    approved_mobile = "mobile"
    historical_exception = [
        value for value in historical_overlap
        if value == approved_mobile
    ]
    historical_overlap_other = [
        value for value in historical_overlap
        if value != approved_mobile
    ]

    exact_expected = {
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
    exact_results = {}
    exact_ok = True
    for name, (expected_svm, expected_bert) in exact_expected.items():
        exact_results[name] = {
            "svm": expected_svm,
            "svm_sha256": sha256(expected_svm),
            "distilbert": expected_bert,
            "distilbert_sha256": sha256(expected_bert),
            "partition": "locked_test",
        }
        exact_ok &= (
            expected_svm in representations["svm"]["locked_test"]
            and expected_bert in representations["distilbert"]["locked_test"]
        )
        for split in ("train", "validation"):
            exact_ok &= expected_svm not in representations["svm"][split]
            exact_ok &= expected_bert not in representations["distilbert"][split]

    return {
        "counts": counts,
        "seen_svm": seen_svm,
        "seen_bert": seen_bert,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "cross_svm": cross_svm,
        "cross_bert": cross_bert,
        "csic_overlap": csic_overlap,
        "v2_overlap": v2_overlap,
        "historical_overlap": historical_overlap,
        "historical_overlap_other": historical_overlap_other,
        "historical_exception": historical_exception,
        "historical_checked": historical_checked,
        "exact_results": exact_results,
        "exact_ok": exact_ok,
    }


def problems_from_audit(audit):
    problems = []
    expected = {
        "train": (1080, 540, 540),
        "validation": (360, 180, 180),
        "locked_test": (360, 180, 180),
    }
    for split, (total, benign, malicious) in expected.items():
        counts = audit["counts"][split]
        if (
            counts["requests"] != total
            or counts["benign"] != benign
            or counts["malicious"] != malicious
        ):
            problems.append({
                "type": "partition_count",
                "partition": split,
                "actual": [
                    counts["requests"],
                    counts["benign"],
                    counts["malicious"],
                ],
                "expected": [total, benign, malicious],
            })

    if audit["counts"]["locked_test"]["scenario_groups"] != 180:
        problems.append({
            "type": "locked_scenario_group_count",
            "actual": audit["counts"]["locked_test"]["scenario_groups"],
            "expected": 180,
        })

    for representation_type in ("svm", "distilbert"):
        for duplicate in audit["duplicates"][representation_type]:
            problems.append({
                "type": "duplicate",
                "representation_type": representation_type,
                "detail": duplicate,
            })

    problems.extend(audit["conflicts"])

    for key, overlap in audit["cross_svm"].items():
        if overlap:
            problems.append({
                "type": "cross_partition_svm_overlap",
                "partitions": key,
                "representations": overlap,
            })
    for key, overlap in audit["cross_bert"].items():
        if overlap:
            problems.append({
                "type": "cross_partition_distilbert_overlap",
                "partitions": key,
                "representations": overlap,
            })
    if audit["csic_overlap"]:
        problems.append({
            "type": "csic_overlap",
            "representations": audit["csic_overlap"],
        })
    if audit["v2_overlap"]:
        problems.append({
            "type": "v2_overlap",
            "representations": audit["v2_overlap"],
        })
    if audit["historical_overlap_other"]:
        problems.append({
            "type": "historical_overlap_other_than_approved_mobile",
            "representations": audit["historical_overlap_other"],
        })
    if not audit["exact_ok"]:
        problems.append({
            "type": "exact_regression_coverage",
            "detail": audit["exact_results"],
        })
    return problems


def write_csvs(rows_by_split):
    protected_outputs = (
        "train.csv",
        "validation.csv",
        "locked_test.csv",
        "dataset_manifest.json",
        "duplicate_report.json",
        "leakage_report.json",
        "validation_summary.json",
    )
    existing = [
        name for name in protected_outputs
        if (OUTPUT_DIR / name).exists()
    ]
    if existing:
        raise RuntimeError(
            "Refusing to overwrite existing v3 outputs: "
            + ", ".join(existing)
        )
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    for split, rows in rows_by_split.items():
        rng.shuffle(rows)
        with (OUTPUT_DIR / f"{split}.csv").open(
            "w", encoding="utf-8", newline=""
        ) as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            for row in rows:
                writer.writerow({field: row[field] for field in FIELDS})


def write_reports(rows_by_split, audit, problems):
    status = "passed" if not problems else "rejected"

    duplicate_report = {
        "status": status,
        "seed": SEED,
        "within_partition_duplicates": {
            "svm": audit["duplicates"]["svm"],
            "distilbert": audit["duplicates"]["distilbert"],
        },
        "cross_partition_duplicates": {
            "svm": audit["cross_svm"],
            "distilbert": audit["cross_bert"],
        },
        "label_conflicts": [
            duplicate
            for representation_type in ("svm", "distilbert")
            for duplicate in audit["duplicates"][representation_type]
            if duplicate["label_conflict"]
        ],
        "resolved_duplicates": [],
        "problems": problems,
    }

    leakage_report = {
        "status": status,
        "seed": SEED,
        "cross_partition_overlap": {
            "svm": audit["cross_svm"],
            "distilbert": audit["cross_bert"],
        },
        "template_leakage": [
            conflict
            for conflict in audit["conflicts"]
            if conflict["type"] == "template_leakage"
        ],
        "scenario_leakage": [
            conflict
            for conflict in audit["conflicts"]
            if conflict["type"] == "scenario_leakage"
        ],
        "csic_overlap": [
            {"representation": value, "representation_sha256": sha256(value)}
            for value in audit["csic_overlap"]
        ],
        "v2_overlap": [
            {"representation": value, "representation_sha256": sha256(value)}
            for value in audit["v2_overlap"]
        ],
        "historical": {
            "checked_csv_rows": audit["historical_checked"],
            "approved_exception": {
                "exact_svm_representation": "mobile",
                "sha256": sha256("mobile"),
                "allowed": True,
                "documented_in": str(
                    HISTORICAL_AUDIT.relative_to(ROOT)
                ),
            },
            "exception_matches": [
                {"representation": value, "representation_sha256": sha256(value)}
                for value in audit["historical_exception"]
            ],
            "other_overlap": [
                {"representation": value, "representation_sha256": sha256(value)}
                for value in audit["historical_overlap_other"]
            ],
        },
        "exact_regression_cases": audit["exact_results"],
        "problems": problems,
    }

    template_groups = sorted({
        row["template_group"]
        for rows in rows_by_split.values()
        for row in rows
    })
    scenario_groups = sorted({
        row["scenario_group"]
        for rows in rows_by_split.values()
        for row in rows
    })

    manifest = {
        "dataset_version": "query_false_positive_v3",
        "seed": SEED,
        "dataset_type": "curated synthetic, paired benign/malicious regression scenarios",
        "label_mapping": {"0": "benign", "1": "malicious"},
        "source": "curated_synthetic",
        "schema": FIELDS,
        "counts": audit["counts"],
        "template_groups": template_groups,
        "scenario_groups": {
            "total_unique": len(scenario_groups),
            "locked_test": audit["counts"]["locked_test"]["scenario_groups"],
        },
        "exact_regression_cases": audit["exact_results"],
        "historical_overlap_exception": {
            "exact_svm_representation": "mobile",
            "sha256": sha256("mobile"),
            "allowed": True,
            "all_other_historical_overlaps_rejected": True,
        },
        "normalized_representation_provenance": {
            "svm": "waf.collect_payload_only()",
            "distilbert": "waf.normalize(waf.collect_transformer_data())",
        },
        "dataset_provenance": {
            "base": "Generated for v3 benign regression correction",
            "csic": str(CSIC_PATH.relative_to(ROOT)),
            "v2": str(V2_DIR.relative_to(ROOT)),
            "historical_audit": str(HISTORICAL_AUDIT.relative_to(ROOT)),
        },
        "split_method": (
            "Namespaced template-family split: v3::train-t00, "
            "v3::train-t01, v3::train-t02; v3::val-t03; "
            "v3::locked-t04."
        ),
        "unique_svm_inputs": len(audit["seen_svm"]),
        "unique_distilbert_inputs": len(audit["seen_bert"]),
    }

    validation_summary = {
        "status": status,
        "partition_counts": audit["counts"],
        "total_rows": sum(
            counts["requests"] for counts in audit["counts"].values()
        ),
        "total_benign": sum(
            counts["benign"] for counts in audit["counts"].values()
        ),
        "total_malicious": sum(
            counts["malicious"] for counts in audit["counts"].values()
        ),
        "all_schema_columns_present": True,
        "locked_scenario_groups": audit["counts"]["locked_test"]["scenario_groups"],
        "exact_cases_locked_only": audit["exact_ok"],
        "duplicate_count": (
            len(audit["duplicates"]["svm"])
            + len(audit["duplicates"]["distilbert"])
        ),
        "label_conflict_count": len([
            duplicate
            for representation_type in ("svm", "distilbert")
            for duplicate in audit["duplicates"][representation_type]
            if duplicate["label_conflict"]
        ]),
        "template_leakage_count": len([
            conflict
            for conflict in audit["conflicts"]
            if conflict["type"] == "template_leakage"
        ]),
        "csic_overlap_count": len(audit["csic_overlap"]),
        "v2_overlap_count": len(audit["v2_overlap"]),
        "historical_exception_count": len(audit["historical_exception"]),
        "historical_overlap_other_count": len(audit["historical_overlap_other"]),
        "problems": problems,
    }

    (OUTPUT_DIR / "dataset_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    (OUTPUT_DIR / "duplicate_report.json").write_text(
        json.dumps(duplicate_report, indent=2) + "\n", encoding="utf-8"
    )
    (OUTPUT_DIR / "leakage_report.json").write_text(
        json.dumps(leakage_report, indent=2) + "\n", encoding="utf-8"
    )
    (OUTPUT_DIR / "validation_summary.json").write_text(
        json.dumps(validation_summary, indent=2) + "\n", encoding="utf-8"
    )


def generate():
    rows_by_split = {
        "train": [],
        "validation": [],
        "locked_test": [],
    }
    serial = [0]

    for template in (0, 1, 2):
        for family_index, family in enumerate(ATTACK_FAMILIES):
            for variant in range(30):
                context = CONTEXTS[
                    (family_index * 30 + variant + template)
                    % len(CONTEXTS)
                ]
                rows_by_split["train"].extend(
                    pair_rows(
                        "train",
                        template,
                        family,
                        context,
                        variant,
                        serial,
                    )
                )

    for family_index, family in enumerate(ATTACK_FAMILIES):
        for variant in range(30):
            context = CONTEXTS[
                (family_index * 30 + variant + 3) % len(CONTEXTS)
            ]
            rows_by_split["validation"].extend(
                pair_rows(
                    "validation",
                    3,
                    family,
                    context,
                    variant,
                    serial,
                )
            )

    locked_rows = []
    serial_locked = [serial[0]]
    add_exact_locked_cases(locked_rows, serial_locked)
    serial[0] = serial_locked[0]

    generic_count = 0
    while generic_count < 173:
        family_index = generic_count % len(ATTACK_FAMILIES)
        family = ATTACK_FAMILIES[family_index]
        variant = (generic_count // len(ATTACK_FAMILIES)) % 30
        context = CONTEXTS[
            (generic_count * 5 + family_index) % len(CONTEXTS)
        ]
        locked_rows.extend(
            pair_rows(
                "locked_test",
                4,
                family,
                context,
                variant,
                serial,
            )
        )
        generic_count += 1

    rows_by_split["locked_test"] = locked_rows

    dataset_audit = audit_dataset(rows_by_split)
    problems = problems_from_audit(dataset_audit)
    if problems:
        raise RuntimeError(
            "V3 validation rejected the dataset:\n"
            + json.dumps(problems, indent=2)
        )

    write_csvs(rows_by_split)
    write_reports(rows_by_split, dataset_audit, problems)

    print(json.dumps({
        "status": "passed",
        "output_dir": str(OUTPUT_DIR),
        "counts": dataset_audit["counts"],
        "exact_regression_cases": dataset_audit["exact_results"],
        "historical_exception": dataset_audit["historical_exception"],
    }, indent=2))


if __name__ == "__main__":
    generate()
