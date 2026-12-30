# ATRDF Dataset 3: Compatibility and Supplementary Experiment Plan

## Scope

This is a read-only compatibility assessment and proposed protocol. It does not report a new model evaluation and makes no claim that ATRDF improves the WAF. The ATRDF counts below are from the prior inspection of `~/Downloads/ATRDF_dataset3/dataset_3_train.json`, summarized in [`atrdf_dataset_inspection.md`](../ATRDF_dataset3/atrdf_dataset_inspection.md). Project behavior and saved results were checked against the active source, training reports, and existing evaluation reports.

No adapter, merged dataset, new split, model, or evaluation was created for this report.

## 1. Existing architecture and CSIC baseline

### Request-time flow

The active Flask `before_request` hook in [`waf.py`](./waf.py) runs these stages:

1. **Request collection and normalization.** It collects path, raw query, body, request headers, and cookies. The rule-engine input is normalized by URL decoding, HTML unescaping, `%uXXXX` handling, and lowercasing.
2. **Rule engine.** [`rule_engine.py`](./rule_engine.py) evaluates the raw and normalized full-request strings. It includes signatures for injection and other attack markers. It is not a learned model and has no model artifact.
3. **Linear SVM.** Every non-empty payload is classified. The SVM input is query parameter `key=value` text plus the request body. It does not use path, method, headers, or response fields. Its fitted feature pipeline is character-level TF-IDF with 2–6 character n-grams and sublinear term frequency, followed by `LinearSVC(C=2, class_weight="balanced")`.
4. **Selective DistilBERT.** The model input contains query `key=value` text, body, path, and method; it is normalized before tokenization and truncated to 128 tokens. It runs only on rule/SVM disagreement: `(rule_score > 0 and SVM == 0)` or `(rule_score == 0 and SVM == 1)`. When invoked, the final ML prediction is positive if either SVM or DistilBERT predicts malicious.
5. **Fusion and response.** A positive fused ML prediction contributes `ML_SCORE = 5`; the total risk score is rule score plus ML score. The active `BLOCK_THRESHOLD = 5`; scores at or above it return HTTP 403. Thus a positive ML decision alone reaches the current blocking threshold.

The Streamlit dashboard in [`dashboard.py`](./dashboard.py) reads the Flask WAF log for monitoring; it is not part of classifier training or inference.

### CSIC data and model artifacts

The primary input is [`data/csic_database.csv`](./data/csic_database.csv). It is a CSV with request fields such as `URL`, `Method`, `content`, HTTP headers, and integer `classification`. The established convention is `0 = benign/Normal`, `1 = malicious`. The training code validates those integer labels.

| Component | Current active artifact or implementation | Request representation |
|---|---|---|
| Rules | [`rule_engine.py`](./rule_engine.py) | Normalized/raw path, query, body, headers, and cookies collected by Flask |
| Linear SVM | [`transformer/payload_experiment/structured_model/`](./transformer/payload_experiment/structured_model/) | Query names/values and body; char TF-IDF 2–6; LinearSVC |
| DistilBERT | [`transformer/runtime_distilbert/`](./transformer/runtime_distilbert/) | Query names/values, body, path, method; normalized and tokenized |

These are the active paths referenced by `waf.py`; the versioned `candidate_models/` directories are not active artifacts.

### Training/runtime preprocessing and existing evaluation

The CSIC SVM helper in [`train_csic.py`](./train_csic.py) parses query pairs, appends the body, URL-decodes, and lowercases. Runtime obtains parsed values through Flask `request.args`, appends the body, then decodes and lowercases. DistilBERT training assembles query, body, path, and method and normalizes them; runtime assembles those same categories from the Flask request and normalizes them.

The saved verification report documents a narrow DistilBERT parity difference for 17 malformed embedded-URL validation rows: training-helper and Flask/Werkzeug request-target parsing produced different path text. The prediction remained malicious for both forms in each case, and the saved 1,088-request common test recorded no parity mismatch. This does not establish that every possible input is preprocessing-identical; a future ATRDF loader must be checked against actual runtime inputs.

Saved component training reports use different grouped CSIC partitions: the SVM report covers 19,002 training and 4,757 held-out payload/label pairs; DistilBERT covers 15,045 train, 5,016 validation, and 5,016 test text/label pairs. The integrated evaluation uses a leakage-controlled common intersection of **1,088 requests** (436 benign, 652 malicious), and derives the hybrid prediction from the actual Flask outcome (`HTTP 403 = blocked`). The threshold-5 result in [`csic_common_holdout_summary_threshold_5.json`](./evaluation_report/hybrid_complete_csic/threshold_5_test/csic_common_holdout_summary_threshold_5.json) is the previously saved result: TP=640, TN=436, FP=0, FN=12; 98.90% accuracy, 98.16% malicious recall, and 0.00% observed FPR. It is historical CSIC evidence, not an ATRDF result.

That common holdout has already been evaluated and reused for prior project work. It must not be described as a never-before-seen test for a new ATRDF candidate. Existing historical 120-request, extended, synthetic supplemental, and independent-test results also remain separate from CSIC and ATRDF.

## 2. ATRDF compatibility assessment

The inspected ATRDF file is a 144,500-record JSON array whose records have nested `request` and `response` objects. Unlike the CSIC CSV, it has no top-level `classification` field. The optional `request.Attack_Tag` carries an attack category; upstream documentation defines benign as label 0 and malware as label 1. The project loaders do not accept this nested JSON directly.

| ATRDF field | Potential project mapping | Important restriction |
|---|---|---|
| `request.method` | CSIC-style `Method`; DistilBERT method feature | Preserve the actual request method |
| `request.url` | Parse path and query; CSIC-style `URL` | It is an absolute HTTP URL; WAF inference receives a request target/path, not an absolute URL |
| URL query pairs | SVM and DistilBERT `key=value` features | Preserve blank and repeated parameters and runtime decoding semantics |
| `request.body` | CSIC-style `content`; SVM and DistilBERT input | Empty bodies are common; avoid treating absent tag or response status as a substitute |
| `request.headers` | Available for WAF collection/rule analysis | Neither learned classifier's current input representation includes headers |
| `request.Attack_Tag` | Derive `classification` 0/1; optional separate attack-type target | Missing tag means benign per upstream label convention; validate tag values explicitly |
| `response.*` | No request-time feature mapping | Exclude response status, headers, and body from model inputs; these are unavailable when classifying the incoming request and can leak outcome information |

The rule layer sees request headers/cookies because the live middleware joins them into its inspection text. SVM and DistilBERT do not use those fields. Consequently, retaining ATRDF headers in storage does not imply that they should be added to either classifier.

No content-level cross-dataset or historical-evaluation overlap audit has been run for ATRDF in this planning task. Any future candidate must be checked for exact and normalized overlaps with CSIC, saved evaluation rows, and other supplementary corpora before partitioning or fitting.

## 3. Benign traffic coverage and relevance to observed false positives

### Useful additional variation

ATRDF contains 128,384 benign and 16,116 malicious records. Among benign records, 71,870 have query parameters; there are 73,914 distinct raw parameter/value pairs and 28,450 distinct raw `id` values. The exact `id` query name occurs 31,171 times in benign traffic and 452 times in malicious traffic. Thus the dataset adds meaningful benign variation for an ordinary identifier parameter, while also showing that `id` is not an exclusively benign feature.

Benign and malicious records share some query names: for example, `username` and `password` each occur 10,116 times in benign and 1,662 times in malicious records. Some endpoint paths are also shared across classes, including `/orders/check/exists`, `/orders/get/country`, and `/login/user`. These overlaps can support learning benign/malicious distinctions within common request structures, but they do not guarantee balanced or paired examples for every parameter/value pattern.

### Request-shape imbalance and target-case coverage

| Request property | Benign | Malicious |
|---|---:|---:|
| GET | 123,178 | 14,499 |
| POST | 5,206 | 1,617 |
| Empty body | 123,178 | 16,116 |
| Non-empty body | 5,206 | 0 |
| Query-bearing request | 71,870 | 7,432 |
| Distinct lowercased paths | 14,705 | 389 |

All 5,206 benign POST requests have non-empty bodies; all malicious records have empty bodies, including the 1,617 POST requests. This strong body/method-label association is a material dataset artifact and does not represent the full range of real application traffic. The unique-path counts are also affected by repeated records and payload-bearing paths. These distributions argue for stratified, group-aware evaluation and explicit per-method analysis, not a random row split alone.

### Previously observed false-positive patterns

Exact case-insensitive paths `/products`, `/search`, and `/profile` do not occur in the inspected file. The exact query keys `q`, `name`, and `category` also do not occur in any parsed URL. The exact `id` key does occur extensively in benign records, but the particular `/products?id=10` request and product route are not represented. `username` occurs, but it is not the same key as `name`.

Therefore, ATRDF can add ordinary benign `id` traffic and other API parameter/value examples, but it **does not directly cover** the three absent query names or the reported product/search/profile routes. It cannot establish how the WAF would classify any of the four reported requests. No new predictions or classifications were made in this report.

## 4. Data-quality assessment

- **Duplicates:** the inspection found 14,826 repeated occurrences of exact request signatures (with attack tag included), 14,808 repeated exact full request/response records, and 129,674 unique request signatures. Identical request content excluding `Attack_Tag` had no conflicting binary labels in the inspected file. Repeats must be grouped before any split to prevent leakage and inflated scores.
- **Labels:** `request.Attack_Tag` is absent on 128,384 records and is interpreted as benign under upstream documentation. Seven recognized tags account for all 16,116 tagged records. The field is optional rather than an explicit binary label, so a loader should accept only absent-as-benign and the known tag set; unexpected values should fail validation instead of receiving a default.
- **Malformed/incomplete data:** the read-only parser found no invalid JSON objects; request/response objects, URL, method, header dictionaries, and string bodies were present in the inspected records. Empty request bodies are legitimate and common, not missing data.
- **Class imbalance:** 88.85% benign / 11.15% malicious. Accuracy alone is insufficient.
- **Attack categories:** XSS 3,335; Cookie Injection 3,250; SQL Injection 3,181; Log Forging 1,627; RCE 1,593; LOG4J 1,568; Directory Traversal 1,562.
- **Potential contamination:** exact duplicates within ATRDF are confirmed. Cross-overlap with CSIC, prior WAF test data, and prior supplemental corpora has not been checked. Route/value templates may also be near duplicates even when the full record differs.

Recommended data policy: preserve the original JSON read-only; validate schema and labels strictly; redact or protect cookie/header values; canonicalize request input without using response content; deduplicate or group identical inputs; manually review near-duplicate/template group rules; then split groups before any fitting. Keep source file hashes, split manifests, and exclusion counts for reproducibility.

## 5. Licensing and attribution

The upstream ATRDF repository has a `CITATION.cff` and README citation instructions, but GitHub reports no declared repository licence and no root `LICENSE` file was found. **Reuse permission is not established by the available metadata.** Citation does not grant permission. Written clarification from dataset maintainers is a prerequisite before using ATRDF in a model-training experiment or redistributing derived/raw examples.

If permission is granted, attribute the source as specified upstream, including:

> Lavian, Shmuel, and Ariel University, Ariel Cyber Innovation Center (ACIC). “The API Traffic Research Dataset Framework (ATRDF).” 2023. https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge

Also identify the Cisco–Ariel University API Security Detection Challenge and cite the upstream `CITATION.cff`. Do not publish raw request headers or values that may contain cookies or credentials.

## 6. Proposed separate experiment methodology

This protocol is conditional on resolving licensing and split provenance. It does not change the current WAF.

### Phase A: freeze and document the baseline

1. Record hashes and versions for the active SVM model/vectorizer, DistilBERT model/tokenizer, rule implementation, and evaluation inputs.
2. Freeze `BLOCK_THRESHOLD = 5`, `ML_SCORE = 5`, rule behavior, selective invocation condition, and OR-based fusion. Store no candidate in the active artifact directories.
3. Keep existing CSIC reports and predictions immutable. Treat the existing 1,088-row common holdout as a previously used historical reference, not a fresh test for candidate selection.
4. Preserve the original ATRDF JSON. Any prepared rows/manifests, if later approved, belong in a new versioned experiment directory; do not rewrite or merge the source datasets.

### Phase B: verify provenance, labels, and input parity

1. Resolve the upstream train/test/validation instructions and obtain a permitted labeled test source if one exists. The local file inspected here is named `dataset_3_train.json`; do not assume it is an official independent test set.
2. Validate the required nested fields, methods, `Attack_Tag` values, and absent-tag-as-benign mapping. Keep response information out of classifier features.
3. Parse the absolute URL into a request path and query representation, and map method/body explicitly. Ensure the resulting SVM and DistilBERT input strings match what the live Flask middleware constructs. Test percent encoding, plus signs, blank/repeated parameters, malformed URLs, and empty bodies using parity checks only.
4. Audit exact and normalized input overlap with all CSIC train/validation/test groups and historical evaluation/supplemental inputs. Resolve any overlaps before the test manifest is locked.

### Phase C: create grouped partitions

1. Prefer an upstream-authorized labeled test set that is independent of the training archive. If none is available, reserve an internal group-held-out partition from the labeled training file and label it accurately as an **internal ATRDF holdout**, not an official test.
2. Canonicalize the request-only model input and group exact duplicate requests together. Also group related variants by reviewed endpoint/parameter/attack-template families where possible; the dataset has no explicit scenario identifier, so document grouping limitations.
3. Assign groups—not individual rows—to disjoint training, validation, and locked-test partitions. Stratify by benign/malicious label and retain attack-category, HTTP-method, and body-presence counts in each partition. Check that no exact input, duplicate group, or derived template crosses partitions.
4. Keep ATRDF locked-test labels inaccessible to training, checkpoint selection, threshold/fusion changes, and model selection. Do not use the unlabeled validation submission file as ground truth.

### Phase D: train an isolated candidate

1. Train new candidate artifacts in a new versioned directory; do not overwrite or promote the active CSIC models.
2. Use the same CSIC training groups/hyperparameters and same model architecture as the baseline, adding only the authorized ATRDF training partition. Fit a new SVM vectorizer on the candidate training data and fine-tune a new DistilBERT instance from the same documented base checkpoint. Keep validation data out of fitting.
3. Do not retrain or alter the rule engine. Load the baseline and candidate models separately into an evaluation harness that exercises the existing Flask decision path without editing `waf.py`.
4. Use validation data only for checkpoint/experiment selection. Do not change active thresholds, ML score, rule weights, or fusion policy in this first candidate comparison.

### Phase E: one-time locked comparison

On the identical locked ATRDF request set, run:

- **Baseline:** existing frozen CSIC-only active models and unchanged rule/fusion settings.
- **Candidate:** new CSIC-plus-ATRDF candidate models, same request rows and unchanged rule/fusion settings.

Measure component-level outputs separately, but derive the hybrid prediction only from the complete integrated middleware decision (HTTP 403 means WAF blocked). Do not infer hybrid results by combining or averaging component confusion matrices.

Keep ATRDF results separate from CSIC. The saved 1,088-request CSIC common holdout can be used only as a clearly labeled secondary historical regression comparison; it has already been evaluated in prior work. If a publication claim requires a new untouched CSIC test, reserve a new independent labeled CSIC/production-like sample set that was excluded from all training, validation, threshold selection, and prior development decisions. Do not tune on the prior test outcomes.

## 7. Evaluation metrics and comparison methodology

Use malicious as the positive class and publish sample counts and both class supports. For each classifier component and the complete hybrid report:

- Accuracy, precision, malicious recall, F1-score.
- TP, TN, FP, FN and confusion matrix in `[[TN, FP], [FN, TP]]` order.
- False-positive rate `FP / (FP + TN)`.
- False-negative rate `FN / (FN + TP)`.
- Per-class precision/recall/F1 and attack-category results where support allows.
- Mean, median, minimum, maximum, and 95th percentile latency, with sample count.

Report both model inference latency and end-to-end WAF latency if safely instrumentable. State hardware/device, software versions, warm-up policy, synchronization, and whether loading/logging is included. Run baseline and candidate on the same machine and same ordered requests. Record selective DistilBERT invocation count/rate and outcomes; it is part of latency and hybrid behavior.

Report separate tables for:

1. ATRDF locked test: baseline vs candidate.
2. CSIC: existing historical baseline results, and any explicitly secondary regression result.
3. Component predictions vs actual final hybrid HTTP outcomes.

Never pool ATRDF and CSIC samples into one accuracy or confusion matrix. Never present the existing synthetic query supplement, historical 120-request test, or extended evaluation as ATRDF or CSIC.

## 8. Risk assessment

| Risk | Evidence / implication | Mitigation |
|---|---|---|
| Distribution shift | ATRDF is API traffic; the current WAF's primary corpus is CSIC 2010 web traffic. | Report dataset-specific results; use application-relevant external traffic before production claims. |
| Incomplete coverage of observed false positives | Benign `id` occurs, but `q`, `name`, `category`, and all three application routes are absent. | Add no blanket whitelist; use reviewed labeled application traffic if available and retain paired malicious analogues. |
| Request-shape shortcuts | Every malicious record has an empty body; all benign POST records have non-empty bodies. | Report method/body-stratified metrics; examine errors and avoid interpreting high aggregate scores as robust generalization. |
| Label misinterpretation | Binary label is derived from optional nested `Attack_Tag`, not a stored integer. | Strictly validate known tags and absent-tag semantics against official documentation. |
| Duplicate/near-duplicate leakage | 14,826 repeated request-signature occurrences are present. | Group duplicates and reviewed related templates before splitting; audit cross-corpus overlap. |
| Increased false positives or reduced recall | Adding data can shift SVM boundaries or DistilBERT representations; the hybrid blocks on either ML-positive result at threshold 5. | Keep decision policy frozen; evaluate FP and FN separately on locked data before considering deployment. |
| Preprocessing mismatch | Absolute ATRDF URLs differ from Flask request targets; prior CSIC verification found a malformed-URL parity exception. | Compare the candidate's exact training strings with runtime-constructed strings before fitting and inference evaluation. |
| Licence uncertainty | No licence declaration or LICENSE file was found. | Obtain written reuse permission; cite regardless, but do not treat citation as permission. |
| Sensitive request data | Headers include Cookie/Set-Cookie and may contain session-like values. | Restrict access, redact logs/examples, and do not publish raw records. |

## 9. Final recommendation

**Recommendation: Suitable only for limited research exploration at present.**

ATRDF has useful benign query and parameter-value diversity, including substantial benign `id` traffic, and has labels and request fields that can be mapped to the WAF's existing representations without changing the architecture. However, it does not cover the exact `q`, `name`, or `category` names or the reported application routes; it has strong body/method and path-distribution artifacts, many duplicate requests, and no declared reuse licence. It therefore cannot yet support a claim that the known false positives will be corrected or that malicious detection will be maintained.

If the maintainers grant reuse permission, the dataset can be considered for a **separate, versioned supplementary candidate experiment** under the protocol above. This is not approval to modify or activate models.

## 10. Prerequisites before implementation

1. Obtain and retain explicit clarification/permission for research training use and any redistribution of derived artifacts or examples.
2. Confirm upstream partition provenance and whether a labeled independent Dataset 3 test set is available.
3. Review `Attack_Tag` semantics and a sample of benign/malicious labels; implement strict validation only after approval.
4. Define and review canonicalization and grouping rules for duplicates, near-duplicates, attack templates, and endpoint families.
5. Perform a documented overlap audit against the complete CSIC corpus and all prior evaluation data before partition assignment.
6. Pre-register and lock train/validation/test group manifests; reserve final labels from selection.
7. Specify request-only feature construction and prove training/runtime input parity, excluding all response fields.
8. Agree on a candidate-only artifact directory, fixed model settings, comparison test suites, latency methodology, and stop criteria.
9. Preserve the active models, tokenizer/vectorizer, rule engine, threshold, fusion logic, historical CSIC results, and prior evaluation reports.
10. Obtain the user's explicit approval before any future dataset conversion, split file generation, model training, artifact writing, or evaluation run.

## Preservation confirmation

This task created only this planning report. No source files, datasets, model artifacts, thresholds, decision logic, or existing evaluation results were modified. No adapter was written, datasets were not merged, and no model was trained or evaluated.
