# Confidence-Aware Hybrid WAF: Research Decision and Data Acquisition Plan

**Date:** 2026-12-25  
**Status:** Planning only. No data was collected, generated, labeled, converted, or split for this plan.

## 1. Executive decision

**Decision: proceed with readiness work and authorized data-source planning; do not begin calibration, policy selection, or independent evaluation yet.**

The source is sufficiently understood to plan a separate candidate experiment. However:

- The CSIC training convention is `0 = benign/Normal`, `1 = malicious`; the exact mapping of the active DistilBERT weight file remains **UNVERIFIED** because its config has no explicit class map and no immutable manifest binds the weights to the training report.
- No reviewed, labeled, representative target-application dataset or new independent locked test set is documented.
- The current model provenance lacks a complete training/artifact manifest and exact original training environment.
- CSIC validation/test evidence and the synthetic query supplement have already been used; neither is a fresh calibration or final-test resource.
- ATRDF Dataset 3 reuse permission remains unresolved, and its request distribution does not directly cover the reported routes and parameter names.

The first next task should be an **authorization and data-governance decision with the target application owner/data steward**: identify an approved development/staging source, confirm permitted request fields and retention, and agree on an anonymization and labeling process. Do not capture traffic until this is approved. In parallel, request the original DistilBERT export/training manifest so its artifact identity and class mapping can be resolved without loading weights or running inference.

## 2. Current readiness assessment

The underlying evidence and limitations are summarized in the existing [readiness audit](./confidence_aware_fusion_readiness_audit.md) and [experimental protocol](./confidence_aware_fusion_experimental_protocol.md).

| Activity | Status | Basis |
|---|---|---|
| Plan the separate research design | **READY** | Active inputs, selector, risk arithmetic, known errors, and prior test limitations are documented. |
| Acquire target-application request data | **READY AFTER AUTHORIZATION** | No suitable reviewed application capture is documented. Obtain owner approval, privacy review, safe environment, and a documented label process first. |
| Resolve model/artifact provenance | **READY AFTER RECORDS ARE OBTAINED** | Current SHA-256 fingerprints exist, but no hash-bound run manifest, full training environment, or immutable DistilBERT base revision is recorded. |
| Confirm active DistilBERT class-index mapping | **UNVERIFIED** | Training convention implies output index 0 benign and index 1 malicious; the active config omits `id2label`/`label2id`, and this audit did not load weights or run inference. Request training/export metadata. |
| SVM margin calibration | **NOT READY** | Runtime exposes a signed score, but no new independent calibration set or error-conditioned margin analysis exists. |
| DistilBERT probability calibration | **NOT READY** | Runtime discards probabilities after argmax; the active artifact mapping is unverified; no new calibration data exists. |
| Uncertainty escalation and fusion selection | **NOT READY** | Requires verified artifact mapping, calibrated outputs, new policy-selection validation data, and pre-registered operating criteria. |
| Independent baseline-versus-candidate evaluation | **NOT READY** | No new representative locked test is documented. The historical CSIC common test and synthetic supplement are already used; ATRDF permission is unresolved. |

The existing source also confirms that merely making extra DistilBERT calls while retaining OR fusion will not veto a rule-negative/SVM-positive false positive. A candidate intended to change those decisions must explicitly permit confidence-aware fusion to affect the ML decision, while leaving the active WAF unchanged.

## 3. Data acquisition strategy

### 3.1 Prioritized authorized sources

1. **Application-owned development or staging environment — preferred.** Work with the application owner to capture representative requests from approved normal workflows. Add security-reviewed malicious variants only in an isolated environment with authorization; do not send test attacks to production.
2. **Consented and privacy-reviewed application logs.** Use only with explicit organizational authorization, a documented purpose, data minimization, retention limits, and review by the appropriate privacy/security owner. Logs must be sanitized before researchers access them.
3. **Curated research datasets with explicit reuse permission.** Record the license/permission, dataset version, provenance, label semantics, and domain mismatch. Such a corpus may supplement analysis, but does not replace application-specific validation or independent testing unless it is demonstrably representative.

### 3.2 Required coverage

The collection plan should capture the request fields needed to reconstruct the existing request-time representations:

- method and request path/route family;
- raw query and parameter key/value pairs, including repeated, blank, and encoded parameters where present;
- body and content type, covering empty and non-empty bodies and normal application formats;
- only the headers/cookies needed to exercise rule behavior, with secrets removed before research access.

Do not use response status/body as classifier features. Record them, if authorized, only as operational context or separate label-review evidence; prevent them from leaking into request-time model inputs.

Build two clearly separated views of the data:

- **Representative traffic sample:** benign and malicious prevalence should reflect the intended operating domain as closely as the collection permits. Report the observed class proportions and collection window; do not infer production rates from a balanced challenge set.
- **Matched challenge sample:** pair ordinary benign requests with malicious variants using comparable routes, methods, parameter names, and body structures. This tests discrimination under similar request shapes but is not a prevalence estimate.

Include multiple routes, methods, query patterns, values, and request-body forms. Review labels with an application owner/security reviewer; define benign as authorized ordinary application use and malicious as a reviewed security-relevant request. Quarantine ambiguous labels rather than forcing a binary assignment.

### 3.3 Privacy, authorization, and provenance

Before collection, document:

- the data owner, authorization basis, approved environment, collection purpose, access list, retention/deletion period, and whether external sharing is prohibited;
- a redaction plan for credentials, cookies, authorization headers, personal data, tokens, and secrets. Keep no raw secrets in researcher-facing examples or logs;
- how redaction preserves the security-relevant structure required by the WAF, with a record of transformations and limits;
- collection software/version, time window, source application/version, labeler/reviewer, label rules, source hashes, and chain of custody.

These are proposed safeguards; no authorization, traffic capture, or label review has been performed for this plan.

## 4. ATRDF inclusion/exclusion decision

**Decision: exclude ATRDF from calibration, policy selection, and the independent application test unless written reuse permission is obtained and its role is separately approved.**

The existing ATRDF compatibility report records 144,500 requests: 128,384 benign and 16,116 malicious. Its useful benign `id` coverage does not establish that it will fix the observed false positives. The exact keys `q`, `name`, and `category` and routes `/products`, `/search`, and `/profile` are absent.

The dataset also has a material request-shape artifact: every malicious request has an empty body, while all 5,206 benign POST requests have non-empty bodies. It contains repeated request signatures, and its API traffic distribution differs from the target application. These patterns can produce shortcut learning or calibration that does not transfer.

The upstream repository has no declared reuse license in the inspected project report; citation alone does not establish permission. If written permission is later obtained, ATRDF may be considered as a **separate, clearly labeled supplementary source** after deduplication, overlap checks, label review, and request-shape stratification. Keep its results separate and do not use it as the sole application-specific calibration or final-test source.

## 5. Model and artifact provenance requirements

The readiness audit contains current SHA-256 fingerprints for the active SVM/vectorizer, DistilBERT files, tokenizer files, scripts, reports, and inspected datasets. Preserve that audit and its values. Before any future experiment:

1. Recompute hashes in the approved experiment environment and compare them to the audit snapshot; record any mismatch as a provenance change, not a silent replacement.
2. Create a manifest linking the active SVM model and vectorizer hashes to the exact training script revision, training report, dataset hash, labels, grouped split identifiers, and training environment.
3. Link the active DistilBERT weight/config/tokenizer hashes to the original training run, base-model identifier **and immutable revision**, training script revision, saved arguments, dataset hash, and split manifest.
4. Obtain explicit, non-inference evidence for DistilBERT output indices—such as the original export manifest or a signed training report that binds the checkpoint hash to label IDs. Until then, retain status **UNVERIFIED**; do not infer certainty from class names alone.
5. Record the SVM class ordering and polarity from trusted training/export metadata. Do not deserialize the SVM pickle under this read-only plan.
6. Record dependency versions in a reproducible lock/environment manifest. Current `requirements.txt` pins Flask and scikit-learn but not PyTorch or Transformers; the saved evaluation versions are not proof of the exact training environment.
7. Record repository commit plus dirty-worktree file hashes. The audit observed pre-existing modifications to `waf.py`, `train_csic.py`, and `transformer/train_csic_distilbert.py`; preserve these exact files and do not treat the Git commit alone as the inspected snapshot.

### Preprocessing evidence to retain

The SVM uses query `key=value` text plus body; DistilBERT uses query, body, path, and method. Training and runtime helpers are similar for ordinary CSIC inputs, but the saved verification report documents a path-text discrepancy for 17 malformed embedded-URL validation rows. Before a future candidate, compare the exact training-helper strings with the Flask request-time strings for ordinary, encoded, repeated/blank-parameter, and malformed inputs using a separately approved parity procedure. Do not use old test outcomes to tune preprocessing.

## 6. Experimental data separation plan

Keep the existing base models frozen. Use new, authorized, group-disjoint data for each future purpose:

| Data partition | Purpose | Separation requirements |
|---|---|---|
| **Base-model training (historical/frozen)** | Documents what the active models have already seen. | Do not add these rows to calibration, validation, or final-test evidence. Preserve existing artifacts and reports. |
| **Calibration** | Fit SVM margin calibration and DistilBERT logit calibration. | New labeled groups not used to fit the base models, select DistilBERT checkpoints, fit a fusion model, select policy, or test. |
| **Optional fusion fitting** | Fit a small fusion model if fixed probability combinations are insufficient. | Independent groups from calibration, policy validation, and final test. If omitted, use a pre-registered fixed fusion rule. |
| **Policy-selection validation** | Select escalation region, probability cutoffs, and operating point. | Group-disjoint from all fitting data and locked test. Use only for pre-registered policy comparison. |
| **Final locked test** | One-time paired baseline/candidate comparison after all decisions are frozen. | Newly collected independent request groups. Do not use historical CSIC or already-evaluated synthetic partitions as a pristine final test. |

### Grouping rules

- Keep exact duplicates together, including requests that become identical after the SVM or DistilBERT runtime preprocessing.
- Group normalized-equivalent encodings, related endpoint/template families, and near-duplicate payload variants according to a documented, versioned rule. Review possible conflicts rather than silently deduplicating across labels.
- Keep benign/malicious matched pairs and all variants derived from a shared template in one partition.
- Keep attack families and endpoint families from leaking across partitions where the goal is unseen-family/generalization evaluation. If a separate seen-route operational evaluation is also needed, label it separately and keep its related templates grouped.
- Stratify groups—not individual rows—by class, method, body status, and attack category where support allows. Record counts and any unavoidable imbalance.
- Audit overlaps against CSIC training inputs, the four known false-positive examples, the 12 historical false negatives, the synthetic query supplement, and any authorized external source before test lock.

No partitions should be created under this planning task.

## 7. Provisional acceptance criteria

No operating target is established by existing evidence. The numerical proposals below are **PROVISIONAL — REQUIRES RESEARCHER APPROVAL** and are not adopted thresholds. Approve or replace every value before calibration/validation outcomes are viewed; if they are not approved, the experiment may report metrics but cannot make a formal success decision.

| Criterion | Provisional measurable rule |
|---|---|
| **Malicious recall non-inferiority** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** candidate-minus-baseline recall must have a one-sided 95% confidence-interval lower bound of at least `-1.0` absolute percentage point on the locked test. This margin is a discussion proposal, not a confirmed security requirement. |
| **False-positive-rate benefit** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** seek at least a 20% relative FPR reduction versus the baseline, with a paired one-sided 95% interval supporting a reduction. Report absolute FPR difference too. If baseline FPR is zero or too low to estimate a relative reduction, do not claim an FPR improvement; obtain adequate representative benign support and agree a different criterion before the test is opened. |
| **Precision** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** precision must not decline by more than 1.0 absolute percentage point versus baseline; report paired uncertainty and the observed value. |
| **Calibration quality** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** require ECE no greater than 0.05 for each calibrated component on independent evaluation data, and Brier score better than the prevalence-only reference. Publish reliability diagrams and group-aware uncertainty; do not use ECE alone as proof of calibration. |
| **Mean latency** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** candidate mean end-to-end latency increase no greater than 5% versus the paired baseline measurement on the same environment. |
| **p95 latency** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** candidate p95 end-to-end latency increase no greater than 10% versus paired baseline; also meet any application-owner absolute latency budget, which is currently unknown. |
| **DistilBERT invocation rate** | **PROVISIONAL — REQUIRES RESEARCHER APPROVAL:** candidate invocation rate no more than 10 percentage points above baseline on the same test, unless the owner approves a different compute budget. Report invocation rate by escalation reason and class. |

The 95% confidence level, percentages, and margins in this table are all provisional numerical targets, not results and not previously approved settings. Determine sample sizes from the approved margins, observed group structure, and expected class support before locking the final test. Do not use the historical CSIC test to pick or revise these criteria.

Acceptance should require all of the following on the locked test: the approved recall non-inferiority bound passes; the predeclared false-positive benefit is supported; precision does not violate its approved allowance; calibration is adequate; latency and invocation constraints pass; and no leakage, label, provenance, or preprocessing failure invalidates the experiment. Accuracy increase alone is insufficient.

## 8. Prioritized next steps

| Priority | Action | Why it matters | Completion evidence | Must remain unchanged |
|---:|---|---|---|---|
| **1 — First next task** | Obtain written authorization from the target application owner/data steward for a staging or consented-log source; agree on purpose, fields, privacy review, retention, access, and safe handling. | There is no documented representative application dataset, and traffic collection must be authorized and privacy-reviewed. | Written approval, named data owner, approved schema/redaction and label-review plan, retention/access decision. No traffic collection as part of this step. | All project code, datasets, model artifacts, active policy, and evaluation reports. |
| 2 | Request the original DistilBERT export/training manifest and SVM training/artifact manifest from the model owner. | Resolves checkpoint-to-report provenance and may establish class-index mapping without loading weights or inference. | Manifest binds hashes, labels/class IDs, base checkpoint revision, scripts, dataset/split IDs, and dependency versions. If not available, mapping remains UNVERIFIED. | Active weights, tokenizer, vectorizer, source, and thresholds. |
| 3 | Confirm project-owner acceptance criteria and operating constraints. | Recall loss, FPR gain, precision allowance, latency, and invocation budgets are currently unspecified. | Signed preregistration record containing approved numerical margins and statistical method before outcome review. | Historical results and all active WAF settings. |
| 4 | Select the permitted source mix and define a capture/label specification. | Prevents collecting the wrong request fields or unsupported labels. | Approved coverage matrix for routes, methods, query/body forms, class labels, provenance, and privacy controls. | Existing data and artifacts; no conversion or labeling yet. |
| 5 | After separate authorization, collect and review representative traffic. | Supplies calibration, validation, and locked-test evidence that the current corpora do not provide. | Audited dataset provenance, reviewed labels, redaction record, source hashes, and adequate group-level support. | CSIC, ATRDF source, synthetic supplement, and all historical splits/reports. |
| 6 | After data approval, deduplicate/group and freeze split manifests. | Prevents duplicate, paired-template, endpoint, and attack-family leakage. | Versioned grouping rules, overlap audit, group-disjoint manifests, counts, and locked test-label access controls. | No test reuse for selection; existing partitions remain untouched. |
| 7 | Only after gates 1–6, implement an isolated candidate harness and calibrate. | Allows score/probability collection and policy selection without altering active WAF. | Candidate-only outputs with class mapping, raw scores/logits, calibrated values, invocation reason, versioned parameters, and full audit trail. | Active `waf.py`, rule engine, active artifacts, `ML_SCORE`, and `BLOCK_THRESHOLD`. |
| 8 | Freeze policy and conduct the one-time paired locked comparison. | Provides independent evidence without test-driven tuning. | Reproducible baseline/candidate metrics, calibration results, latency, invocation rate, confidence intervals, and per-group error review. | No tuning after opening final-test results; no overwriting prior reports. |

**First task to perform next:** approval and data-governance planning with the application owner/data steward. In parallel, request model-owner provenance records; do not collect traffic or run model checks until separately approved.

## 9. Limitations and unresolved questions

- The active DistilBERT output-index mapping remains **UNVERIFIED** without hash-bound export/training metadata; no inference or weight loading was used to resolve it.
- No real target-application request dataset with reviewed benign and malicious labels is documented.
- Model reports do not bind all active artifact hashes to exact training runs; the original DistilBERT base revision and exact training package environment are missing.
- ATRDF reuse permission remains unresolved. Even with permission, its body/method artifacts and missing target routes/parameter names limit its suitability for the specific false-positive question.
- CSIC validation and the 1,088-request common test have already been used; the synthetic query supplement's test has also been evaluated. None is a pristine final test for a new policy.
- The existing known false positives and false negatives are small, previously examined diagnostics; they cannot alone estimate real-world error rates.
- Training/runtime request construction is close for ordinary cases, but 17 malformed-URL validation rows had a DistilBERT path-text mismatch. Broader parity is not established.
- Provisional operating targets and confidence-interval choices require researcher/application-owner approval; no target is silently adopted here.
- This plan does not establish data authorization, label correctness, calibration quality, or any detection improvement.

## 10. Preservation confirmation

This document is a research decision and acquisition plan only. No source code, model or tokenizer artifact, configuration, dataset, split, threshold, fusion logic, or existing evaluation result was modified. No traffic was collected or generated, no labels or partitions were created, and no model was loaded, trained, calibrated, or evaluated.
