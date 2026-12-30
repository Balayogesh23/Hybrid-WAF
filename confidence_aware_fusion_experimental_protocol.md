# Confidence-Aware Hybrid WAF Experimental Protocol

**Project:** A Selective Hybrid Web Application Firewall Using Rule-Based Detection, Linear SVM, and DistilBERT  
**Protocol status:** Design only; no candidate implementation or evaluation has been performed.  
**Date:** 2026-12-25

## 1. Research objective

Evaluate a separate candidate decision policy that combines the existing rule engine, confidence-aware Linear SVM evidence, and uncertainty-based selective DistilBERT escalation. The objective is to reduce false positives on legitimate application traffic while maintaining malicious-request recall.

The active WAF, rule engine, model artifacts, `ML_SCORE = 5`, `BLOCK_THRESHOLD = 5`, and existing evaluation results are frozen. The experiment will compare a candidate policy with the active baseline on identical requests. No performance improvement is assumed.

### Experimental hypotheses

- **H1 — SVM uncertainty:** The absolute Linear SVM decision margin may rank prediction uncertainty; this must be tested by comparing margin distributions for TP, TN, FP, and FN.
- **H2 — Probability calibration:** Post-hoc calibration may make SVM and DistilBERT outputs more useful for risk-based fusion. Raw margins and softmax values are not assumed to be calibrated.
- **H3 — Escalation coverage:** Escalating selected rule-negative/SVM-negative requests may allow DistilBERT to identify some requests missed by the current selector.
- **H4 — Balanced fusion:** Confidence-aware fusion may reduce model-only false positives while satisfying a predeclared malicious-recall non-inferiority criterion. This remains unverified.

## 2. Existing architecture and evidence

### 2.1 Confirmed by source code

- Flask request handling and the active artifact paths are in [`waf.py`](./waf.py). The rule engine inspects normalized/raw request content; the SVM receives query parameter `key=value` text and body; DistilBERT receives query parameters, body, path, and method.
- The SVM uses character-level TF-IDF with 2–6 character n-grams and `LinearSVC(C=2.0, class_weight="balanced")` according to [`train_csic.py`](./train_csic.py) and its [saved training report](./transformer/payload_experiment/structured_model/csic_training_report.json). Runtime obtains `decision_function()` output, but the current binary decision does not use the score magnitude.
- DistilBERT's runtime computes logits and softmax, then returns only the argmax class in [`waf.py`](./waf.py). The active configuration declares a two-class single-label classifier but contains no explicit `id2label`/`label2id` mapping in [`config.json`](./transformer/runtime_distilbert/config.json). Training/evaluation uses integer labels and reports class names in Normal, Malicious order; verify and record the saved model's logit-index mapping against that training convention before calibration.
- The existing selector invokes DistilBERT when `(rule_score > 0 and SVM == 0)` or `(rule_score == 0 and SVM == 1)`. When invoked, the ML decision is binary OR fusion: an SVM-positive **or** DistilBERT-positive prediction is malicious.
- The rule engine adds 10 points for each matching rule in [`rule_engine.py`](./rule_engine.py). With `BLOCK_THRESHOLD = 5`, any rule match blocks by itself. With `ML_SCORE = 5`, a positive ML decision also reaches the block threshold. The total score remains `rule_score + ml_score`; blocking is `total_score >= BLOCK_THRESHOLD`.

Consequently, under the current score configuration, DistilBERT invocation does not change the final allow/block outcome: a positive rule score already blocks, and in the rule-negative/SVM-positive branch OR fusion preserves the SVM-positive decision. DistilBERT can still change recorded component output or reasons. A candidate intended to reduce the reported SVM-positive false positives must allow calibrated DistilBERT evidence to affect the ML decision, not merely call DistilBERT more often.

### 2.2 Saved evaluation evidence

- The threshold-5 integrated CSIC common holdout contains 1,088 requests (436 benign, 652 malicious): TP=640, TN=436, FP=0, FN=12; accuracy 98.90%, precision 100%, recall 98.16%, F1 99.07%, and observed FPR 0%. These are historical results in [`csic_common_holdout_summary_threshold_5.json`](./evaluation_report/hybrid_complete_csic/threshold_5_test/csic_common_holdout_summary_threshold_5.json), not results of this protocol.
- All 12 integrated CSIC false negatives had rule score zero, SVM prediction zero, and no selective DistilBERT invocation. A separate standalone DistilBERT prediction labels 8/12 malicious; those are counterfactual outputs, not integrated predictions. See the [verification report](./evaluation_report/hybrid_complete_csic/hybrid_waf_final_verification_report.md).
- The four previously observed benign examples were blocked by the active baseline. The saved replay records SVM and DistilBERT class prediction 1 for each in [`active_baseline_known_cases.csv`](./evaluation_report/query_supplement_v2/active_baseline_known_cases.csv). The saved console records rounded SVM margins `0.3432`, `1.4401`, `1.4974`, and `0.7785` in [`waf_console.txt`](./evaluation_report/query_supplement_v2/waf_console.txt). They are not calibrated probabilities; no DistilBERT probabilities or error-conditioned margin distributions were saved.
- The historical CSIC common test was measured under both threshold 8 and threshold 5. It must not be used to select this candidate's policy. The validation has reuse limitations: it participated in DistilBERT checkpoint selection and overlaps the SVM held-out fold used for prior aggregate scoring. The [verification report](./evaluation_report/hybrid_complete_csic/hybrid_waf_final_verification_report.md) documents these limitations and the test's selected composition.
- Historical threshold-5 latency was mean 202.54 ms, p95 223.65 ms, with DistilBERT invoked on 457/1,088 requests (42.00%) on the recorded MPS setup. This is context only, not a candidate target or a guarantee of future latency.

### 2.3 Supplemental-data suitability and unknowns

The existing ATRDF planning report describes 144,500 records (128,384 benign; 16,116 malicious), duplicate requests, substantial class/request-shape artifacts, and no declared reuse licence. Benign `id` traffic is present, but the exact keys `q`, `name`, and `category` and the reported `/products`, `/search`, and `/profile` paths are absent. ATRDF is therefore not direct evidence for the four application cases and must not be used for training/calibration until reuse permission and suitability are established. See [`atrdf_supplementary_experiment_plan.md`](./atrdf_supplementary_experiment_plan.md).

The prior 240-request synthetic query supplement is a balanced, paired challenge/regression resource, not representative production traffic. Keep its results separate from CSIC and any future application-traffic evaluation; its known-case replay is excluded from its metrics ([supplemental evaluation report](./evaluation_report/query_supplement_v2/candidate_evaluation_report.md)).

**Unknown before experiment:** Active DistilBERT logit-index mapping is not explicit in its config; saved active evaluation rows do not include per-request logits/probabilities or margin distributions by correctness; application-traffic label quality and distribution are not established. Verify and record these before fitting calibrators or selecting policy parameters. Do not deserialize or overwrite active model artifacts as part of protocol preparation.

## 3. Data partitions and provenance

All partitions must be disjoint by request group, not merely by CSV/JSON row. The existing base models remain frozen; this experiment does not retrain them.

| Partition | Purpose | Required isolation |
|---|---|---|
| **Base-model training** | Existing CSIC examples already used to fit the SVM/vectorizer and DistilBERT. | Frozen and documented. Calibration, fusion-fit, policy-validation, and final-test groups must not overlap these training inputs. |
| **Calibration** | Fit SVM margin calibration and DistilBERT logit calibration. | New, labeled, group-disjoint requests not used for base-model fitting or checkpoint selection. |
| **Optional fusion-fit** | Fit an optional low-capacity fusion model, if included. | Separate groups from calibration, policy validation, and final test. Not needed for a fixed, pre-specified probability combination. |
| **Policy-selection validation** | Select escalation region, probability cutoffs, fusion policy, and operating point. | Group-disjoint from all fitting sets and the locked test. Do not use the previously used CSIC validation as an untouched validation set. |
| **Final locked test** | One-time paired comparison after policy freeze. | New, independent, group-disjoint requests; labels remain inaccessible until all choices are frozen. The existing 1,088-request CSIC common test is not eligible for tuning or as a pristine final test. |

### 3.1 Grouping and leakage prevention

1. Preserve a stable source identifier, collection date/source, label provenance, application/environment, and review status for every request.
2. Detect exact duplicate requests both as captured and after the exact request-time preprocessing used by each classifier. Quarantine conflicting-label duplicates for manual adjudication; never split conflicting or duplicate instances across partitions.
3. Keep benign/malicious matched pairs, parameter-value variants from the same template, and attack variants derived from a shared benign request in one partition.
4. Define and version template groups using endpoint family, method, parameter names/order or body schema, and attack-template family. Keep linked variants together. Where enough independent groups exist, include an endpoint-family-held-out and attack-family-held-out diagnostic to measure generalization to unseen structures.
5. Stratify at group level by label, method, body-empty/non-empty status, and attack family. If a group constraint prevents a balanced split, document the support limitation instead of breaking the group.
6. Before locking partitions, audit exact and normalized overlap against all CSIC model-training inputs, previous evaluation data, and prior supplements. Save hashes, exclusion counts, grouping code/version, and immutable split manifests.
7. Validate labels from source documentation and human review. Record the benign/malicious convention and attack-family mapping. Do not use response status/body or other post-request outcomes as classifier inputs or label shortcuts.
8. Obtain reuse permission before using ATRDF or redistributing derived artifacts. Keep any external dataset results separate from CSIC and application-traffic results.

## 4. Confidence estimation and calibration

### 4.1 Linear SVM

- Retain the raw signed `decision_function` margin, predicted class, true label, request group, and model/vectorizer version for every calibration, validation, and test example.
- Compare signed and absolute margin distributions for TP, TN, FP, and FN. Report the distributions overall and by route family, method, parameter/body shape, and attack family.
- Test whether small `abs(margin)` ranks errors using held-out ranking/coverage analyses. Do not interpret margin magnitude as a probability unless calibration evidence supports that interpretation.
- For a fixed active `LinearSVC`, fit post-hoc sigmoid/Platt calibration on calibration-set margins without refitting the base SVM. Isotonic calibration may be compared only when the calibration set has enough independent groups to support it without overfitting.
- Evaluate calibration on separate validation/final-test outputs using Brier score, ECE, reliability diagrams, and calibration slope/intercept. Report class counts, binning method, and uncertainty intervals.

### 4.2 DistilBERT

- In the candidate inference harness, retain both raw logits and both softmax probabilities, along with class mapping, invocation status/reason, model/tokenizer version, and request group. Never treat softmax as calibrated by definition.
- Verify which logit index represents malicious by checking the training label convention and model outputs against reviewed labeled examples. The current config does not declare an explicit label map.
- Compare post-hoc temperature scaling on logits with other pre-registered calibration methods if data volume permits. Fit the temperature only on the calibration partition; do not update base-model weights.
- Evaluate calibration with Brier score, ECE, reliability diagrams, and class-conditional analyses. Also measure whether probabilities rank correct and incorrect examples. A well-calibrated aggregate can still fail on a particular route or traffic stratum.

### 4.3 Confidence claims

Call an output “calibrated confidence” only after held-out reliability and proper-score evaluation on representative data. If calibration varies materially across routes, methods, or sources, report the subgroup limitations and do not rely on one pooled probability threshold without further evidence.

## 5. Pre-registered candidate decision policies

Notation: `m` is the signed SVM margin; `p_s` and `p_d` are calibrated malicious probabilities; `r` is the unchanged rule score. `τ_m`, uncertainty interval(s), fusion weights, and probability cutoff(s) are selection parameters—not values chosen in this document. Define their candidate grids before inspecting policy-validation outcomes; choose only on the policy-selection validation set.

For every policy, preserve the existing risk arithmetic: `risk = r + 5 × ml_positive`, with block iff `risk >= 5`. Since each current rule match adds 10, a rule match remains independently blocking. The candidate must not alter rule signatures/scores or the two configured score constants.

| Policy | DistilBERT invocation | ML decision when not invoked / invoked | Rule and disagreement behavior |
|---|---|---|---|
| **A. Existing binary OR baseline** | Existing disagreement selector only. | Preserve current SVM/DistilBERT OR behavior exactly. | Preserve current rule score and selector. Consensus-negative requests are not escalated. This is the reference, not a candidate improvement. |
| **B. Confidence-aware fusion** | Existing disagreement selector only. | Without DistilBERT, threshold calibrated `p_s`; when invoked, combine calibrated `p_s` and `p_d` using a pre-registered simple combination (for example, equal-weight mean) and apply a validation-selected cutoff. A separately fitted low-capacity combiner is optional and requires the isolated fusion-fit partition. | Existing disagreement cases are available to fusion. The combined result may veto a weak SVM-positive decision or promote a weak SVM-negative decision. Rule score remains additive; any rule match still blocks. Consensus-negative requests remain unexamined. |
| **C. Uncertainty-based escalation** | Existing selector **or** SVM uncertainty: a validation-selected margin/probability region around the decision boundary. Include rule-negative/SVM-negative requests in that region. | Preserve binary OR fusion after each escalation; otherwise use the SVM class. | Preserves current OR behavior and rule score. An invoked DistilBERT-positive can promote an SVM-negative request, but an SVM-positive result still cannot be vetoed. This isolates the effect of broader routing. |
| **D. Rule-preserving confidence fusion with uncertainty escalation** | Existing selector **or** the pre-registered SVM uncertainty condition, including uncertain rule-negative/SVM-negative requests. | Without DistilBERT, use calibrated `p_s`; when invoked, use the pre-registered calibrated fusion rule and validation-selected cutoff. | Preserve rule score and risk arithmetic. Fusion can promote or veto model-only outcomes, unlike OR. This is the recommended primary candidate for the balanced experiment. |

For B and D, a fixed equal-weight combination is a transparent initial candidate, not a claim that it is optimal. Do not search many fusion models or cutoffs on the final test. If a learned fusion model is explored, train it only on the optional fusion-fit groups and compare it as a separate pre-registered candidate.

## 6. Balanced operating objective and policy selection

The project owner/research team must specify the acceptable malicious-recall loss **before viewing policy-validation results**. It is not inferable from the historical CSIC result alone.

Let `ΔR = recall_candidate − recall_baseline`. Define a pre-registered non-inferiority margin `δ_R` in absolute recall points and a one-sided confidence level. A policy is recall-eligible on validation only if the lower confidence bound for `ΔR` is at least `−δ_R`. **`δ_R` and the confidence level are currently unspecified and are a preregistration gate; do not tune them after seeing results.**

Also predeclare the minimum practically meaningful FPR reduction (`δ_FPR`) and any latency ceiling. These are currently unknown and require project-owner approval. FPR reduction is the primary false-positive benefit endpoint; precision is a required secondary metric and must not materially regress. Accuracy alone is not an acceptance criterion.

Policy-selection procedure:

1. Evaluate only policies A–D and parameter grids fixed before examining validation outcomes. Use grouped/nested resampling within the policy-selection data if the grid is large enough to risk overfitting.
2. Exclude any candidate that fails the recall non-inferiority rule or the predeclared operational constraints.
3. Among eligible candidates, prefer lower FPR; use higher precision as the next criterion, then lower p95 latency, then lower DistilBERT invocation rate. Predefine tie tolerances before selection.
4. Freeze the full policy, calibrators, class map, all cutoffs/weights, and software/model hashes before opening the locked test.
5. Use the final test once. Do not adjust the policy after viewing final-test errors; any subsequent candidate requires a new locked test.

Use paired, group-aware confidence intervals for candidate-versus-baseline differences because both systems see the same requests. Report exact paired error transitions (baseline FP to candidate TN, baseline TP to candidate FN, and vice versa).

## 7. Diagnostic test groups

The locked test should include sufficient independently sampled support for:

- ordinary benign application requests, with and without query parameters;
- benign queries across parameter names, values, routes, and repeated/blank values;
- matched malicious requests with comparable parameter names, request shapes, and bodies;
- empty and non-empty bodies, GET/POST and other supported methods;
- multiple endpoint/template families, including a predeclared held-out-route group where feasible;
- attack categories and payload styles representative of the intended deployment domain.

The four known false-positive requests and the 12 known CSIC false negatives have already been examined. Preserve them as a **retrospective diagnostic/regression suite**, report their outputs separately, and do not use them to calibrate, choose escalation bands, or claim independent test performance. Build new independently grouped examples of these broad patterns for validation and final testing. The old standalone DistilBERT predictions on the 12 CSIC misses must remain labeled counterfactual evidence.

Report support for each diagnostic group. Suppress or qualify rates from groups too small for meaningful estimates; do not infer broad behavior from the four known benign examples.

## 8. Evaluation metrics

Report all classification metrics for each individual component and each integrated policy, with sample size and benign/malicious supports. Treat malicious as positive.

- Accuracy, precision, malicious recall, F1.
- TP, TN, FP, FN and confusion matrix in `[[TN, FP], [FN, TP]]` order.
- FPR = `FP / (FP + TN)`; FNR = `FN / (FN + TP)`.
- Brier score, ECE, and reliability diagrams for calibrated probability outputs. State ECE binning and report uncertainty; do not apply probability metrics directly to uncalibrated raw margins.
- Mean and p95 latency, plus median/min/max for context.
- DistilBERT invocation count and rate, including counts by escalation reason, class, and final outcome.
- Where support permits, stratified metrics for route, method, body status, attack family, and known diagnostic groups.

All policies must be evaluated on the same ordered, locked requests. Derive each integrated hybrid outcome from its complete middleware response; do not construct hybrid metrics by combining component confusion matrices. Keep CSIC, ATRDF, synthetic supplement, and application-traffic results in separate tables and never pool them.

## 9. Latency and computational methodology

Measure and report separately:

1. SVM feature transformation plus prediction and margin.
2. DistilBERT tokenization plus inference, conditional on invocation.
3. Full Flask request path through final WAF response.

For paired baseline/candidate runs:

- Use the same machine, device, software versions, request order, and request contexts.
- State warm-up count/policy, batch size, device synchronization, and whether tokenization, middleware, logging, route handling, and model loading are included. Report cold model loading separately from steady-state request latency.
- Measure per-request latency with a monotonic high-resolution timer; report mean and p95 with request counts. Report p95 both overall and for escalated requests if support permits.
- Record DistilBERT invocation rate and latency delta against baseline. Do not extrapolate latency from invocation rate alone.
- Use the existing MPS figures only as historical context; remeasure baseline and candidate in the same future evaluation environment.

## 10. Acceptance criteria

Before selection, preregister `δ_R`, the confidence level, minimum meaningful FPR reduction, the precision non-regression allowance, any latency ceiling, and tie tolerances. They are currently **unknown**; the experiment cannot make a formal success decision until they are set.

| Outcome | Decision rule |
|---|---|
| **Reject** | Candidate fails recall non-inferiority on the locked test; introduces unacceptable FNR/latency under predeclared constraints; calibration is materially unreliable; or a leakage, label, or input-parity failure invalidates the evaluation. |
| **Retain for further research** | Recall criterion is inconclusive, the false-positive/precision gain is below the predeclared meaningful level, confidence intervals are too wide, a subgroup regresses, or latency/calibration evidence is insufficient. No improvement claim. |
| **Eligible for a separate implementation trial** | Candidate satisfies the locked-test recall criterion; demonstrates the predeclared meaningful FPR reduction with paired uncertainty estimates while precision does not materially regress; meets latency limits; passes leakage, parity, and calibration checks; and results are reproducible on a separately documented data source. This permits only a separately approved implementation trial, not automatic activation or a production claim. |

An increase in accuracy alone, or improvement on the four known cases alone, is insufficient for acceptance.

## 11. Evidence to capture before any implementation

The future experiment must produce an auditable, versioned bundle containing:

- dataset/source identifiers, permission status, label-review evidence, source hashes, group definitions, split manifests, overlap/exclusion report, and class/stratum counts;
- immutable hashes/versions for active models, tokenizer, vectorizer, rules, and evaluation harness;
- confirmed class-index mapping for both models and request-time/training preprocessing parity checks;
- per-request SVM margins, DistilBERT logits and both raw/calibrated probabilities, invocation reason, rule score/reasons, fused score/class, final HTTP outcome, group ID, latency, and ground truth;
- calibration method/parameters, reliability results, policy search space, all validation decisions, preregistered acceptance bounds, and final-test access record;
- baseline/candidate metric tables and paired group-aware uncertainty estimates, with all datasets reported separately.

No prediction, probability, latency, or metric in that bundle should be represented as measured until the approved future experiment has actually produced it.

## 12. Risks and limitations

- **Dataset/domain shift:** CSIC is older web traffic; ATRDF is API traffic and lacks the exact target routes/keys. Application-specific traffic is needed for relevant calibration and evaluation.
- **ATRDF licence uncertainty:** its planning report found no declared reuse licence. Obtain written permission before training/calibration use or redistribution.
- **Dataset artifacts:** ATRDF has duplicates and a strong body/method association with labels. Grouping and stratified metrics are essential; aggregate accuracy can conceal shortcuts.
- **Calibration shift:** calibration on one domain may fail on another. Report per-source and per-stratum reliability; avoid silently applying pooled calibration across domains.
- **Selection bias:** uncertainty-based escalation observes DistilBERT outputs only for selected requests at runtime. Fit and evaluate routing/fusion from data with known, correctly aligned component outputs; document the difference between offline all-component scoring and selective runtime calls.
- **Template leakage:** random row splitting can place near-identical payloads or paired variants on both sides and inflate results.
- **Small diagnostic groups:** the four benign cases and 12 false negatives are too small and already observed; they cannot establish population-level performance.
- **Common-test reuse:** the existing CSIC common test is not available for new policy tuning and is not pristine for a new final claim.
- **Unclear model label metadata:** DistilBERT `config.json` lacks explicit `id2label`/`label2id`; confirm class mapping before any calibration.
- **Operational changes:** a candidate policy changes allow/block behavior even if the models and score constants remain fixed. It needs separate approval, versioned artifacts/configuration, rollback plan, and monitoring before any trial.

## 13. Recommended experiment sequence

1. Resolve label-map, model-version, preprocessing, and data-provenance unknowns without changing active artifacts.
2. Secure permission for any external data; collect/review representative application benign and matched malicious traffic.
3. Deduplicate, group related templates/pairs, audit overlaps, and freeze the five partition manifests.
4. Fit SVM and DistilBERT post-hoc calibrators on the calibration partition; do not retrain base model weights.
5. Fit an optional fusion model only on the isolated fusion-fit partition; otherwise use the pre-registered fixed combination.
6. Compare A–D and select the operating point on policy-selection validation under the preregistered recall and operational constraints.
7. Freeze policy, calibrators, cutoffs, artifact hashes, and evaluation code.
8. Run one paired baseline/candidate evaluation on the new locked test, with identical requests and separate source-specific reporting.
9. Apply the acceptance table. If evidence is inconclusive, retain for further study; do not tune against the locked test.
10. Seek explicit approval before any implementation trial. Keep the active WAF and historical results unchanged until then.

## Preservation confirmation

This protocol document is the only file created for this task. No existing source code, model or tokenizer artifacts, datasets, thresholds, fusion logic, or evaluation results were modified. No training, calibration, inference, prediction generation, or evaluation was performed.
