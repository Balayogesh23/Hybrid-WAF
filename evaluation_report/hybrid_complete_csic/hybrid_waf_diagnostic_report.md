# Hybrid WAF CSIC Diagnostic Report

**Project:** A Selective Hybrid Web Application Firewall Using Rule-Based Detection, Linear SVM, and DistilBERT  
**Diagnostic scope:** Trace the existing integrated decision path and explain the measured CSIC false negatives.  
**Evidence basis:** Existing WAF source, CSIC training helpers and reports, and the saved 1,088-request integrated evaluation outputs. No new model evaluation or tuning was run for this diagnostic.

## 1. Executive finding

The low complete-system recall is primarily an **integration/final-score problem**, not evidence that the SVM or DistilBERT failed to run or received inconsistent CSIC features.

On the 1,088-request common held-out subset, 469 malicious requests were not blocked:

- **457** had rule score 0 and SVM prediction 1. DistilBERT was invoked for these; it also predicted malicious for 439 and benign for 18. The hybrid marked all 457 as ML-positive, but their final score was only 5, below the blocking threshold of 8.
- **12** had rule score 0 and SVM prediction 0. The disagreement-based selective condition did not invoke DistilBERT. In the separate saved standalone DistilBERT predictions, 8 of these 12 were predicted malicious and 4 benign. These are standalone predictions, not predictions made by the integrated WAF for those requests. Even a positive result would still contribute only 5 points under the current fusion, so it would not by itself cross the existing threshold.

Thus, **all 469 final false negatives had rule score 0**. The rule engine missed those cases, but the SVM recovered 457 at the component level; the current risk-score threshold then discarded that useful signal at the final Allow/Block boundary. The remaining 12 were missed by both the rule engine and SVM, and the selective gate did not ask DistilBERT to review their consensus-negative result.

## 2. Actual integrated decision flow

Verified in [`waf.py`](../../waf.py):

1. `collect_request_data()` joins path, raw query string, body, headers, and cookies. `normalize()` repeatedly URL-decodes, HTML-unescapes, handles `%uXXXX`, and lowercases the combined text.
2. `evaluate_rules()` receives that normalized request and the raw request. Each matching rule family adds 10 points. The active block threshold is 8.
3. `collect_payload_only()` constructs the SVM input from decoded query parameter `name=value` pairs and the body. `ml_predict()` vectorizes the payload and calls the active Linear SVM.
4. DistilBERT input is built separately from query `name=value` pairs, body, path, and method, then normalized. The transformer runs if `(rule_score > 0 and svm_prediction == 0)` or `(rule_score == 0 and svm_prediction == 1)`.
5. On that disagreement, `final_prediction` becomes SVM-positive OR DistilBERT-positive. Otherwise it remains the SVM prediction.
6. The WAF calculates `total_score = rule_score + ML_SCORE` for a positive final ML prediction, with `ML_SCORE = 5`, and blocks only when `total_score >= BLOCK_THRESHOLD` (`8`). HTTP 403 is the blocked result.

Relevant source locations: [`waf.py`](../../waf.py#L72) (score constants), [`waf.py`](../../waf.py#L121) (normalization), [`waf.py`](../../waf.py#L151) (SVM input), [`waf.py`](../../waf.py#L174) (SVM call), [`waf.py`](../../waf.py#L204) (DistilBERT inference), [`waf.py`](../../waf.py#L269) (DistilBERT input), and [`waf.py`](../../waf.py#L292) (integrated flow). Rule scoring is in [`rule_engine.py`](../../rule_engine.py).

## 3. Stage-level evidence from the saved evaluation

The evaluation instrumented the real Flask request path and saved stage outputs in [`csic_common_holdout_predictions.csv`](./csic_common_holdout_predictions.csv) and aggregate checks in [`csic_common_holdout_summary.json`](./csic_common_holdout_summary.json).

| Observed stage/output | Count |
|---|---:|
| Requests evaluated by rule engine | 1,088 |
| Requests with rule score 0 | 905 |
| Requests with rule score 10 | 140 |
| Requests with rule score 20 | 43 |
| SVM classifier inferences on non-empty input | 1,088 |
| SVM-positive predictions | 640 |
| SVM-negative predictions | 448 |
| Selective DistilBERT invocations | 457 |
| DistilBERT-positive predictions on those calls | 439 |
| DistilBERT-negative predictions on those calls | 18 |
| Final HTTP 403 responses | 183 |
| Final false negatives | 469 |

No sample had a positive rule score below 8: the rule engine's score values on this set were 0, 10, and 20. The invocation branches were:

| Selective condition | Count |
|---|---:|
| `rule_score > 0` and SVM predicts 0 | 0 |
| `rule_score == 0` and SVM predicts 1 | 457 |

The exact actual-label/rule/SVM cross-tabulation is:

| Actual | Rule prediction | SVM prediction | Requests |
|---|---:|---:|---:|
| Benign | 0 | 0 | 436 |
| Malicious | 0 | 0 | 12 |
| Malicious | 0 | 1 | 457 |
| Malicious | 1 | 1 | 183 |

The standalone component results on this common subset were SVM TP=640, TN=436, FP=0, FN=12; standalone DistilBERT TP=625, TN=433, FP=3, FN=27; rule engine TP=183, TN=436, FP=0, FN=469. These component predictions do not substitute for the actual integrated result.

## 4. Why the false negatives occur

### 4.1 Final score fusion is the dominant cause

When `rule_score == 0`, any positive ML result produces a total score of only 5. Since the block condition is score ≥ 8, an ML-only detection is labeled suspicious in logs at most; it is **not blocked**. This applies whether the positive result came from SVM or DistilBERT.

The 457 malicious requests in the `rule_score == 0`, SVM-positive branch were all left unblocked, including the 439 on which selective DistilBERT also predicted malicious. Consequently, the complete WAF's final blocked predictions matched rule-only predictions on all 1,088 requests.

This directly explains the difference between the SVM's 640 true positives and the hybrid's 183 true positives: all 457 SVM-positive requests without a rule score were not blocked by final scoring.

### 4.2 The rule engine has low coverage on this held-out subset

The rule engine produced score 0 for 469 of 652 malicious requests (71.93% of malicious test requests). Its finite regex rules cover selected CRLF/header-injection, XSS, SQL injection, path traversal, server-side include, backup-file, null-byte, and command-injection patterns; a malicious label alone does not guarantee any of those expressions match.

The rule miss is a component weakness, but it does not explain why all 457 SVM-recovered requests were still allowed. That latter failure is caused by final scoring.

### 4.3 The selective gate misses consensus-negative requests

The transformer condition checks disagreement, not uncertainty or confidence. If the rule score is zero and SVM predicts zero, the transformer is skipped. This left the 12 malicious rule-negative/SVM-negative requests without integrated DistilBERT inference.

The separate standalone prediction file reports DistilBERT positive on 8 of those 12 and negative on 4. This is useful diagnostic evidence that selective invocation omitted cases the independent model might classify as malicious, but it is **not** evidence that the live integrated WAF called DistilBERT for them. Also, with the current score/threshold, those 8 standalone positives would still not reach the block threshold if rules remained at zero.

### 4.4 Models were invoked; their useful predictions did not become blocks

The SVM prediction function and non-empty classifier inference ran for every request. DistilBERT ran exactly for requests satisfying the coded disagreement condition in this set. There is no evidence here of a skipped SVM inference, failed transformer load, or selective-call exception. The major failure is downstream of those predictions.

## 5. Feature representation and preprocessing consistency

### Linear SVM

The training helper [`train_csic.py`](../../train_csic.py#L33) extracts query parameter names and values as `name=value`, adds the request body, applies URL decoding, and lowercases the result. The active runtime [`collect_payload_only()`](../../waf.py#L151) uses query `name=value` plus body, then URL-decodes and lowercases. The saved training report identifies the feature family as query parameter names and values plus request body and a character TF-IDF range of 2–6.

The integrated evaluator compared each live WAF SVM input with the training helper's input; **all 1,088/1,088 matched** (`feature_extraction_matched_training=1`). No SVM representation mismatch was detected on this tested subset.

### DistilBERT

The training helper [`extract_runtime_text()`](../../transformer/train_csic_distilbert.py#L59) builds query `name=value`, body, path, and method text and applies the same normalization routine used by the runtime. Both training and runtime use maximum sequence length 128. The evaluator compared every collected, normalized runtime DistilBERT input with its training helper counterpart; **all 1,088/1,088 matched**.

The rule engine intentionally sees a broader request string (including headers and cookies); it is not the SVM or DistilBERT model input. The three components therefore do not consume identical feature fields, but the classifier inputs match their respective training-time extractors on this evaluation.

**Conclusion:** A training/runtime preprocessing mismatch is not supported as a cause of the reported low hybrid recall for these requests.

## 6. Does the final behavior match the documented architecture?

The active source contains all named components and an OR-based SVM/DistilBERT prediction when the selective branch runs. The dashboard labels the Rule Engine and Linear SVM active and DistilBERT selective. However, the available project files do not define a separate formal architecture contract for how an ML-positive score must map to a block.

Against the stated architecture of a *hybrid decision-making WAF*, the observed behavior is operationally misleading: classifier detections do not affect the final block result when the rule score is zero. In the measured implementation, the effective Allow/Block decision is rule-only. It is not possible to claim a mismatch with a more specific written scoring specification because no such specification was found; the mismatch is between the presence of model-level decisions and their ineffectiveness at the final blocking boundary.

## 7. Validity and representativeness of the 1,088-request test set

The saved evaluation reconstructs the existing deterministic grouped splits from the CSIC source and training helpers. It takes the intersection of the SVM test payload groups and DistilBERT test text groups, then excludes payloads found in DistilBERT training or validation data. The saved checks report no SVM train/test payload overlap, no DistilBERT train/validation/test text overlap, and no selected payload in the SVM training or DistilBERT training/validation payload sets.

Accordingly, this is a **leakage-controlled common held-out subset** of the existing model test folds. It is not a newly sampled, full-dataset representative test set:

- It has 1,088 request records and 1,027 unique SVM payloads / DistilBERT text inputs, so some feature inputs repeat across request contexts.
- It is an intersection of two test folds plus an additional exclusion filter, rather than either model's complete test split.
- It contains 652/1,088 malicious requests (**59.93%**) versus 25,065/61,065 (**41.05%**) in the raw CSIC file.
- It therefore supports the measured comparison on this defined subset, but the overall accuracy and class balance should not be generalized as a representative CSIC population estimate.

The split is valid for diagnosing the current system on held-out data under the saved split definitions; representativeness is limited by the common-subset selection.

## 8. Specific issues found and evidence

| Issue | Evidence |
|---|---|
| ML-only detections cannot block | `ML_SCORE=5`, `BLOCK_THRESHOLD=8`; `total_score=rule_score+ml_score`. For 457 malicious rows, rule score was 0 and SVM was positive; every such request was allowed. |
| Rule engine misses many malicious samples | 469/652 malicious requests had rule score 0; rule-only TP=183, FN=469 on this subset. |
| Selective transformer does not examine consensus-negative samples | 12 malicious rows had rule score 0 and SVM=0, so the coded disagreement expression was false. Standalone DistilBERT separately predicted 1 for 8/12. |
| The transformer’s 457 selective calls did not improve blocking | 439 calls returned positive, 18 negative; all 457 requests remained unblocked because their rule score was 0 and the ML score was below threshold. |
| The evaluated split is held out but not population-representative | It is a filtered intersection of saved grouped test folds; malicious prevalence is 59.93% versus 41.05% in the raw CSIC file, and there are 1,027 unique classifier inputs across 1,088 requests. |
| No evaluated feature mismatch found | Training-helper parity was recorded as true for every integrated SVM and DistilBERT input (1,088/1,088 each). |
| No formal scoring contract found in project documentation | The available Markdown files are evaluation reports; the dashboard names active/selective components but does not state the final fusion formula or block threshold semantics. |

## 9. Recommended corrections (not applied)

These are recommendations only. This diagnostic made no implementation or model changes.

1. **Resolve the score/threshold contradiction.** Decide and document whether an ML-positive classification is intended to block independently, contribute a score that can reach the block threshold, or merely mark a request suspicious. Then align the ML contribution and threshold policy with that decision, including false-positive safeguards. Validate the choice on an approved held-out set before deployment.
2. **Make the selective policy explicit about consensus-negative risk.** If the objective is to let DistilBERT catch SVM false negatives, the current disagreement-only gate cannot do that. Consider an explicitly designed review policy for some SVM-negative requests, but assess its latency and false-positive trade-offs on held-out data; do not treat the current standalone 8/12 result as a guaranteed production improvement.
3. **Improve and measure rule coverage separately.** Analyze the 469 rule-negative malicious cases by attack family and add or revise patterns only with representative benign controls and regression tests. The present report does not infer a specific missing signature for each sample.
4. **Clarify the architecture documentation.** Document the exact rule/SVM/DistilBERT invocation conditions, fusion rule, score contributions, threshold, and the meaning of “suspicious” versus “blocked.” The current UI’s component labels do not communicate that ML-only positives do not block.
5. **Use a broader locked test set for future system-level claims.** Preserve group-level leakage safeguards, test the complete integrated response, and report class-specific metrics. A broader common held-out sample or independent CSIC split would better support claims about population-level performance than this 1,088-request intersection.

## 10. Scope and change confirmation

This work inspected source and existing report/prediction files and calculated diagnostic cross-tabs from the saved predictions. It did not modify WAF code, tests, training scripts, thresholds, logs, datasets, or model/tokenizer/vectorizer artifacts. No model was retrained, no tuning experiment was run, and no recommendation above has been applied.

### Evidence files

- Active request pipeline: [`waf.py`](../../waf.py)
- Rule patterns and score increments: [`rule_engine.py`](../../rule_engine.py)
- SVM training feature extraction and report: [`train_csic.py`](../../train_csic.py), [`structured_model/csic_training_report.json`](../../transformer/payload_experiment/structured_model/csic_training_report.json)
- DistilBERT training feature extraction and report: [`train_csic_distilbert.py`](../../transformer/train_csic_distilbert.py), [`runtime_distilbert/csic_training_report.json`](../../transformer/runtime_distilbert/csic_training_report.json)
- Per-request integrated outputs: [`csic_common_holdout_predictions.csv`](./csic_common_holdout_predictions.csv)
- Per-request standalone DistilBERT outputs: [`csic_standalone_distilbert_predictions.csv`](./csic_standalone_distilbert_predictions.csv)
- Split, aggregate metrics, and parity checks: [`csic_common_holdout_summary.json`](./csic_common_holdout_summary.json)
