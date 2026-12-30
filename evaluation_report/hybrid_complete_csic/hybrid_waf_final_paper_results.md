# A Selective Hybrid Web Application Firewall Using Rule-Based Detection, Linear SVM, and DistilBERT

## Abstract

This report presents a held-out evaluation of a hybrid Web Application Firewall (WAF) comprising a rule engine, a character-level TF-IDF Linear Support Vector Machine (SVM), and a selectively invoked DistilBERT classifier. Threshold selection was performed using a CSIC validation subset, and the approved `BLOCK_THRESHOLD = 5` configuration was subsequently evaluated through the integrated Flask request path on a common held-out CSIC test subset. The revised system achieved 98.90% accuracy, 98.16% malicious-class recall, and a 0.00% observed false-positive rate on 1,088 requests. Results are reported from final HTTP blocking outcomes; component metrics and historical non-CSIC results are kept separate.

**Index Terms—** Web Application Firewall, CSIC 2010, intrusion detection, Linear SVM, DistilBERT, hybrid classification, selective inference.

## I. Introduction

Web application attacks can be detected through explicit signatures and learned payload classifiers. This work evaluates an integrated WAF that combines rule-based analysis, a character-level TF-IDF Linear SVM, and conditional DistilBERT inference. The primary metric is the complete system's final block decision, not an aggregate or average of individual model scores.

The initial configuration used `BLOCK_THRESHOLD = 8` and `ML_SCORE = 5`. Under that configuration, an ML-only positive did not reach the blocking threshold. Following validation-only threshold selection and user approval, the block threshold was changed to 5; no model, tokenizer, vectorizer, or decision-fusion logic was changed.

## II. System Architecture and Decision Policy

The active request path in [`waf.py`](../../waf.py) is:

**HTTP request collection and normalization → rule-based detection → Linear SVM classification → selective DistilBERT classification → final score fusion → Allow/Block response.**

The WAF first collects path, raw query, body, headers, and cookies and normalizes this complete string. The rule engine scores the normalized and raw request. The SVM receives query parameter names and values in `name=value` form plus the body. The DistilBERT input contains query `name=value` fields, body, path, and method.

DistilBERT is invoked if the rule score is positive while the SVM predicts benign, or if the rule score is zero while the SVM predicts malicious. On invocation, the final ML prediction is positive if either SVM or DistilBERT predicts malicious. The fusion score is the rule score plus `ML_SCORE` for a positive ML prediction. A total score greater than or equal to `BLOCK_THRESHOLD` returns HTTP 403. Other responses are classified as not blocked for the WAF decision metric.

With the approved values `ML_SCORE = 5` and `BLOCK_THRESHOLD = 5`, any positive ML result is sufficient to block an ML-only request. A positive rule score is at least 10 and also exceeds the threshold. A request with zero rule score and negative model output remains unblocked.

## III. Dataset and Split Construction

The source CSIC 2010 CSV contains **61,065 requests**, comprising **36,000 benign** and **25,065 malicious** records. The SVM and DistilBERT use different grouping features and saved split definitions:

| Model | Split definition | Saved partition sizes |
|---|---|---|
| Linear SVM | StratifiedGroupKFold, five folds, seed 42, groups formed from SVM payloads | 19,002 train and 4,757 test payload/label entries |
| DistilBERT | Grouped 20% test split followed by grouped train/validation partition, seed 42, groups formed from assembled request text | 15,045 train, 5,016 validation, 5,016 test |

For threshold selection, a shared validation subset was built from SVM held-out payload groups intersected with DistilBERT validation request-text groups. Payloads appearing in DistilBERT training or test rows were excluded. It contains **1,121 requests** (450 benign, 671 malicious), 1,034 distinct payloads, and 1,034 distinct DistilBERT texts.

The final common test subset is the intersection of the SVM and DistilBERT test folds, with payloads found in DistilBERT training or validation excluded. It contains **1,088 requests** (436 benign, 652 malicious) and 1,027 unique inputs to each classifier. The validation subset is disjoint from the final common test inputs under the reconstructed group checks.

## IV. Evaluation Methodology

Validation threshold candidates 5, 6, and 8 were assessed before changing the implementation. Validation requests were processed by the actual Flask WAF at the original threshold; per-request integrated total scores were captured, then candidate final decisions were calculated by applying each candidate comparison to those captured scores. Threshold 5 was selected based only on validation results.

After approval, `BLOCK_THRESHOLD` was changed from 8 to 5 and the complete integrated WAF was run once on the final common test subset. The test prediction file's source-row IDs and labels were verified to be identical to those in the saved threshold-8 baseline. The threshold-5 test result was generated from actual Flask outcomes: HTTP 403 is blocked/malicious and every other response is not blocked/benign. No threshold candidate was selected using the final test results.

Malicious is the positive class. For each confusion matrix, rows are actual labels and columns are predicted labels ordered benign then malicious. The reported metrics are:

\[
\mathrm{Accuracy}=\frac{TP+TN}{TP+TN+FP+FN},\quad
\mathrm{Precision}=\frac{TP}{TP+FP},\quad
\mathrm{Recall}=\frac{TP}{TP+FN},
\]
\[
\mathrm{F1}=\frac{2\cdot\mathrm{Precision}\cdot\mathrm{Recall}}
{\mathrm{Precision}+\mathrm{Recall}},\quad
\mathrm{FPR}=\frac{FP}{FP+TN}.
\]

## V. Validation-Based Threshold Selection

**Table I. Candidate block-threshold results on the CSIC validation subset.**

| `BLOCK_THRESHOLD` | N | Benign | Malicious | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 5 | 1,121 | 450 | 671 | 657 | 450 | 0 | 14 | 98.75 | 100.00 | 97.91 | 98.95 | 0.00 |
| 6 | 1,121 | 450 | 671 | 188 | 450 | 0 | 483 | 56.91 | 100.00 | 28.02 | 43.77 | 0.00 |
| 8 | 1,121 | 450 | 671 | 188 | 450 | 0 | 483 | 56.91 | 100.00 | 28.02 | 43.77 | 0.00 |

Thresholds 6 and 8 produce the same validation outcomes because an ML-only positive contributes 5 points, whereas rule-positive scores start at 10. Threshold 5 allows an ML-only positive to meet the blocking boundary. It was selected for its higher validation recall with no observed false positives. DistilBERT's validation fold was also used for checkpoint selection, so this repeated validation use is a potential optimism limitation.

## VI. Individual Component Results

All component results below are measured on the same 1,088-request final common test subset. The rule component is positive when the rule score reaches the active threshold; observed rule scores are 0, 10, or 20, so its outcome is unchanged between thresholds 8 and 5.

**Table II. Component-level predictions on the CSIC common test subset.**

| Component | N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule engine | 1,088 | 183 | 436 | 0 | 469 | 56.89 | 100.00 | 28.07 | 43.83 | 0.00 |
| Linear SVM | 1,088 | 640 | 436 | 0 | 12 | 98.90 | 100.00 | 98.16 | 99.07 | 0.00 |
| Standalone DistilBERT | 1,088 | 625 | 433 | 3 | 27 | 97.24 | 99.52 | 95.86 | 97.66 | 0.69 |

Standalone DistilBERT is a component-only prediction pass over every test request. It is distinct from the selectively invoked DistilBERT outputs used in the live hybrid WAF.

## VII. Complete Hybrid WAF: Original and Revised Results

**Table III. Actual complete-system outcomes on the same CSIC test requests.**

| Configuration | N | Benign | Malicious | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Original `BLOCK_THRESHOLD = 8` | 1,088 | 436 | 652 | 183 | 436 | 0 | 469 | 56.89 | 100.00 | 28.07 | 43.83 | 0.00 |
| Approved `BLOCK_THRESHOLD = 5` | 1,088 | 436 | 652 | 640 | 436 | 0 | 12 | **98.90** | **100.00** | **98.16** | **99.07** | **0.00** |

The revised system added 457 true positives and reduced false negatives by 457, with no change in observed true negatives or false positives. Accuracy increased by 42.00 percentage points, recall by 70.09 points, and F1 by 55.24 points. Precision remained 100.00%, and FPR remained 0.00% on the 436 benign test requests.

**Final threshold-5 confusion matrix** (actual rows, predicted columns):

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 436 | 0 |
| Malicious | 12 | 640 |

The total is 1,088. These are final integrated HTTP outcomes, not a combination or average of component metrics.

## VIII. Results and Discussion

At threshold 8, the final hybrid decision was effectively rule-only: a positive rule score independently exceeded the threshold, while an ML-only contribution of 5 did not. The revised threshold aligns the score boundary with the existing ML contribution, allowing positive SVM/DistilBERT fusion outcomes to block when the rule score is zero.

The revised test recall of 98.16% is supported by 640 true positives and 12 false negatives. The remaining 12 requests had rule score zero and SVM prediction zero; because the selective policy invokes DistilBERT only on disagreement, all 12 were skipped. A separate standalone DistilBERT pass predicted malicious for 8 of these 12, but those were not live selective predictions. Thus the threshold change fixes the prior ML-only blocking gap but does not change the selector's consensus-negative behavior.

During threshold-5 test evaluation, DistilBERT was selectively invoked 457 times and all 457 requests were blocked under the new threshold. The final test input-parity flag matched the training helpers for all 1,088 requests.

## IX. Limitations and Historical Results

1. The final test set is a leakage-controlled intersection of two grouped held-out folds, not a random representative sample of all 61,065 CSIC rows. Malicious prevalence is 59.93% in this subset and 41.05% in the raw CSV.
2. There are 1,027 distinct classifier inputs across 1,088 request contexts; repeated inputs mean request rows are not all independent feature groups.
3. The shared validation set has the same selected class-prevalence limitation. It is drawn from DistilBERT validation groups, which were used for checkpoint selection, and from the SVM's held-out fold, whose aggregate component report had previously been computed.
4. The 0.00% test FPR is observed on 436 benign requests; it does not establish zero false alarms on future traffic.
5. Seventeen validation rows have an input-text difference caused by malformed embedded absolute URLs and Flask/Werkzeug test-client parsing of the resulting leading-double-slash request target. Direct DistilBERT inference predicted malicious for both text forms on all 17; no final test request has this parity issue.
6. Historical 120-request final-WAF results, extended evaluations, development data, and independent tests are not CSIC results and are excluded from all CSIC metrics and comparisons. They remain separately described in [`waf_evaluation_report.md`](../waf_evaluation_report.md).
7. The original threshold-8 test result existed before threshold selection. It is used only as the baseline for the revised same-sample comparison; it was not used to select threshold 5.

## X. Conclusion

The independently verified threshold-5 complete hybrid WAF result on the common CSIC test subset is **98.90% accuracy, 100.00% precision, 98.16% malicious recall, 99.07% F1, and 0.00% FPR**, with confusion matrix `[[436, 0], [12, 640]]`. The results show a substantial improvement over the original threshold-8 outcome on the same test requests. The change addresses the previous inability of ML-only scores to reach the block threshold. Twelve misses remain because rules and SVM both predicted benign and the disagreement-based selective policy skipped DistilBERT. Further changes to that policy require separate approval and evaluation.

## Reproducibility Artifacts

- Threshold validation and original-versus-revised results: [`hybrid_waf_threshold_comparison_report.md`](./hybrid_waf_threshold_comparison_report.md)
- Verification and parity audit: [`hybrid_waf_final_verification_report.md`](./hybrid_waf_final_verification_report.md)
- Final per-request threshold-5 outputs: [`threshold_5_test/`](./threshold_5_test/)
- Original threshold-8 WAF configuration backup: [`waf.py.pre_threshold_8.bak`](./waf.py.pre_threshold_8.bak)
