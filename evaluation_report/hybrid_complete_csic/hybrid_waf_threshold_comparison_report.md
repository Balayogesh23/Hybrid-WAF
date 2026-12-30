# Hybrid WAF Threshold Comparison Report

**Project:** A Selective Hybrid Web Application Firewall Using Rule-Based Detection, Linear SVM, and DistilBERT  
**Status:** Validation analysis complete; approved threshold 5 applied; final common CSIC test evaluated once.  
**Scope:** Compare candidate `BLOCK_THRESHOLD` values on a leakage-checked CSIC validation subset, then measure the approved setting on the final common held-out test. The threshold change was applied only after approval. No model was retrained and no model artifact was modified.

## 1. Executive summary

The measured validation results favor **`BLOCK_THRESHOLD = 5`** for the current `ML_SCORE = 5` configuration, subject to the limitations below:

- At threshold 5, validation recall was **97.91%**, accuracy **98.75%**, F1 **98.95%**, and FPR **0.00%**.
- At the current threshold 8, validation recall was **28.02%**, accuracy **56.91%**, F1 **43.77%**, and FPR **0.00%**.
- Thresholds 6 and 8 produced the same decisions on this validation set because model-only risk scores equal 5 while rule-positive scores are at least 10.

Threshold 5 blocked 469 additional malicious validation requests and produced no false positives among 450 benign validation requests. This is measured evidence on the validation subset, not a guarantee of zero false positives on the held-out test set or production traffic.

After the validation results were presented, the user approved threshold 5. The original [WAF configuration backup](./waf.py.pre_threshold_8.bak) was created and byte-verified before the single-line threshold change. The complete WAF was then evaluated once at threshold 5 on the final common held-out test. The trained models and their artifacts were not changed.

## 2. Existing split definitions inspected

The split definitions were verified in [`train_csic.py`](../../train_csic.py) and [`train_csic_distilbert.py`](../../transformer/train_csic_distilbert.py):

| Model/split | Existing definition | Saved sizes | Use in this analysis |
|---|---|---:|---|
| CSIC Linear SVM | `StratifiedGroupKFold`, 5 folds, shuffle enabled, seed 42; groups are SVM payloads | 19,002 train and 4,757 test payload/label entries; 18,983 train payload groups and 4,748 test groups | SVM test payload groups were intersected with DistilBERT validation groups to form a shared hybrid validation subset. No selected payload overlaps SVM training. |
| CSIC DistilBERT | First grouped 5-fold split reserves 20% for test; remaining 80% is split into 75% train and 25% validation with grouped 4-fold split, seed 42 | 15,045 train, 5,016 validation, 5,016 test entries | The validation text groups were used. Payloads found in DistilBERT train or test rows were excluded from the shared validation subset. |

The CSIC SVM training script defines **no separate validation split**; it fits on its training fold and reports a held-out test result. The DistilBERT validation fold was used during fine-tuning to select the best checkpoint by validation F1. Thus the subset below is validation data for DistilBERT and held out from SVM fitting, but DistilBERT checkpoint selection and this new threshold selection both use this validation fold. Results may be somewhat optimistic from this repeated validation use.

The other files named `validation.csv`, `runtime_validation.csv`, and `payload_validation.csv` belong to `waf_dataset.csv`, runtime datasets, and an augmented payload dataset—not the active CSIC-trained model's shared split. They were not used.

## 3. Shared CSIC validation subset and leakage checks

To assess the full WAF, rather than one classifier in isolation, the validation requests were reconstructed from CSIC and selected as follows:

1. Keep samples in the existing SVM held-out payload groups.
2. Keep samples in DistilBERT's saved validation request-text groups.
3. Exclude payloads found in DistilBERT training rows or DistilBERT test rows.
4. Deduplicate exact request signatures.
5. Confirm the selected subset is disjoint from the final common held-out hybrid test inputs.

| Validation subset property | Result |
|---|---:|
| Requests | 1,121 |
| Benign | 450 |
| Malicious | 671 |
| Unique payloads / DistilBERT texts | 1,034 / 1,034 |
| Overlap with SVM train payloads | 0 |
| Overlap with DistilBERT train payloads or texts | 0 |
| Overlap with DistilBERT test payloads or texts | 0 |
| Final common hybrid test set loaded/scored for threshold selection | No |

This is a common validation subset, not a newly created random split. It also reuses groups from the SVM's saved held-out fold for validation; the SVM training report's aggregate test metrics were previously computed over that full fold. The validation subset is disjoint from the **final common integrated-WAF test subset** used for the earlier 1,088-request evaluation.

Validation class prevalence is 671/1,121 (**59.86% malicious**), higher than the raw CSIC file's 25,065/61,065 (**41.05%**). Interpret accuracy and precision in light of this selected class balance; recall, FPR, and confusion matrices are also reported.

## 4. Evaluation method

- Each validation request was sent through the actual Flask test client and unchanged WAF middleware using the active SVM/vectorizer and DistilBERT/tokenizer.
- The WAF ran with the original threshold of 8. Its per-request rule and ML scores were captured in memory; log writes were redirected in memory to `/dev/null`.
- Candidate outcomes were replayed from those exact integrated total scores using thresholds **5, 6, and 8**. Because only the block comparison changes, `score >= candidate_threshold` exactly represents the corresponding decision for each captured request. The active threshold-8 result was checked against the actual Flask HTTP 403 responses for all 1,121 requests.
- No source configuration was modified, no model was retrained, and no model artifact was written.
- Metrics treat malicious as positive. Confusion matrices use actual rows and predicted columns ordered benign, malicious. Zero denominators are defined as zero.

### Input parity note

The SVM runtime input matched its CSIC training helper for **1,121/1,121** requests. DistilBERT runtime input matched its helper for **1,104/1,121**; **17 requests differed**. The mismatches are malformed CSIC URL records containing a second embedded absolute URL (for example, a URL with adjacent `localhost:8080http://localhost:9090` hosts). The trainer's URL parser retains a doubled-slash path component, while the Flask/Werkzeug test-client request-target parsing reduces that component before `request.path` is collected.

Those requests were retained in the validation metrics because the objective is to measure the actual integrated WAF request path. This mismatch is a validation limitation and is disclosed rather than silently filtering those records. The previously evaluated 1,088-request final test subset had recorded feature parity for every request.

## 5. Validation results by candidate threshold

**Table I. Complete integrated WAF decisions on the 1,121-request CSIC validation subset.**

| `BLOCK_THRESHOLD` | N | Benign | Malicious | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Malicious recall (%) | F1 (%) | FPR (%) | Confusion matrix |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **5 (candidate)** | 1,121 | 450 | 671 | 657 | 450 | 0 | 14 | **98.75** | **100.00** | **97.91** | **98.95** | **0.00** | `[[450, 0], [14, 657]]` |
| 6 | 1,121 | 450 | 671 | 188 | 450 | 0 | 483 | 56.91 | 100.00 | 28.02 | 43.77 | 0.00 | `[[450, 0], [483, 188]]` |
| **8 (current)** | 1,121 | 450 | 671 | 188 | 450 | 0 | 483 | **56.91** | **100.00** | **28.02** | **43.77** | **0.00** | `[[450, 0], [483, 188]]` |

Threshold 6 and threshold 8 are identical on this set. Observed total scores were 0, 5, 10, 15, and 25: an ML-only positive contributes 5, while any positive rule score starts at 10. Consequently, any threshold above 5 and at or below 10 blocks the rule-positive cases but not ML-only cases. Threshold 5 is the transition that makes an ML-only positive sufficient for blocking.

## 6. Recall and false-positive trade-off

Moving from threshold 8 to 5 on validation:

- Malicious true positives rose from **188 to 657** (469 additional detections).
- False negatives fell from **483 to 14**.
- Malicious recall rose from **28.02% to 97.91%**.
- Accuracy rose from **56.91% to 98.75%** and F1 from **43.77% to 98.95%**.
- False positives remained **0/450**, so the observed validation FPR stayed at **0.00%** and precision at **100.00%**.

The operational trade-off is that ML-only positives are now blocked rather than merely assigned a suspicious score. The held-out test evaluation is reported in Section 8. The absence of false alarms in 450 validation and 436 test benign requests does not establish zero production FPR; production behavior still requires careful monitoring.

## 7. Selection recommendation

Based only on the validation results, **`BLOCK_THRESHOLD = 5` was selected**. It is the only tested candidate that makes an ML-only score sufficient to block and it substantially improves malicious recall without an observed validation FPR increase.

This recommendation was based only on validation metrics. It was applied after approval; the later test result was not used to select or change the candidate.

## 8. Original versus approved held-out comparison

The original threshold-8 result and the approved threshold-5 result below use the **same 1,088 test requests and labels**. The baseline outputs already existed before threshold selection. The threshold-5 integrated run was performed once after approval. The held-out test was not used to select the threshold.

| Complete hybrid configuration | Test requests | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) | Confusion matrix |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Original threshold 8 | 1,088 | 183 | 436 | 0 | 469 | 56.89 | 100.00 | 28.07 | 43.83 | 0.00 | `[[436, 0], [469, 183]]` |
| Approved threshold 5 | 1,088 | 640 | 436 | 0 | 12 | **98.90** | **100.00** | **98.16** | **99.07** | **0.00** | `[[436, 0], [12, 640]]` |

The approved setting added **457 true positives**, removed **457 false negatives**, and produced no additional false positives on this test set. Relative to threshold 8, test accuracy increased by **42.00 percentage points**, recall by **70.09 points**, and F1 by **55.24 points**; precision and FPR were unchanged.

The test result is from the actual integrated Flask WAF response (HTTP 403 = blocked), not a score assembled from standalone model metrics. On this set, the 457 selectively invoked DistilBERT cases were all blocked. The 12 remaining false negatives had rule score 0 and SVM prediction 0; the existing disagreement gate did not invoke DistilBERT for them.

The test partition had previously been evaluated at threshold 8 to establish the original baseline. The threshold-5 prediction file confirms identical source-row IDs and labels against that baseline. No test-set result was used during threshold selection; threshold 5 was evaluated on it only after approval.

## 9. Change and artifact status

The only implementation change was `BLOCK_THRESHOLD = 8` to `BLOCK_THRESHOLD = 5` in [`waf.py`](../../waf.py#L72). The original full file is backed up as [`waf.py.pre_threshold_8.bak`](./waf.py.pre_threshold_8.bak); both backup and original had SHA-256 `a4bb37f8dbd463ae2be9d1512b2dfa9d8e92c19877a9a2e504031b807ec7ce59` before the edit. The current WAF file hash is `5012e828e8c2372e7733ddcc0c01cc008faf2038c8a95e3815f0445c76644583`.

No SVM or DistilBERT model, tokenizer, vectorizer, checkpoint, training script, dataset, or persistent WAF log was modified. No model was retrained. The saved per-request threshold-5 test predictions and machine-readable metrics are in [`threshold_5_test/`](./threshold_5_test/):

- [`csic_common_holdout_predictions_threshold_5.csv`](./threshold_5_test/csic_common_holdout_predictions_threshold_5.csv)
- [`csic_common_holdout_summary_threshold_5.json`](./threshold_5_test/csic_common_holdout_summary_threshold_5.json)

### Evidence files

- Current WAF flow and configuration: [`waf.py`](../../waf.py)
- SVM split and feature extraction: [`train_csic.py`](../../train_csic.py)
- DistilBERT split and feature extraction: [`train_csic_distilbert.py`](../../transformer/train_csic_distilbert.py)
- Prior final held-out evaluation and split audit: [`hybrid_waf_complete_evaluation_report.md`](./hybrid_waf_complete_evaluation_report.md), [`csic_common_holdout_summary.json`](./csic_common_holdout_summary.json)
