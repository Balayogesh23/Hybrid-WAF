# Hybrid WAF Final Verification Report

**Project:** A Selective Hybrid Web Application Firewall Using Rule-Based Detection, Linear SVM, and DistilBERT  
**Verification date:** 2026-12-25  
**Scope:** Independently verify the saved threshold-5 CSIC result, investigate validation input-parity differences, verify the live request flow and split separation, and record limitations. No implementation, model, threshold, figure, log, or existing report was changed during this verification.

## 1. Final evaluation artifact

The threshold-5 integrated predictions are in [`csic_common_holdout_predictions_threshold_5.csv`](./threshold_5_test/csic_common_holdout_predictions_threshold_5.csv); the saved metrics and split checks are in [`csic_common_holdout_summary_threshold_5.json`](./threshold_5_test/csic_common_holdout_summary_threshold_5.json). The original threshold-8 baseline predictions are in [`csic_common_holdout_predictions.csv`](./csic_common_holdout_predictions.csv).

The original and revised prediction files contain the same 1,088 source-row IDs in the same order and the same ground-truth labels. The threshold-5 predictions were independently recalculated from those per-request labels and final WAF outcomes.

## 2. Metric and confusion-matrix verification

Malicious is the positive class. Confusion matrices below use actual labels as rows and predicted labels as columns, ordered **benign, malicious**.

| Metric | Independently verified value |
|---|---:|
| Total requests | 1,088 |
| Benign | 436 |
| Malicious | 652 |
| TP | 640 |
| TN | 436 |
| FP | 0 |
| FN | 12 |
| Accuracy | 98.8971% (98.90%) |
| Precision | 100.0000% (100.00%) |
| Malicious recall | 98.1595% (98.16%) |
| F1-score | 99.0712% (99.07%) |
| False positive rate | 0.0000% (0.00%) |

Confusion matrix:

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 436 | 0 |
| Malicious | 12 | 640 |

The matrix total is `436 + 0 + 12 + 640 = 1,088`, equal to the prediction count. Independent formula checks:

- Accuracy = `(TP + TN) / N` = `(640 + 436) / 1,088` = 98.8971%.
- Precision = `TP / (TP + FP)` = `640 / 640` = 100%.
- Recall = `TP / (TP + FN)` = `640 / 652` = 98.1595%.
- F1 = `2 × Precision × Recall / (Precision + Recall)` = 99.0712%.
- FPR = `FP / (FP + TN)` = `0 / 436` = 0%.

The saved summary confusion matrix matches the per-request prediction CSV. No zero denominator occurs.

The original threshold-8 result was independently checked from its saved per-request CSV on the same row IDs and labels: TP=183, TN=436, FP=0, FN=469; accuracy=56.8934%, precision=100%, recall=28.0675%, F1=43.8323%, and FPR=0%. Both matrices total 1,088.

## 3. Validation/test separation

### Threshold selection

Threshold selection used the CSIC validation subset only. The measured candidate set was:

| Threshold | Validation N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 5 | 1,121 | 657 | 450 | 0 | 14 | 98.75 | 100.00 | 97.91 | 98.95 | 0.00 |
| 6 | 1,121 | 188 | 450 | 0 | 483 | 56.91 | 100.00 | 28.02 | 43.77 | 0.00 |
| 8 | 1,121 | 188 | 450 | 0 | 483 | 56.91 | 100.00 | 28.02 | 43.77 | 0.00 |

The validation subset was reconstructed from SVM held-out payload groups and DistilBERT validation text groups. It excluded payloads found in DistilBERT training or test rows. It contains 450 benign and 671 malicious requests. The final common test set was not loaded or scored during this threshold comparison.

### Final test construction and separation

- The CSIC SVM training helper defines a grouped 5-fold train/test partition by payload (seed 42) and no separate validation partition.
- The DistilBERT helper defines grouped train, validation, and test folds by assembled request text (seed 42): 15,045 train, 5,016 validation, and 5,016 test entries.
- The final common test uses the intersection of the SVM test payload groups and DistilBERT test text groups, with further exclusions for payloads occurring in DistilBERT training or validation data.
- The 1,121-request threshold-validation subset has no overlap with the final test by selected payload or DistilBERT text groups. The final test has no overlap with SVM training payloads or DistilBERT training/validation texts and payloads under the saved checks.
- The original threshold-8 and revised threshold-5 test files have identical source-row IDs and labels.

The threshold-5 final test result was measured after the validation-based choice and approval. The test set had previously been evaluated under threshold 8 to establish the baseline; its outcomes were not used for threshold selection. Thus, the final test was not pristine in the sense of never having a prior baseline measurement, but it remained excluded from selection of threshold 5.

### Split limitations

The shared validation set is not a new random sample. It uses DistilBERT's validation fold, which was also used to choose the fine-tuned checkpoint by validation F1. It also draws from the SVM's saved held-out fold; the SVM training report's aggregate test metrics had previously been computed on that full fold. These are calibration limitations, but neither set overlaps the final common test inputs under the recorded checks.

The final common test is a selected intersection, not the full CSIC population. It has 652/1,088 malicious requests (59.93%), versus 25,065/61,065 (41.05%) in the full CSIC file, and 1,027 unique classifier inputs across 1,088 request contexts. Generalization to all CSIC traffic or production traffic is not established by this subset.

## 4. Investigation of the 17 validation input-parity differences

### Affected rows

All 17 affected validation rows are malicious-labeled records with the same malformed URL value and the same DistilBERT training/runtime input pair. Their CSIC source CSV row numbers are:

`42430, 43194, 44187, 46139, 49628, 49843, 50455, 51335, 51691, 52500, 52921, 55114, 55727, 56094, 57417, 59082, 60955`

The source URL is:

```text
http://localhost:8080http://localhost:9090/examplesWebApp/OrderParser.jsp?xmlfile=C:/bea/weblogic81/samples/server/examples/src/examples/xml/orderParser/order.xml HTTP/1.1
```

### Exact normalized input difference

DistilBERT training-helper input:

```text
xmlfile=c:/bea/weblogic81/samples/server/examples/src/examples/xml/orderparser/order.xml //localhost:9090/exampleswebapp/orderparser.jsp get
```

DistilBERT runtime input observed in the Flask test-request context:

```text
xmlfile=c:/bea/weblogic81/samples/server/examples/src/examples/xml/orderparser/order.xml /exampleswebapp/orderparser.jsp get
```

The differing fragment is the training-helper path suffix `//localhost:9090` versus no such fragment in runtime. The query value, remaining path text, method, lowercasing, and normalization are otherwise the same.

### Cause and prediction effect

The CSIC URL is malformed: an absolute URL has been concatenated directly to another absolute URL (`localhost:8080http://localhost:9090`). The DistilBERT training helper calls `urlsplit()` on that string and uses the resulting path, which begins `//localhost:9090/...`. The evaluation request builder passes that leading-double-slash value as the request target. Werkzeug's test-client URL parsing interprets a `//host/path` target as a network-path reference, treats `localhost:9090` as the authority, and supplies only `/examplesWebApp/OrderParser.jsp` as the runtime path. `waf.collect_transformer_data()` uses `request.path`, which produces the runtime form shown above.

This is not a difference in URL decoding, HTML unescaping, case normalization, tokenizer configuration, or model weights. It is a request-target interpretation difference arising from the malformed embedded URL and test-client parsing.

The active DistilBERT model was directly evaluated on both distinct normalized strings. It predicted malicious (`1`) for the training-helper form and malicious (`1`) for the runtime form. Thus the feature text differs for all 17 rows, but **the predicted class changed for 0/17**. The mismatch did not alter DistilBERT's class prediction for these rows.

### Final-test parity

The threshold-5 per-request test file records `feature_extraction_matched_training=1` for **all 1,088/1,088 final-test requests**. The saved summary also records feature parity for every final test request. No final test request has this input-parity issue.

## 5. Verified integrated architecture

The listed architecture matches the active request-processing stages in [`waf.py`](../../waf.py):

1. **HTTP request collection and normalization:** `collect_request_data()` joins path, raw query string, body, headers, and cookies; `normalize()` URL-decodes, HTML-unescapes, handles `%uXXXX`, and lowercases.
2. **Rule-based detection:** `evaluate_rules()` receives the normalized complete request and raw request.
3. **Linear SVM classification:** `collect_payload_only()` builds query `name=value` fields plus body; `ml_predict()` applies the saved character TF-IDF vectorizer and active Linear SVM.
4. **Selective DistilBERT:** the request text contains query `name=value` fields, body, path, and method. DistilBERT runs when `(rule_score > 0 and SVM == 0)` or `(rule_score == 0 and SVM == 1)`.
5. **Final score fusion:** on disagreement, the ML prediction is SVM-positive OR DistilBERT-positive. The ML score is 5 for a positive final ML prediction and 0 otherwise; the final risk score is `rule_score + ml_score`.
6. **Allow/Block response:** the active setting is `BLOCK_THRESHOLD = 5`. A score at least 5 results in HTTP 403; otherwise the request is not blocked by the WAF. A non-403 route response (including a route-level 404) is counted as not blocked in the evaluation.

The current configuration is `BLOCK_THRESHOLD = 5`, `ML_SCORE = 5` in [`waf.py`](../../waf.py#L72). A positive ML prediction alone contributes exactly 5 and therefore reaches the block threshold. Rule matches add at least 10 and also block. This is the intended effect of the approved threshold adjustment; no other decision logic changed.

## 6. Explanation of the 12 remaining false negatives

The saved threshold-5 test predictions show that all 12 false negatives have:

- `rule_score = 0`;
- `svm_prediction = 0`;
- `selective_distilbert_invoked = 0`.

The selector only invokes DistilBERT on disagreement. When both rule score and SVM prediction are zero, neither invocation condition is true, so DistilBERT is skipped. Threshold 5 cannot help when all components in the live path produce a negative result, because `ml_score` remains zero and the total score remains zero.

The separate standalone DistilBERT prediction file labels 8 of these same 12 requests positive and 4 negative. These are counterfactual standalone outputs, not live selective predictions. A future change to the selection policy could be investigated separately, but no such change was made here.

## 7. Historical results and additional limitations

Historical 120-request final-WAF results, extended evaluation results, development runs, and independent test results remain separate from CSIC. They are not included in any CSIC count, metric, or combined accuracy. The earlier [`waf_evaluation_report.md`](../waf_evaluation_report.md) reports those non-CSIC results separately.

The 0% FPR is observed on 436 benign requests in this selected test subset; it does not prove a zero false-positive rate on the broader dataset or production traffic. The validation subset's DistilBERT input mismatch did not change class predictions in the direct check, and none of those 17 requests is in the final test subset. The test and validation class proportions differ from the raw CSIC distribution.

## 8. Recommendations requiring separate approval

No correction was applied as part of this verification.

1. Consider correcting the **evaluation request builder** to represent malformed embedded-URL rows explicitly and consistently, rather than allowing a scheme-relative URL parse to remove the leading host-like path fragment. Any revised evaluation should be reported separately and must not overwrite these results.
2. If broader recall is required, review whether the selective policy should inspect some rule-negative/SVM-negative requests. The current evidence shows 12 remaining false negatives and 8 positive standalone DistilBERT predictions among them. Any change would modify WAF decision behavior and requires separate approval and a new held-out evaluation.

## 9. Preservation confirmation

During this final verification, no source code, threshold, model, tokenizer, vectorizer, checkpoint, graph, existing report, dataset, or persistent WAF log was changed. Only the two requested new Markdown reports were created.
