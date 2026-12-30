# A Selective Hybrid Web Application Firewall Using Rule-Based Detection, Linear SVM, and DistilBERT

## 1. Evaluation Objective

This evaluation measures the actual final Allow/Block response produced by the existing integrated WAF on a CSIC 2010 test subset that is held out from both active classifiers. Rule-only, Linear SVM-only, and standalone DistilBERT predictions are also measured on those same requests. No classifier was retrained, and no WAF decision logic or model artifact was changed.

The hybrid prediction is derived from the real Flask test-client response: HTTP 403 is counted as **Blocked/Malicious**; any other response is counted as **Not blocked/Benign** for the WAF decision metric.

## 2. Project Architecture

The request path was verified in [`waf.py`](../../waf.py) and [`rule_engine.py`](../../rule_engine.py):

1. The WAF collects the request path, raw query string, body, headers, and cookies, then normalizes this complete request and calls `evaluate_rules`.
2. It extracts query parameters as `name=value` pairs plus the body and calls the active Linear SVM through `ml_predict`.
3. It builds DistilBERT input from query `name=value` pairs, body, path, and method. DistilBERT is invoked only when:
   - `rule_score > 0` and the SVM predicts 0; or
   - `rule_score == 0` and the SVM predicts 1.
4. On disagreement, the ML prediction is `SVM-positive OR DistilBERT-positive`; without disagreement it remains the SVM prediction.
5. The final score is `rule_score + ML_SCORE` when the final ML prediction is positive, otherwise `rule_score`. The WAF blocks only when the score is at least `BLOCK_THRESHOLD`; the active values are `ML_SCORE = 5` and `BLOCK_THRESHOLD = 8`. A blocked request exits with HTTP 403.

The active SVM and vectorizer are loaded from `transformer/payload_experiment/structured_model/`. The active DistilBERT model and tokenizer are loaded from `transformer/runtime_distilbert/`. The evaluation uses these active artifacts.

## 3. Dataset Description

The source file [`data/csic_database.csv`](../../data/csic_database.csv) contains **61,065** labeled rows: **36,000 benign** and **25,065 malicious**. Its request records include a method, URL, headers, optional body, and binary `classification` label (`0` benign, `1` malicious).

The common held-out evaluation contains **1,088 distinct request records**: **436 benign** and **652 malicious**. It contains 1,027 distinct payload inputs and 1,027 distinct DistilBERT text inputs; some feature inputs occur in multiple request contexts. Exact duplicate request signatures were removed.

## 4. Evaluation Methodology

- Each selected CSIC record was reconstructed as a Flask request using its method, URL path and query, body, and available headers.
- Each request was passed through the existing `app.test_client()` and the actual `before_request` WAF pipeline. The hybrid result is the final HTTP 403 vs non-403 outcome—not a combination or average of component metrics.
- Rule and SVM component results use the outputs recorded during that same integrated request.
- Standalone DistilBERT component results use the active model on every common test request. This separate all-samples component pass does not change the WAF's selective invocation behavior or the recorded hybrid outcome.
- Pass-through instrumentation counted WAF stage calls and checked, for every test request, that its SVM and DistilBERT inputs matched the existing CSIC training feature extractors.
- The WAF's persistent log target was redirected in memory to `/dev/null`; `waf_logs.jsonl` was not changed.
- Malicious is the positive class. Confusion matrices use rows = actual class and columns = predicted class, ordered benign then malicious.
- For any zero denominator, the corresponding metric is defined as 0.0.

## 5. Test Split and Leakage Prevention

The saved training reports describe different grouped splits:

| Model split | Saved split details |
|---|---|
| Linear SVM | StratifiedGroupKFold, fold 1 of 5, seed 42; 4,757 test payload/label entries |
| DistilBERT | StratifiedGroupKFold, seed 42; 15,045 train, 5,016 validation, and 5,016 test request-text entries |

Because the split units and test sizes differ, the two full saved test folds are not directly comparable. For this integrated evaluation, the test set was constructed from their **intersection**: a request had to be in the SVM test payload groups and the DistilBERT test request-text groups. Additionally, every selected payload was excluded if it occurred in any DistilBERT training or validation request. This protects against cross-model payload reuse, including payloads appearing under a different path or method. The split construction is in [`evaluate_hybrid_csic.py`](./evaluate_hybrid_csic.py).

The resulting common test set contains 1,088 request records and 1,027 distinct model-input groups. It uses no payload groups from the SVM training fold, no DistilBERT training/validation request texts, and no payloads found in DistilBERT training/validation rows. The intersection is a subset of the existing held-out folds, not a newly randomized split. Its class distribution (59.93% malicious) differs from the original CSV distribution; this is a limitation when generalizing the measured scores.

## 6. Individual Component Results

All three component rows below use the same 1,088 requests and labels.

### Rule engine

The component prediction is positive when the rule score reaches the active block threshold. It detected 183 of 652 malicious requests and did not flag any of the 436 benign requests.

### Character TF-IDF + Linear SVM

The recorded active `ml_predict` output detected 640 of 652 malicious requests and did not flag any benign requests on this common subset. SVM inference ran for all 1,088 requests.

### Standalone DistilBERT

The active DistilBERT model, evaluated independently on all 1,088 inputs, detected 625 of 652 malicious requests and flagged 3 of 436 benign requests. These standalone predictions are distinct from selective calls made during the hybrid run.

## 7. Complete Hybrid WAF Results

The complete WAF blocked **183 of 1,088** requests. Its confusion matrix is **TP=183, TN=436, FP=0, FN=469**; accuracy is **56.89%**, precision **100.00%**, malicious recall **28.07%**, F1 **43.83%**, and FPR **0.00%**.

These are actual integrated results: each hybrid prediction comes from the response returned after the WAF's rules, active SVM, selective DistilBERT stage, score fusion, and block threshold. The hybrid prediction matched the rule-only prediction for all 1,088 requests.

This equality follows from the verified current scoring logic: rule detections add at least 10 points and therefore reach the threshold of 8 on their own; when rules add zero, even a positive ML result adds only 5 points and cannot reach the threshold. Thus, with these unchanged weights and threshold, the SVM and DistilBERT do not change the final Allow/Block outcome.

## 8. Confusion Matrices

Rows are actual labels; columns are predicted labels. Order is **Benign, Malicious**.

**Rule engine — CSIC common holdout (N = 1,088)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 436 | 0 |
| Malicious | 469 | 183 |

**Linear SVM — CSIC common holdout (N = 1,088)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 436 | 0 |
| Malicious | 12 | 640 |

**Standalone DistilBERT — CSIC common holdout (N = 1,088)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 433 | 3 |
| Malicious | 27 | 625 |

**Complete hybrid WAF — CSIC common holdout (N = 1,088)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 436 | 0 |
| Malicious | 469 | 183 |

## 9. Performance Comparison Table

**Table I. Component and complete-system results on the same CSIC 2010 common held-out requests.**

| Component | N | Benign | Malicious | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule engine | 1,088 | 436 | 652 | 183 | 436 | 0 | 469 | 56.89 | 100.00 | 28.07 | 43.83 | 0.00 |
| Linear SVM | 1,088 | 436 | 652 | 640 | 436 | 0 | 12 | 98.90 | 100.00 | 98.16 | 99.07 | 0.00 |
| Standalone DistilBERT | 1,088 | 436 | 652 | 625 | 433 | 3 | 27 | 97.24 | 99.52 | 95.86 | 97.66 | 0.69 |
| Complete hybrid WAF | 1,088 | 436 | 652 | 183 | 436 | 0 | 469 | 56.89 | 100.00 | 28.07 | 43.83 | 0.00 |

The full saved SVM and DistilBERT test reports use different complete test partitions; their aggregate scores are not substituted for this common-subset comparison.

## 10. Selective DistilBERT Invocation Analysis

| Stage | Requests/calls | Share of test requests |
|---|---:|---:|
| Rule engine evaluated | 1,088 | 100.00% |
| SVM prediction function called | 1,088 | 100.00% |
| SVM classifier inference on non-empty input | 1,088 | 100.00% |
| DistilBERT invoked by the integrated WAF | 457 | 42.00% |
| Standalone DistilBERT component predictions (separate pass) | 1,088 | 100.00% |

All 457 selective invocations were cases with `rule_score == 0` and SVM prediction 1; there were no invocations from the other disagreement branch. DistilBERT predicted malicious for 439 of these and benign for 18. All 457 requests were actually malicious, but **none was blocked** by the complete WAF. In this branch, a positive ML result contributes only 5 points, below the blocking threshold of 8.

## 11. Latency Analysis

Latency was measured for every integrated request using `time.perf_counter()` around the in-process Flask `test_client.open()` call. Model loading and synthetic warm-up were excluded. The measurement includes WAF request processing, selective inference when invoked, and the Flask response; it does not include network or external server latency. WAF logging was directed to `/dev/null`. The separate standalone DistilBERT component pass was not included.

| Requests measured | Mean (ms) | Median (ms) | Minimum (ms) | Maximum (ms) | 95th percentile (ms) |
|---:|---:|---:|---:|---:|---:|
| 1,088 | 204.23 | 196.03 | 190.03 | 305.37 | 225.11 |

The 95th percentile uses linear interpolation. Measurements were collected on macOS 26.2 arm64 using the MPS device, Python 3.11.9, PyTorch 2.15.0, Transformers 5.27.0, and scikit-learn 1.7.2. These are in-process measurements, not deployed-network response times.

## 12. Results and Discussion

The individual classifiers perform strongly on this common held-out subset: Linear SVM accuracy is 98.90% and standalone DistilBERT accuracy is 97.24%. The rule engine is substantially weaker, with 28.07% malicious recall.

Most importantly, the measured **complete hybrid WAF accuracy is 56.89%**, not the mean or combination of the individual model scores. Its output is identical to the rule engine on every test request. The source-level score configuration explains why: a rule hit is sufficient to block, while an ML-only positive cannot reach the blocking threshold. DistilBERT was selectively invoked on 42.00% of requests, but none of those invocations led to a block in this test.

Accordingly, the strong component classifier metrics do not translate into improved final WAF detection under the current fusion and blocking settings. The hybrid result exposes a significant integration-level limitation while leaving the implementation unchanged, as requested.

## 13. Limitations

1. The common test set is the conservative intersection of existing model test folds, further filtered to remove payloads present in DistilBERT training or validation. Its 1,088 requests are not a fresh random sample of all 61,065 CSV rows.
2. Although there are 1,088 distinct request contexts, they represent 1,027 distinct inputs to each classifier. Performance therefore reflects the CSIC feature distribution and can be affected by repeated model-input groups across different request contexts.
3. The common test class balance is 436 benign and 652 malicious; it differs from the full source file. Accuracy should be interpreted with the confusion matrix, recall, and FPR.
4. The WAF was evaluated in-process with Flask's test client. Network, reverse-proxy, and production-server latency were not measured.
5. Historical 120-request outputs, development results, the old independent suite, and `waf_logs.jsonl` were not mixed into CSIC metrics. Historical results are separate datasets and are not used as evidence for this CSIC evaluation.
6. Zero-denominator metrics are defined as zero. No zero denominator occurred in the reported main results.

## 14. Reproducibility Details

Evaluation files are stored separately from source, model, and existing report files:

- Integrated WAF evaluator: [`evaluate_hybrid_csic.py`](./evaluate_hybrid_csic.py)
- Standalone DistilBERT prediction audit: [`predict_standalone_distilbert.py`](./predict_standalone_distilbert.py)
- Per-request integrated predictions (no raw request payloads): [`csic_common_holdout_predictions.csv`](./csic_common_holdout_predictions.csv)
- Per-request standalone DistilBERT predictions: [`csic_standalone_distilbert_predictions.csv`](./csic_standalone_distilbert_predictions.csv)
- Machine-readable summary and validation checks: [`csic_common_holdout_summary.json`](./csic_common_holdout_summary.json)

The evaluator reconstructs the saved splits using seed 42, enforces the common leakage filters, checks feature-extraction parity for all integrated requests, and refuses to overwrite existing output files. It does not call either training entry point. The standalone audit verifies its per-request outputs against the saved component confusion matrix.

TP/TN/FP/FN and every metric were recalculated from per-request predictions and independently checked against the confusion matrices. Confusion totals equal 1,088 for every component. The F1 and FPR values were checked against their stated formulas. The integrated WAF predicted 403 for exactly 183 requests, and its hybrid labels matched rule-only labels on all 1,088 rows. The persistent WAF log and all active model/tokenizer/vectorizer timestamps remained unchanged.

## 15. Final Conclusion

On the valid common CSIC held-out subset, the **complete integrated WAF achieved 56.89% accuracy, 100.00% precision, 28.07% malicious recall, 43.83% F1, and 0.00% FPR**. Its confusion matrix is `[[436, 0], [469, 183]]` (actual benign/malicious by predicted benign/malicious), over 1,088 requests (436 benign, 652 malicious).

The active SVM and DistilBERT individually achieved 98.90% and 97.24% accuracy on the same requests, but those component results did not carry through to the final block decision. DistilBERT was selectively invoked 457 times (42.00%); no selectively invoked request was blocked. The measured mean in-process pipeline latency was 204.23 ms/request.

No existing WAF source, thresholds, rules, model, tokenizer, vectorizer, checkpoint, persistent log, or prior report was modified. No model was retrained.
