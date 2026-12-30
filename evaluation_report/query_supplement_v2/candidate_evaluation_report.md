# Supplemental Query-Traffic Candidate Evaluation

## Method

The candidate Linear SVM and DistilBERT were evaluated without modifying `waf.py`, the active threshold, or decision fusion. Candidate artifacts were loaded in memory into the existing WAF middleware. The final hybrid label is derived from the actual HTTP 403 block response; other route responses are counted as not blocked.

The synthetic supplemental set is a 50/50 paired challenge set with template-family grouped train/validation/test partitions. Its locked test was not used for training or selection. Four benign held-out analogues cover the target routes and parameter families. The exact `/products?category=electronics` input was excluded because it occurs in prior CSV datasets. The existing 1,088-row CSIC common holdout is reported separately.

The 1,088 CSIC holdout rows were cross-checked against the candidate SVM and DistilBERT CSIC training folds; neither candidate's training inputs overlap the holdout. The holdout contains 1,027 unique model input representations: 23 duplicated input groups account for 61 additional rows, and no duplicate group has conflicting labels. Results therefore retain the saved 1,088-row evaluation unit, but repeated requests mean rows are not all independent.

## Supplemental Partition Counts

| Partition | Requests | Benign | Malicious | Scenario groups |
|---|---:|---:|---:|---:|
| train | 720 | 360 | 360 | 360 |
| validation | 240 | 120 | 120 | 120 |
| locked_test | 240 | 120 | 120 | 120 |

### Candidate Validation Results

| Model | N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| svm | 240 | 120 | 120 | 0 | 0 | 100.00 | 100.00 | 100.00 | 100.00 | 0.00 |
| distilbert | 240 | 120 | 120 | 0 | 0 | 100.00 | 100.00 | 100.00 | 100.00 | 0.00 |

The SVM uses fixed existing hyperparameters. DistilBERT checkpoint selection uses validation F1 as in the existing training pipeline; the locked test is not used for selection.

## Results

| Dataset | Component | N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Active baseline / Supplemental locked test | svm | 240 | 120 | 0 | 120 | 0 | 50.00 | 50.00 | 100.00 | 66.67 | 100.00 |
| Active baseline / Supplemental locked test | distilbert_standalone | 240 | 120 | 0 | 120 | 0 | 50.00 | 50.00 | 100.00 | 66.67 | 100.00 |
| Active baseline / Supplemental locked test | complete_hybrid | 240 | 120 | 0 | 120 | 0 | 50.00 | 50.00 | 100.00 | 66.67 | 100.00 |
| Active baseline / Existing CSIC common holdout | svm | 1088 | 640 | 436 | 0 | 12 | 98.90 | 100.00 | 98.16 | 99.07 | 0.00 |
| Active baseline / Existing CSIC common holdout | distilbert_standalone | 1088 | 625 | 433 | 3 | 27 | 97.24 | 99.52 | 95.86 | 97.66 | 0.69 |
| Active baseline / Existing CSIC common holdout | complete_hybrid | 1088 | 640 | 436 | 0 | 12 | 98.90 | 100.00 | 98.16 | 99.07 | 0.00 |
| Supplement candidate / Supplemental locked test | svm | 240 | 114 | 118 | 2 | 6 | 96.67 | 98.28 | 95.00 | 96.61 | 1.67 |
| Supplement candidate / Supplemental locked test | distilbert_standalone | 240 | 120 | 120 | 0 | 0 | 100.00 | 100.00 | 100.00 | 100.00 | 0.00 |
| Supplement candidate / Supplemental locked test | complete_hybrid | 240 | 120 | 118 | 2 | 0 | 99.17 | 98.36 | 100.00 | 99.17 | 1.67 |
| Supplement candidate / Existing CSIC common holdout | svm | 1088 | 640 | 436 | 0 | 12 | 98.90 | 100.00 | 98.16 | 99.07 | 0.00 |
| Supplement candidate / Existing CSIC common holdout | distilbert_standalone | 1088 | 617 | 435 | 1 | 35 | 96.69 | 99.84 | 94.63 | 97.17 | 0.23 |
| Supplement candidate / Existing CSIC common holdout | complete_hybrid | 1088 | 640 | 436 | 0 | 12 | 98.90 | 100.00 | 98.16 | 99.07 | 0.00 |

## Confusion Matrices

### Active baseline — Supplemental locked test

- **svm** `[ [TN, FP], [FN, TP] ]`: `[[0, 120], [0, 120]]`
- **distilbert_standalone** `[ [TN, FP], [FN, TP] ]`: `[[0, 120], [0, 120]]`
- **complete_hybrid** `[ [TN, FP], [FN, TP] ]`: `[[0, 120], [0, 120]]`

Selective DistilBERT was invoked for 140 of 240 requests (58.33%).
Hybrid end-to-end latency: mean 190.12 ms, median 192.76 ms, min 178.47 ms, max 265.74 ms, p95 202.35 ms (240 requests).
Known benign regression cases: 0 were not WAF-blocked and 4 were WAF-blocked (4 total).

### Active baseline — Existing CSIC common holdout

- **svm** `[ [TN, FP], [FN, TP] ]`: `[[436, 0], [12, 640]]`
- **distilbert_standalone** `[ [TN, FP], [FN, TP] ]`: `[[433, 3], [27, 625]]`
- **complete_hybrid** `[ [TN, FP], [FN, TP] ]`: `[[436, 0], [12, 640]]`

Selective DistilBERT was invoked for 457 of 1088 requests (42.00%).
Hybrid end-to-end latency: mean 193.28 ms, median 184.35 ms, min 180.48 ms, max 274.53 ms, p95 215.15 ms (1088 requests).
Known benign regression cases: 0 were not WAF-blocked and 0 were WAF-blocked (0 total).

### Supplement candidate — Supplemental locked test

- **svm** `[ [TN, FP], [FN, TP] ]`: `[[118, 2], [6, 114]]`
- **distilbert_standalone** `[ [TN, FP], [FN, TP] ]`: `[[120, 0], [0, 120]]`
- **complete_hybrid** `[ [TN, FP], [FN, TP] ]`: `[[118, 2], [0, 120]]`

Selective DistilBERT was invoked for 28 of 240 requests (11.67%).
Hybrid end-to-end latency: mean 193.63 ms, median 190.89 ms, min 187.32 ms, max 238.50 ms, p95 214.39 ms (240 requests).
Known benign regression cases: 2 were not WAF-blocked and 2 were WAF-blocked (4 total).

### Supplement candidate — Existing CSIC common holdout

- **svm** `[ [TN, FP], [FN, TP] ]`: `[[436, 0], [12, 640]]`
- **distilbert_standalone** `[ [TN, FP], [FN, TP] ]`: `[[435, 1], [35, 617]]`
- **complete_hybrid** `[ [TN, FP], [FN, TP] ]`: `[[436, 0], [12, 640]]`

Selective DistilBERT was invoked for 457 of 1088 requests (42.00%).
Hybrid end-to-end latency: mean 202.22 ms, median 193.66 ms, min 184.73 ms, max 280.74 ms, p95 223.95 ms (1088 requests).
Known benign regression cases: 0 were not WAF-blocked and 0 were WAF-blocked (0 total).

## Known-Request Diagnostic Replay (Excluded from Metrics)

These four previously observed benign requests are replayed as a targeted diagnostic only. They are not part of the supplemental or CSIC test metrics; the category request also overlaps prior historical CSV data.

| Request | Active baseline WAF-blocked? | Candidate WAF-blocked? | Candidate HTTP status |
|---|---:|---:|---:|
| `/products?id=10` | Yes | Yes | 403 |
| `/search?q=mobile` | Yes | Yes | 403 |
| `/profile?name=John` | Yes | No | 404 |
| `/products?category=electronics` | Yes | No | 404 |

A request is counted as WAF-blocked only when the middleware returns HTTP 403. A non-403 response is not necessarily a successful application response; in this diagnostic replay, non-blocked requests returned HTTP 404 because no matching Flask route was available. For `/products?id=10` and `/search?q=mobile`, the candidate SVM still predicted malicious while DistilBERT predicted benign; the existing OR-based fusion therefore continued to block both.

## Environment and Limitations

- Platform: macOS-26.2-arm64-arm-64bit
- Python: 3.11.9
- PyTorch: 2.15.0
- scikit-learn: 1.7.2
- Transformers: 5.27.0
- Device: mps
- Supplemental examples are curated synthetic requests; results do not establish production traffic prevalence.
- The test is a locked, template-family held-out evaluation of the candidate run. No threshold or fusion tuning was performed.
- The superseded v1 supplemental candidate was excluded because an exact input overlap with prior evaluation data was found; all candidate results here use v2.
- Latencies are single-run local Flask test-client measurements on MPS with device synchronization and model loading excluded; they are descriptive and not production network latency estimates.
- On the supplementary locked test, the candidate hybrid reduced the baseline's 120 false positives to 2, while retaining 120/120 malicious detections. Those two false positives are consistent with the preserved OR-based fusion: the SVM predicted malicious and DistilBERT predicted benign for both, and either ML-positive result is sufficient for a block at threshold 5.
- The candidate's complete hybrid metrics on the CSIC common holdout are unchanged from the active baseline (98.90% accuracy, 100.00% precision, 98.16% recall, 99.07% F1, 0.00% FPR). This experiment demonstrates improvement on the synthetic supplemental challenge distribution, not a measured improvement on CSIC or production traffic.
- Historical reports and active model artifacts were not overwritten.

