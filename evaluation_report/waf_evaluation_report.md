# Experimental Evaluation of the Hybrid Web Application Firewall

**Evaluation date:** 2026-12-25  
**Project:** Hybrid WAF  
**Evaluation scope:** Existing CSIC-trained artifacts and saved project evaluations. No model was retrained and no project code or model artifact was modified for this report.

## 1. Evaluation data and artifacts inspected

The source CSIC 2010 file, `data/csic_database.csv`, contains **61,065 labeled requests**: 36,000 benign and 25,065 malicious. The repository has saved CSIC metric summaries for the active Linear SVM and DistilBERT, but no CSIC per-sample prediction files and no saved CSIC hybrid prediction file. The SVM predictions were reproduced from the active model on the split described in its report and matched the saved confusion matrix. The DistilBERT metrics below are from its saved held-out report.

Other evaluation artifacts include several separate 120-request result files, labeled runtime/unseen data splits, and an independent 60-request text suite. The 120-request results are **not CSIC results** and are not combined with CSIC metrics. `waf_logs.jsonl` contains eight operational records without ground-truth labels; it cannot support accuracy calculations. The CSIC reports do not contain latency measurements.

## 2. CSIC 2010 results

The positive class is **malicious**. A rule prediction is positive when the rule score reaches the WAF blocking threshold (score ≥ 8). Classifier predictions use the saved model's default decision rule.

| Component | CSIC test split | N | Benign | Malicious | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) | Mean latency (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule engine | Grouped 20% holdout; same request groups as DistilBERT | 5,016 | 1,925 | 3,091 | 862 | 1,925 | 0 | 2,229 | 55.56 | 100.00 | 27.89 | 43.61 | 0.00 | Not measured |
| Character TF-IDF + Linear SVM | StratifiedGroupKFold, fold 1/5, seed 42; payload-based grouping | 4,757 | 1,962 | 2,795 | 2,728 | 1,959 | 3 | 67 | 98.53 | 99.89 | 97.60 | 98.73 | 0.15 | Not measured |
| DistilBERT | StratifiedGroupKFold; 60% train / 20% validation / 20% test, seed 42 | 5,016 | 1,925 | 3,091 | 2,969 | 1,906 | 19 | 122 | 97.19 | 99.36 | 96.05 | 97.68 | 0.99 | Not measured |
| Complete hybrid WAF | No CSIC hybrid test prediction available | — | — | — | — | — | — | — | Not evaluated | Not evaluated | Not evaluated | Not evaluated | Not evaluated | Not measured |

The rule engine and DistilBERT were evaluated on the same 5,016 grouped CSIC test samples. The SVM uses a different, payload-based grouped split with 4,757 samples; its scores are therefore **not a perfectly like-for-like comparison** with the other rows. None of the CSIC results below are based on the training split.

### 2.1 Confusion matrices

Rows are actual labels; columns are predicted labels. Label order is **Benign, Malicious**.

**Rule engine — CSIC grouped holdout (N = 5,016)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 1,925 | 0 |
| Malicious | 2,229 | 862 |

**Linear SVM — CSIC grouped holdout (N = 4,757)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 1,959 | 3 |
| Malicious | 67 | 2,728 |

**DistilBERT — CSIC grouped holdout (N = 5,016)**

| Actual \ Predicted | Benign | Malicious |
|---|---:|---:|
| Benign | 1,906 | 19 |
| Malicious | 122 | 2,969 |

**Complete hybrid WAF — CSIC:** Not evaluated; no CSIC confusion matrix is available.

## 3. Archived non-CSIC results

The following are reported separately because they come from project-specific 120-request datasets, not from CSIC. They are historical saved predictions and do not describe the current models' CSIC performance.

### 3.1 Extended evaluation result file

`transformer/data/extended_evaluation_results.csv` contains 120 predictions (20 benign, 100 malicious) and aligns row-for-row with `transformer/data/extended_test.csv`. The saved prediction columns yield:

| Saved prediction column | N | TP | TN | FP | FN | Accuracy (%) | Precision (%) | Recall (%) | F1 (%) | FPR (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `rule_prediction` | 120 | 95 | 20 | 0 | 5 | 95.83 | 100.00 | 95.00 | 97.44 | 0.00 |
| `tfidf_prediction`* | 120 | 0 | 20 | 0 | 100 | 16.67 | 0.00 | 0.00 | 0.00 | 0.00 |
| `distilbert_prediction` | 120 | 67 | 17 | 3 | 33 | 70.00 | 95.71 | 67.00 | 78.82 | 15.00 |
| `hybrid_prediction` | 120 | 95 | 20 | 0 | 5 | 95.83 | 100.00 | 95.00 | 97.44 | 0.00 |

The file reports `hybrid_time_ms` for all 120 rows; its arithmetic mean is **9.63 ms/request**. The `tfidf_prediction` column does not identify its precise estimator or model artifact, so it is not asserted here to be the currently active Linear SVM.

### 3.2 Separate final WAF test snapshot

`transformer/data/final_waf_test_results.csv` aligns row-for-row with `transformer/data/final_waf_test.csv` and contains 120 samples (20 benign, 100 malicious). Its saved hybrid predictions give **98.33% accuracy**, with TP=98, TN=20, FP=0, FN=2; precision=100.00%, recall=98.00%, F1=98.99%, and FPR=0.00%. The mean saved `latency_ms` is **2.31 ms/request**.

This is a distinct archived run and test file from the extended evaluation above. Its metrics must not be pooled with that run or described as CSIC performance.

**Archived confusion matrices** (rows actual benign/malicious; columns predicted benign/malicious):

| Saved result file | Component | Matrix |
|---|---|---|
| `extended_evaluation_results.csv` | Rules | `[[20, 0], [5, 95]]` |
| `extended_evaluation_results.csv` | `tfidf_prediction` | `[[20, 0], [100, 0]]` |
| `extended_evaluation_results.csv` | DistilBERT | `[[17, 3], [33, 67]]` |
| `extended_evaluation_results.csv` | Hybrid | `[[20, 0], [5, 95]]` |
| `final_waf_test_results.csv` | Hybrid | `[[20, 0], [2, 98]]` |
| `final_waf_evaluation_results.csv` | Hybrid | `[[20, 0], [19, 81]]` |

### 3.3 Other archived result files and exclusions

- `transformer/data/final_waf_evaluation_results.csv` contains a separate 120-row WAF result snapshot: TP=81, TN=20, FP=0, FN=19; accuracy=84.17%, precision=100.00%, recall=81.00%, F1=89.50%, FPR=0.00%. Its saved `response_time_ms` mean is 4.59 ms/request.
- `transformer/data/candidate_extended_results.csv` and `transformer/data/structured_payload_independent_results.csv` contain 120-row candidate/standalone predictions, not CSIC test predictions. They are not used to characterize the active full hybrid WAF.
- `transformer/data/corrected_waf_development_results.csv` and `_v2.csv` are development results, not held-out test results; their perfect scores are excluded from test-performance claims.
- Historical `evaluation/test_waf.py` reconstructs a split from the cleaned text dataset, not CSIC. The older 60-request independent suite is also a separate dataset.

## 4. Results and discussion

On the available CSIC held-out evaluations, the Linear SVM achieved the highest measured accuracy (98.53%) and malicious recall (97.60%), followed by DistilBERT at 97.19% accuracy and 96.05% malicious recall. Their test partitions differ, so this is a descriptive comparison rather than a controlled head-to-head experiment. DistilBERT's saved test confusion matrix records 122 missed attacks and 19 benign false alarms; the SVM records 67 missed attacks and 3 benign false alarms on its own split.

The rule engine is highly conservative on the shared DistilBERT holdout: it produced no benign false positives, but detected only 862 of 3,091 malicious samples (27.89% recall). Its resulting accuracy is 55.56%. Accuracy alone is misleading for this class distribution; recall and the confusion matrix show that the rules miss most attacks in this CSIC split.

No complete hybrid evaluation on a CSIC held-out split is available, so no CSIC hybrid accuracy is claimed. Archived 120-request results show that hybrid outcomes varied between runs/test files; these small non-CSIC results cannot substitute for a CSIC hybrid evaluation or establish generalization.

## 5. Limitations and reproducibility notes

1. **Dataset and split:** CSIC source contains 61,065 rows, but reported model test counts reflect deduplicated feature/label samples and grouped holdouts. Test counts are not the raw source row count.
2. **Different split definitions:** The SVM groups by payload; DistilBERT groups by its assembled request text; rule results use the DistilBERT held-out request groups. SVM is not directly comparable row-for-row with the other two.
3. **Hybrid:** The system's combined rules + SVM + selective DistilBERT decision was not evaluated on CSIC. The historical 120-request hybrid snapshots are reported only as separate, non-CSIC results.
4. **Latency:** No CSIC latency was saved or measured in these evaluations. Latencies shown are averages of per-request latency fields saved in their corresponding historical 120-row CSV files; they are not comparable across separate runs without matching hardware and timing methodology.
5. **Saved outputs:** The CSIC SVM report is `transformer/payload_experiment/structured_model/csic_training_report.json`; DistilBERT's is `transformer/runtime_distilbert/csic_training_report.json`. They contain aggregate metrics and confusion matrices, not per-sample prediction outputs.
6. **No retraining or artifact changes:** The SVM predictions were reproduced from the active model on its recorded held-out split; DistilBERT metrics were taken from its saved held-out report; rule predictions were computed on the corresponding grouped holdout. No code or model files were changed to produce this report.
