# Feasibility of Confidence-Aware Fusion Using Existing WAF Data

**Assessment date:** 2026-12-25  
**Scope:** Read-only review of project source, saved splits, artifacts, and reports. No model weights were loaded, no pickles deserialized, and no inference, calibration, or evaluation was run.

## 1. Executive summary

The existing project contains enough labeled CSIC data for a **strictly exploratory, retrospective calibration pilot that does not touch the final common test**. The most relevant available set is the 1,121-request CSIC threshold-validation subset, which is documented as group-disjoint from the 1,088-request final common test. However, this validation subset has already been used for threshold selection, overlaps DistilBERT checkpoint-selection data, and draws on an SVM held-out fold whose aggregate metrics were previously reported. It is therefore not a genuinely unused calibration/selection set.

There is no documented, genuinely unused, group-disjoint labeled partition suitable for confirmatory calibration and independent baseline-versus-candidate testing. The SVM and DistilBERT component partitions cover their respective unique CSIC input groups; their held-out metrics were already reported. The final common test was evaluated at thresholds 8 and 5. The synthetic query supplement has also been used for candidate training, validation, locked-test evaluation, and known-case diagnostics.

Saved SVM decision scores exist in an unstructured console trace and for the four known benign requests, but no verified row-aligned margin table is saved for the CSIC validation set. Active DistilBERT probabilities/logits are not saved; runtime returns only argmax. The active artifact's output-index map remains **UNVERIFIED**.

**A limited pilot can demonstrate calibration workflow on previously used validation data without reusing the final common test, but its calibration quality and policy results cannot be treated as independent evidence.** The existing data cannot support a new independent efficacy claim. No measured improvement is established.

## 2. CSIC provenance and partition use

The project identifies [`data/csic_database.csv`](./data/csic_database.csv) as its CSIC 2010 source. The training loaders use the integer `classification` field and the project convention is `0 = Normal/benign`, `1 = Malicious`. A complete upstream provenance/license record was not identified in the inspected project documentation.

### 2.1 Component partitions

| Component/split | Recorded use | Reuse and independence implications |
|---|---|---|
| **Active Linear SVM** | The saved [SVM training report](./transformer/payload_experiment/structured_model/csic_training_report.json) records a grouped 5-fold split, fold 1, seed 42: 19,002 training pairs and 4,757 held-out pairs, covering 23,759 unique payload/label pairs. It reports 28 conflicting payload groups. | The SVM was fitted on its training portion. Aggregate held-out metrics were already reported for the full held-out fold. No separate active-model calibration split is recorded. |
| **Active DistilBERT** | The saved [DistilBERT report](./transformer/runtime_distilbert/csic_training_report.json) records 15,045 train, 5,016 validation, and 5,016 test inputs (25,077 unique text/label groups), grouped with seed 42. | Validation F1 was used for checkpoint selection; test metrics were reported. Neither split is untouched for a new confirmatory experiment. |
| **Threshold-selection validation** | The [final verification report](./evaluation_report/hybrid_complete_csic/hybrid_waf_final_verification_report.md) records 1,121 requests (450 benign, 671 malicious) reconstructed from SVM held-out payload groups and DistilBERT validation text groups. It was used to select threshold 5. | It is documented as non-overlapping with the common final test by selected payload/text groups, but it is reused for threshold selection and draws on the DistilBERT checkpoint-selection fold and SVM held-out fold previously used for aggregate scoring. It is not genuinely unused. |
| **Integrated final common test** | The [threshold-5 summary](./evaluation_report/hybrid_complete_csic/threshold_5_test/csic_common_holdout_summary_threshold_5.json) records a selected intersection of component test groups: 1,088 requests, 1,027 unique model inputs, 436 benign, 652 malicious. | The same source-row IDs were measured under thresholds 8 and 5. It is historical final-test evidence and must not be used for calibration, policy selection, or a new independent claim. |

The saved split counts account for all reported unique inputs within each component's split: SVM training plus held-out pairs total 23,759; DistilBERT train, validation, and test total 25,077. The reports do not identify a further reserved group-disjoint CSIC partition that was never fitted, selected on, or scored.

### 2.2 Other saved partitions

- **Query false-positive supplement v2:** its [manifest](./data/supplemental/query_false_positive_v2/dataset_manifest.json) records 720 train, 240 validation, and 240 locked-test synthetic requests grouped by template family. The candidate models were trained/selected/evaluated on these partitions, and targeted known cases were replayed. It is a useful synthetic regression/challenge resource, not an unused or representative production set.
- **Other local normal/attack and independent-test files:** these exist in the project tree, but the inspected reports do not establish them as a genuinely unused, group-disjoint set of full HTTP requests for the active models. Their previous use and target-application provenance are not sufficiently documented to treat them as fresh calibration or test data.
- **ATRDF Dataset 3:** the existing [compatibility plan](./atrdf_supplementary_experiment_plan.md) reports 144,500 records, duplicate request signatures, no exact `q`, `name`, or `category` keys or target routes, and a request-shape artifact (all malicious bodies empty; all benign POST bodies non-empty). Reuse permission is unresolved. It cannot be considered an available permitted independent set at present.

## 3. Genuinely unused labeled data

**Finding: no genuinely unused, group-disjoint labeled partition is documented.**

The 1,121-request validation subset is group-disjoint from the final common test under the saved checks, but it has already participated in threshold selection and reuses validation/held-out groups previously used for model selection or aggregate scoring. Component test partitions were also scored in the component training reports. The final common test was reused across threshold comparisons. The synthetic supplement's partitions have already been used.

It is therefore important to distinguish:

- **Available for retrospective exploration:** previously used labeled validation or held-out records, with their documented limitations.
- **Genuinely unused for independent evidence:** none identified.
- **Available without touching the final common test:** the earlier threshold-validation subset, but using it for a pilot remains validation reuse and does not create an independent test.

Do not create a fresh split from records used to fit the active models and call it held out for those same models. A new split would not undo model-training exposure.

## 4. DistilBERT class mapping

The training pipeline uses integer labels directly with `num_labels=2`, and the saved report computes a confusion matrix in `[0, 1]` order with class names `Normal`, `Malicious`. This supports the **expected training convention**: index/label 0 is benign and index/label 1 is malicious.

The active [`config.json`](./transformer/runtime_distilbert/config.json) lacks explicit `id2label`/`label2id` entries, and no immutable manifest binds the active weight hash to a particular training run and label mapping. Per the existing audit, no weight loading or inference was performed to resolve this.

**Status:**

- CSIC training-label convention (`0=benign`, `1=malicious`): **VERIFIED** from source/report convention.
- Expected output ordering from the training pipeline: **0=benign, 1=malicious**.
- Exact mapping of the current active DistilBERT weight file: **UNVERIFIED**.

No active DistilBERT probability calibration or fusion that depends on a malicious-class probability should be described as verified until the artifact mapping is established from trusted export/training metadata.

## 5. Saved SVM margins and DistilBERT probabilities

### Linear SVM

The active runtime calls `decision_function()` and returns a signed score in [`waf.py`](./waf.py). The score is an uncalibrated margin, not a probability.

- Training reports and the structured per-request CSIC prediction CSVs do not contain SVM margins.
- The saved [`waf_console.txt`](./evaluation_report/query_supplement_v2/waf_console.txt) contains 2,664 `Decision score:` entries from active and candidate evaluation traces. It lacks stable request IDs and ground-truth labels alongside each score; the log combines multiple suites and model versions. Alignment by console order has not been verified and should not be assumed.
- Four active-baseline diagnostic examples have saved rounded margins: `0.3432`, `1.4401`, `1.4974`, and `0.7785`. They are all positive false-positive scores, but four values do not establish a useful confidence scale.

Thus raw SVM scores exist for some saved traces, but no verified, row-aligned score/label table for the 1,121 validation requests is available in the saved reports.

### DistilBERT

The runtime computes softmax and returns argmax only. The standalone CSIC per-request CSV contains hard labels, not logits or probabilities. No active DistilBERT calibration or probability reliability evidence is saved.

The separate `malicious_probability` field in [`candidate_extended_results.csv`](./transformer/data/candidate_extended_results.csv) comes from [`evaluate_candidate_extended.py`](./transformer/evaluate_candidate_extended.py), which loads a distinct `runtime_tfidf_candidate` model if it supports `predict_proba`. It is not a probability from the active Linear SVM or active DistilBERT and cannot support their calibration.

## 6. Can existing CSIC data support exploratory calibration?

**Yes, narrowly and retrospectively, without touching the final common test.** The 1,121-request threshold-validation subset is labeled and was checked as disjoint from the 1,088-request final common test by selected inputs. In a separately approved future pilot, it could be used to demonstrate how SVM sigmoid calibration or DistilBERT temperature scaling would be fit, provided:

1. the active DistilBERT class map is resolved first from training/export metadata;
2. candidate inference is performed only in that future approved phase to obtain the missing SVM margins and DistilBERT logits;
3. the final common test remains unopened and is not used for any calibrator, cutoff, or policy choice; and
4. all results are explicitly labeled retrospective/exploratory because this validation data was already used for threshold selection and model/checkpoint assessment.

This is **not** independent evidence that calibration is reliable. Calibration-fit metrics measured on the same requests used to fit a calibrator are optimistic. Further subdividing this already-used validation set would not make it genuinely unused. The pilot could characterize engineering feasibility and score behavior only; it cannot validate an improvement or provide an unbiased policy-selection result.

The four known false-positive examples and 12 CSIC false negatives are also unsuitable as calibration or threshold-selection samples: they are few, already examined, and the standalone DistilBERT results on false negatives are counterfactual. Keep them as separate retrospective diagnostics.

## 7. Is a new independent comparison possible from existing data?

**No, not as a genuinely independent baseline-versus-candidate evaluation.**

- The common CSIC test was already used for historical comparisons and must not be reused.
- Component held-out partitions were already used for aggregate metrics.
- The 1,121 validation records have prior selection use.
- The synthetic supplement is already used and does not estimate application traffic behavior.
- No additional group-disjoint labeled application set with documented untouched status was identified.

Re-scoring an old test with a new fusion rule would be a retrospective comparison, not an independent test. It may be reported as exploratory if clearly labeled, but it cannot substantiate a confirmatory performance claim.

## 8. Fastest defensible route to paper submission

1. **For immediate exploratory work without new data:** request the original model/export metadata; keep the active weights and the final CSIC test untouched; use only the previously selected 1,121-request validation subset for a clearly labeled retrospective calibration-method pilot. Do not claim calibrated confidence, independent policy performance, or improved detection from that pilot.
2. Preserve current CSIC metrics and prior synthetic/ATRDF findings as separate historical results. Describe confidence-aware fusion as exploratory methodology and state that its efficacy is unverified.
3. **For a paper claiming efficacy:** obtain an authorized, representative application dataset or another genuinely unused, licensed group-disjoint labeled dataset; reserve separate calibration, policy-validation, and locked-test groups before fitting or selection. If no new independent test can be obtained before submission, omit improvement claims and present the confidence-aware method as future work.

This is the fastest defensible route because it permits a bounded methodological pilot using existing validation records while preventing reuse of the final test and avoiding unsupported generalization claims.

## 9. Limitations

- Artifact-level DistilBERT output mapping is **UNVERIFIED**.
- No active DistilBERT logits/probabilities or verified validation-linked SVM margins are saved.
- Existing validation and component-held-out data have prior selection/evaluation exposure.
- No genuinely unused group-disjoint labeled data or documented representative application traffic was identified.
- ATRDF reuse permission is unresolved and its request shape does not directly cover the reported query names/routes.
- The four false positives and 12 false negatives do not provide sufficient sample support for population-level calibration or efficacy conclusions.
- No calibration, inference, or candidate evaluation was performed for this assessment.

## 10. Recommendation

**Recommendation: A. Existing data supports a limited exploratory experiment.**

This recommendation is restricted to retrospective methodology/calibration exploration on the previously used 1,121-request validation subset, with the final common test excluded. It does **not** mean the project has unused calibration data, a verified active DistilBERT class map, a new independent test, or evidence of improved WAF performance.
