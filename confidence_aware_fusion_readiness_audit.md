# Confidence-Aware Hybrid WAF Readiness Audit

**Audit date:** 2026-12-25  
**Scope:** Read-only review of source, saved metadata/reports, dataset documentation, and file hashes.  
**Execution boundary:** No model weights were loaded, no inference or test requests were run, and no dataset was converted or split.

## 1. Executive summary

The current source and saved results are sufficient to design a separate confidence-aware experiment, but the project is **not ready to begin calibration or an independent baseline-versus-candidate evaluation**.

The WAF uses a Linear SVM on query parameter names/values and request body, and DistilBERT on query parameters, body, path, and method. The SVM's signed decision score is available at runtime but is not calibrated. DistilBERT computes logits and softmax at runtime but returns only an argmax class. Its saved `config.json` does not explicitly declare `id2label` or `label2id`.

The CSIC training convention is verified as `0 = Normal/benign`, `1 = Malicious`. This is the **expected** DistilBERT output-index mapping because the training code supplies those integer labels to a two-label classifier and reports class names in that order. However, the active checkpoint has no explicit class map and no immutable manifest binds its weights to the training report. Under the requested no-weight-load/no-inference restriction, the active artifact's output-index mapping is **UNVERIFIED**.

Saved evaluation evidence confirms four benign application-shaped requests were blocked and that 12 CSIC false negatives never reached selective DistilBERT; standalone DistilBERT predicted positive for 8 of those 12, counterfactually. The 1,088-request CSIC common test and the validation inputs have already been used in prior work. The prior query supplement is synthetic and already evaluated. ATRDF has useful API-query diversity but does not contain the reported route/key patterns, has material request-shape artifacts, and its reuse permission is not established.

**Conclusion:** Technically ready to prepare an isolated candidate harness after provenance and label-map checks. Not ready to calibrate, select a fusion policy, or claim independent results until new, permission-cleared, labeled application traffic and group-disjoint calibration, validation, and locked-test partitions are available.

## 2. DistilBERT class-index verification

### Verified training convention

- The CSIC loaders in [`train_csic.py`](./train_csic.py) and [`transformer/train_csic_distilbert.py`](./transformer/train_csic_distilbert.py) read the CSV `classification` field as an integer and reject values outside `{0, 1}`.
- Both training pipelines pass integer labels without an explicit label permutation. The DistilBERT training code creates `AutoModelForSequenceClassification(..., num_labels=2)` and uses those labels directly.
- The DistilBERT training/evaluation report computes confusion matrices with `labels=[0, 1]` and uses `target_names=["Normal", "Malicious"]`; the saved report's class rows and supports are consistent with that order ([training report](./transformer/runtime_distilbert/csic_training_report.json)).
- The project’s CSIC convention is therefore verified as **label 0 = Normal/benign; label 1 = Malicious**.

### Artifact-level status: UNVERIFIED

The active [`config.json`](./transformer/runtime_distilbert/config.json) declares a `DistilBertForSequenceClassification` model and `single_label_classification`, but contains no `id2label` or `label2id`. Runtime applies `argmax` to the model output and returns the resulting integer in [`waf.py`](./waf.py); no remapping is visible in source.

This establishes the expected mapping:

| Output index | Expected class from training convention |
|---:|---|
| 0 | Benign / Normal |
| 1 | Malicious |

It does **not** conclusively prove that the current weight file was not independently remapped or replaced after training. No serialized artifact manifest binds the exact active weights to the report, and the audit did not load weights or run inference. Therefore:

- **Training-label convention:** VERIFIED (`0=benign`, `1=malicious`).
- **Expected trained output order:** `0=benign`, `1=malicious`.
- **Exact output mapping of the current active weight file:** **UNVERIFIED** under the permitted read-only methods.

Before calibration, bind the active weight hash to its training run and add an explicit, reviewed class-index mapping to the experiment manifest. Any confirmation requiring inference must be performed only in a separately approved future experiment.

## 3. Model and artifact provenance

### 3.1 Active artifacts and versions

Paths below are relative to the project root. Hashes are SHA-256 fingerprints of the exact worktree files inspected on the audit date. Hashing read the files but did not deserialize or modify them.

| Component | Active location | Available model/version metadata | SHA-256 |
|---|---|---|---|
| Linear SVM | `transformer/payload_experiment/structured_model/payload_model.pkl` | Training report identifies `LinearSVC`; `C=2.0`, `class_weight=balanced`; estimator was not deserialized. | `b295abb13415a70ac62196bb00d71c0c129b1d50476d16dc70e1222ef504e45f` |
| TF-IDF vectorizer | `transformer/payload_experiment/structured_model/payload_vectorizer.pkl` | Training report: character analyzer, 2–6 n-grams, sublinear TF; estimator was not deserialized. | `9d84e6eba95bc1ba2bf7ce0e8fbc0b16a03ea4d16bfe979e67dd604bc70dd9b1` |
| SVM training report | `transformer/payload_experiment/structured_model/csic_training_report.json` | CSIC dataset; 19,002 training examples and 4,757 held-out examples; grouped 5-fold split, fold 1, seed 42; 28 conflicting payload groups reported across unique payload groups. | `c84741724116d3e9eb294a063321b33c3278c6200cb851cda20e5635ad1b88b1` |
| SVM model marker | `transformer/payload_experiment/structured_model/selected_model.txt` | Contains `Linear SVM`. | `c8adc2f1a343b0cf49685c112e0c9552a551be590b29d0659aaac352772c951f` |
| DistilBERT weights | `transformer/runtime_distilbert/model.safetensors` | Active local fine-tuned sequence-classification weights. Base model named `distilbert/distilbert-base-uncased`; three epochs, seed 42, maximum training sequence length 128 in report. No upstream base-model revision is recorded. | `a285ce89fa802bacd5158fe38876a1ca0c0ef723e76d95e84682c0a7137ebaac` |
| DistilBERT config | `transformer/runtime_distilbert/config.json` | `DistilBertForSequenceClassification`; `transformers_version=5.27.0`; no explicit class map. | `dbe4e44f2043e693ad5901f3b1c802d16e732fbcf45b64251e8e3cba2ea42fac` |
| Tokenizer data | `transformer/runtime_distilbert/tokenizer.json` | Active local tokenizer file; base-model revision/hash not recorded. | `79ea220416a57ca8acdf069d71875d5d2ddadef66021aeb6c120a7c546c04344` |
| Tokenizer config | `transformer/runtime_distilbert/tokenizer_config.json` | `BertTokenizer`, `do_lower_case=true`, tokenizer config maximum length 512; runtime/training truncate to 128. | `e1c2a61a99bda00f6c55303a210b30e2f92dcf8b555e215812e2eb583e177ffd` |
| DistilBERT training arguments | `transformer/runtime_distilbert/training_args.bin` | Present; not deserialized in this audit. | `8f9a677817afec6d0ab7b194e4f8e3fba6ba3cb37cf850a6232a9685525709a8` |
| DistilBERT training report | `transformer/runtime_distilbert/csic_training_report.json` | CSIC; 15,045 train, 5,016 validation, 5,016 test; best checkpoint selected by validation F1. | `506efee5baa12f3f0b450e6b61c6c8e3ce3bdfd3683a38420d6d55f4788ba939` |
| Rule engine | `rule_engine.py` | Source-only implementation; each rule match adds 10 points. No separate rule-model artifact. | `65dd177bf5530947fc7e22bb2b22474a06b7dafc5691e7f25f10f67b6c0058ce` |
| Runtime/fusion source | `waf.py` | Loads the active SVM/vectorizer and local DistilBERT/tokenizer; threshold and fusion settings described below. | `5012e828e8c2372e7733ddcc0c01cc008faf2038c8a95e3815f0445c76644583` |
| SVM training source | `train_csic.py` | CSIC loader, preprocessing, grouped split, and training implementation. | `b78102d8a793421e5c98de24b6af80029b1f44e06a4d229e04c426bc56a5f4df` |
| DistilBERT training source | `transformer/train_csic_distilbert.py` | CSIC loader, input construction, grouped split, and fine-tuning implementation. | `1d8d260f26a085b44ebba7ca1116bd372faef7a3c679f39ee701f461add65dc2` |

### 3.2 Source data, evaluation, and environment fingerprints

| Item | Location | SHA-256 |
|---|---|---|
| CSIC source dataset | `data/csic_database.csv` | `c420f0bc0464376de75b6c419a0ac226fe69fe12c8ac4908843273721e44e637` |
| Query supplement v2 manifest | `data/supplemental/query_false_positive_v2/dataset_manifest.json` | `0e144e0a43f7c472eb3d0915b9a5cef537912ac47603e2adcb0a19fec1a4ca42` |
| Query supplement v2 train | `data/supplemental/query_false_positive_v2/train.csv` | `cda0e5edb50d47f7217d2fc84ff2758c8f680f1474ca0d4051f6af87907dcf71` |
| Query supplement v2 validation | `data/supplemental/query_false_positive_v2/validation.csv` | `e0a6138a054329abda003a6432c0b81a184c143cd28b2af060aa9f3e9fe1161d` |
| Query supplement v2 locked test | `data/supplemental/query_false_positive_v2/locked_test.csv` | `e4fa2856da6ad3a1ce4ebc88211af3f18c5eb1755b0bc36f535e38a8898eb8b8` |
| ATRDF Dataset 3 source | `~/Downloads/ATRDF_dataset3/dataset_3_train.json` | `add9846820733535eb6a33df3931769df699d2c3fc9d618a84b16e892b2d0aea` |
| ATRDF inspection report | `~/Downloads/ATRDF_dataset3/atrdf_dataset_inspection.md` | `63e45e712dfea4dda289cde49e1d6f87f26f81478bb48a902abeee7d317e2e4a` |
| ATRDF project plan | `atrdf_supplementary_experiment_plan.md` | `bcdac93f12d88f3955afcc1983e1e58f1acb5429073f3770c35c4d8f8dd76658` |
| Project requirements | `requirements.txt` | `dfc0950c44aebf7cc63972aeeefe5bffe70f1fe79d857a37c93961883c0fd926` |
| Final CSIC verification report | `evaluation_report/hybrid_complete_csic/hybrid_waf_final_verification_report.md` | `7ee6b5870ad33bfc49685c112e0c9552a551be590b29d0659aaac352772c951f` |
| Threshold-5 CSIC summary | `evaluation_report/hybrid_complete_csic/threshold_5_test/csic_common_holdout_summary_threshold_5.json` | `d1f42d915c082f82dcc0b67c1a633c4da6c46a62b76cd0bded7c7e81732c3420` |
| Active known-case replay | `evaluation_report/query_supplement_v2/active_baseline_known_cases.csv` | `1bdc21e48658878e0793426837a8f7288f2240a119712a686f74ec7ffca71151` |
| Query supplement evaluation report | `evaluation_report/query_supplement_v2/candidate_evaluation_report.md` | `e08d7a07bfbce1487416fecf39899c90acbee05fb3f605e539c7be86cef1bb83` |

### 3.3 Version and provenance gaps

- Repository `HEAD` at audit time: `c9548459de500663e291693c56620ee37678d596`. The worktree is not clean, so this commit alone does not identify the inspected source snapshot.
- `requirements.txt` pins Flask 3.1.3 and scikit-learn 1.7.2, but does not pin PyTorch or Transformers. The threshold-5 evaluation report records Python 3.11.9, PyTorch 2.15.0, Transformers 5.27.0, scikit-learn 1.7.2, and MPS. These are saved evaluation-environment versions, not proof of the exact original training environment.
- The DistilBERT config records `transformers_version=5.27.0`; no immutable upstream base-model revision/commit, download hash, or training source revision is recorded.
- Training reports do not contain SHA-256 values for the output weights/vectorizer or an immutable manifest linking report, data split IDs, and artifacts. Hashes in this audit provide a current fingerprint but do not retroactively prove which exact inputs produced the artifacts.
- The SVM serialized model/vectorizer and DistilBERT safetensors/training-arguments binary were not loaded or deserialized. Estimator `classes_`, vectorizer internals, Trainer state, and serialized class mappings were not independently queried.
- The local project tree contains no identified CSIC-specific provenance/licence document. The project calls the source `data/csic_database.csv` and uses a `classification` field; upstream source/version and license evidence should be retained before redistribution.

## 4. Training/runtime preprocessing review

### Linear SVM

- **Training:** [`train_csic.py`](./train_csic.py) parses the URL query with `parse_qsl(..., keep_blank_values=True)`, constructs `key=value` text, appends a non-empty body, applies `unquote_plus`, and lowercases.
- **Runtime:** [`waf.py`](./waf.py) takes Flask `request.args` pairs (including repeated parameters), appends a non-empty body, applies `unquote_plus`, and lowercases.
- **Feature boundary:** no path, method, headers, or cookies enter the SVM text. Those fields may be visible to the rule engine; they are not SVM features.
- **Unresolved parity:** query parsing/decoding can differ on malformed or unusual request targets. The available final-test parity report verifies feature parity for the 1,088 common-test requests, not every possible request encoding.

### DistilBERT

- **Training:** assembles parsed query `key=value` fields, non-empty body, parsed path, and uppercase method; normalizes by repeated URL decoding (up to five rounds), HTML unescape, `%uXXXX` conversion, and lowercasing; tokenizes/truncates to 128.
- **Runtime:** assembles Flask query arguments, non-empty body, `request.path`, and `request.method`; applies the same normalization helper and tokenizes/truncates to 128.
- **Headers/cookies:** the full rule-engine request includes headers and cookies; neither learned model includes them in its described classifier input.
- **Known mismatch:** the saved verification report documents 17 malformed embedded-URL validation rows where the training-helper path retains `//localhost:9090` but Werkzeug runtime parsing removes that authority fragment. The model predicted malicious in both representations for all 17; all 1,088 final-test rows passed the recorded parity check. This remains a corner-case parity risk, not evidence that arbitrary URLs are equivalent.
- **Response fields:** no response data is available to request-time classification and it must remain excluded from model features.

## 5. Dataset availability and suitability

| Source | Verified availability and labels | Suitability / limitations for this experiment |
|---|---|---|
| **CSIC 2010** | `data/csic_database.csv`; columns include URL, method, content, headers, and integer `classification`. The pipeline/report convention is 0 Normal/benign, 1 Malicious. | Base-model source, not new calibration or test data. SVM report records 28 conflicting payload groups. Existing validation and common-test data have prior reuse; do not tune the new policy on the 1,088-row common test. |
| **Project normal/attack text corpora and `data/independent_test/`** | Files exist under `data/normal`, `data/attacks`, `data/cleaned`, and `data/independent_test`. | The inspected documentation does not establish these as real target-application HTTP captures, with full method/path/query/body context, or as untouched by prior development decisions. Their independence and application relevance are therefore not established. |
| **Query false-positive supplement v2** | Curated synthetic paired examples; manifest records 720 train, 240 validation, 240 locked-test requests, 50/50 classes, and template-family grouping. | Already evaluated and used for known-case diagnostics. Synthetic values/routes are not production prevalence; its locked test is no longer an untouched test for a new policy. Keep results separate from CSIC and future application traffic. |
| **ATRDF Dataset 3** | `dataset_3_train.json`; 144,500 records, 128,384 benign and 16,116 malicious, labels derived from optional `request.Attack_Tag` under the documented convention. See the [inspection report](../ATRDF_dataset3/atrdf_dataset_inspection.md) and [project compatibility plan](./atrdf_supplementary_experiment_plan.md). | 14,826 repeated request-signature occurrences; exact `id` appears in benign traffic, but `q`, `name`, `category`, and target paths are absent. All malicious bodies are empty, while all benign POST bodies are non-empty. Upstream licence/reuse permission is unresolved. Not suitable as the sole application-specific calibration/test source; do not use until permission is documented. |
| **Real application traffic** | No documented, reviewed, labeled production/target-application capture was identified in the inspected project. Four previously reported benign requests are diagnostic examples, not a representative sample. | Required for defensible application-specific calibration and independent comparison. Collect or approve an appropriate dataset with benign traffic and structurally matched malicious cases before proceeding. |

### Split and evaluation reuse

- The active SVM report describes a grouped 5-fold split, fold 1, with 19,002 train and 4,757 held-out payload examples; 28 conflicting payload groups are reported.
- The DistilBERT report describes 15,045 train, 5,016 validation, and 5,016 test inputs with grouped splits. Validation F1 was used for best-checkpoint selection.
- The integrated 1,088-request CSIC test is a selected intersection of saved component test groups, has 1,027 unique model inputs, and was previously measured at thresholds 8 and 5. It is historical comparison evidence, not a pristine test for a newly tuned policy.
- The common validation set reuses DistilBERT checkpoint-selection data and SVM held-out data previously used for aggregate scoring. It is not a new independent calibration/selection set.
- The four known false positives and 12 false negatives have already been inspected. The 8/12 standalone DistilBERT-positive outputs are counterfactual. None of these records may be presented as independent new-test evidence.
- Exact and near-duplicate grouping, endpoint/template separation, and cross-corpus overlap checks are required before any future split. The synthetic supplement has a documented within-supplement overlap audit; this does not establish independence from all possible future application traffic.

## 6. Outstanding risks and missing information

1. **DistilBERT class map:** expected mapping is 0 benign / 1 malicious, but the active model config lacks explicit mapping and there is no hash-bound training manifest. Artifact-level mapping remains UNVERIFIED.
2. **Artifact provenance:** hashes now identify the reviewed files, but model reports do not bind those hashes to a training run. Base-model revision, exact training environment, and complete split manifests are missing.
3. **SVM serialization details:** active pickle was not loaded; `classes_`, vectorizer metadata, and library serialization compatibility remain unverified.
4. **Calibration data:** there is no new, group-disjoint, labeled, representative application dataset documented for calibrator fitting.
5. **Locked test:** no new independent application-traffic test set is identified. Prior CSIC and synthetic test results have already been examined.
6. **ATRDF permission:** reuse permission is not established; citation does not grant permission.
7. **Preprocessing edge cases:** 17 malformed-URL DistilBERT validation rows had a training/runtime path-text mismatch; broader edge-case parity remains untested.
8. **Preregistered operating criteria:** recall non-inferiority margin, minimum meaningful FPR reduction, precision non-regression allowance, latency ceiling, confidence level, and tie tolerances remain unspecified.
9. **Application ground truth:** route contracts and the process for labeling benign versus malicious production-like traffic are not documented in the inspected project.
10. **Existing worktree state:** before this audit, `git status` showed `waf.py`, `train_csic.py`, and `transformer/train_csic_distilbert.py` already modified, and `confidence_aware_fusion_experimental_protocol.md` untracked. These prior worktree changes were not made or altered by this audit.

## 7. Experimental readiness

| Activity | Status | Evidence and required gate |
|---|---|---|
| **SVM margin calibration** | **READY AFTER SPECIFIED PREREQUISITE** | Runtime exposes a signed decision score and the active training report identifies LinearSVC. First obtain new labeled calibration groups disjoint from model training, prior validation, and tests; bind score polarity to the active model version; then fit/evaluate calibration without refitting SVM weights. |
| **DistilBERT probability calibration** | **READY AFTER SPECIFIED PREREQUISITE** | Runtime computes logits/softmax, but returns only argmax. Capture both logits/probabilities in a separate future harness; first resolve and record the active artifact's output-index mapping and acquire new group-disjoint labeled calibration data. |
| **Uncertainty-based escalation research** | **READY AFTER SPECIFIED PREREQUISITE** | Selector and SVM score path are understood. Requires new policy-selection validation data, explicit escalation candidates, representative benign/malicious traffic, and a new locked test. The existing OR baseline cannot use extra calls to veto an SVM-positive false positive. |
| **Confidence-aware fusion experiment** | **READY AFTER SPECIFIED PREREQUISITE** | Requires verified artifact mapping/provenance, calibrated component outputs, pre-registered fusion policies and operating criteria, an isolated candidate harness, and disjoint validation/test partitions. Active WAF must remain unchanged. |
| **Independent baseline-versus-candidate comparison** | **NOT READY** | No new independent application-traffic locked test was identified. The CSIC common test is reused; the synthetic supplement is already evaluated; ATRDF lacks exact target patterns and has unresolved reuse permission. |

**Overall readiness:** The project is ready for further protocol and data-provenance preparation, but **not ready to begin confidence calibration, policy selection, or an independent efficacy evaluation**.

## 8. Exact prerequisites before the next phase

1. **Close the class-map gate:** Establish the active DistilBERT artifact's index-to-label mapping using approved non-mutating metadata/provenance evidence. If that remains impossible without inference, keep the status UNVERIFIED until a separately approved, controlled verification step.
2. **Create a provenance manifest in a future approved phase:** Bind SHA-256 hashes for model, vectorizer, tokenizer/config, training reports, source scripts, datasets/split manifests, dependency lock, and repository revision. Record the DistilBERT base-model revision and exact training environment.
3. **Resolve dataset rights:** Obtain written reuse permission for ATRDF before using it. If permission is not granted, exclude it and use appropriately licensed application data.
4. **Acquire application-relevant labeled traffic:** Collect reviewed benign requests across real routes, methods, query/body shapes, and values, together with matched malicious requests. Document data source, labeling protocol, privacy handling, and intended deployment population.
5. **Freeze group definitions and partitions:** Create separate calibration, optional fusion-fit, policy-selection validation, and locked-test partitions. Group exact duplicates, paired benign/malicious variants, endpoint/template families, and related attack templates; audit overlap with all existing CSIC and historical evaluation inputs.
6. **Resolve preprocessing parity:** Compare training-helper and Flask input text for common and malformed/encoded URL cases without using the old test set for policy selection. Document remaining unsupported cases.
7. **Lock experimental criteria:** Before viewing validation outcomes, preregister the recall non-inferiority margin, confidence level, minimum meaningful FPR reduction, precision non-regression allowance, latency ceiling, policy grid, and tie-break rules.
8. **Prepare an isolated candidate path:** Keep active artifacts, `waf.py`, rules, thresholds, and historical reports immutable. The separate harness must retain SVM margins, DistilBERT logits/probabilities, invocation reason, final middleware result, labels, and latency.
9. **Reserve the final test:** Use a newly collected independent application test set, labels hidden until policy/calibration are frozen. The existing CSIC and synthetic test outcomes may be shown only as clearly labeled historical context.

## 9. Final recommendation

**Do not begin calibration or policy evaluation yet.** The source implementation is sufficiently understood to design the experiment, and the training convention supports the expected mapping `0=benign`, `1=malicious`. However, the active DistilBERT artifact mapping remains **UNVERIFIED** at the artifact level under the no-inference restriction; provenance is incomplete; and no suitable independent application-traffic calibration/locked-test dataset is documented.

Resolve the class-map/provenance gate, obtain rights for any external dataset, collect representative labeled application traffic, and preregister the non-inferiority and false-positive criteria. Then proceed with isolated calibration and candidate evaluation while keeping all active code, models, thresholds, and historical results unchanged.

## Preservation confirmation

This audit created only `confidence_aware_fusion_readiness_audit.md`. No existing source files, model/tokenizer artifacts, datasets, thresholds, fusion logic, or evaluation results were modified. No model weights were loaded, and no training, calibration, inference, prediction generation, request execution, or evaluation was performed.

