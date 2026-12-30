# Historical Dataset Usage Audit

**Audit date:** 2026-12-30  
**Scope:** Read-only provenance audit of the active SVM and active DistilBERT, the four identified historical runtime CSV files, v2 locked-test data, and the seven exact v3 benign regression representations.

Status vocabulary:

- **CONFIRMED USED**: Direct or reproducible evidence shows the dataset or sample participated in fitting or checkpoint selection.
- **CONFIRMED NOT USED**: Direct evidence shows the dataset or sample was not used for the active model.
- **UNKNOWN / INSUFFICIENT EVIDENCE**: Evidence is incomplete or does not establish use.

No model inference was run and no model artifacts or datasets were changed.

## 1. Discovered file inventory

Primary active training scripts:

- [train_csic.py](/Users/applew/Downloads/waf/train_csic.py)
- [train_csic_distilbert.py](/Users/applew/Downloads/waf/transformer/train_csic_distilbert.py)
- [waf.py](/Users/applew/Downloads/waf/waf.py)

Four historical CSV files:

- [runtime_dataset_augmented.csv](/Users/applew/Downloads/waf/transformer/data/runtime_dataset_augmented.csv)
- [runtime_dataset_structured.csv](/Users/applew/Downloads/waf/transformer/data/runtime_dataset_structured.csv)
- [runtime_dataset.csv](/Users/applew/Downloads/waf/transformer/data/runtime_dataset.csv)
- [waf_dataset.csv](/Users/applew/Downloads/waf/transformer/data/waf_dataset.csv)

Historical preparation and legacy training scripts:

- [prepare_runtime_data.py](/Users/applew/Downloads/waf/transformer/prepare_runtime_data.py)
- [prepare_data.py](/Users/applew/Downloads/waf/transformer/prepare_data.py)
- [split_payload_data.py](/Users/applew/Downloads/waf/transformer/payload_experiment/split_payload_data.py)
- [split_runtime_data.py](/Users/applew/Downloads/waf/transformer/split_runtime_data.py)
- [train_runtime_tfidf.py](/Users/applew/Downloads/waf/transformer/train_runtime_tfidf.py)
- [train_runtime_transformer.py](/Users/applew/Downloads/waf/transformer/train_runtime_transformer.py)
- [train_payload_model.py](/Users/applew/Downloads/waf/transformer/payload_experiment/train_payload_model.py)
- [train_structured_payload.py](/Users/applew/Downloads/waf/transformer/payload_experiment/train_structured_payload.py)

Active model reports and manifests:

- [structured_model/csic_training_report.json](/Users/applew/Downloads/waf/transformer/payload_experiment/structured_model/csic_training_report.json)
- [runtime_distilbert/csic_training_report.json](/Users/applew/Downloads/waf/transformer/runtime_distilbert/csic_training_report.json)
- [candidate v2 SVM report](/Users/applew/Downloads/waf/transformer/candidate_models/query_supplement_v2/svm/candidate_training_report.json)
- [candidate v2 DistilBERT report](/Users/applew/Downloads/waf/transformer/candidate_models/query_supplement_v2/distilbert/candidate_training_report.json)
- [v2 dataset manifest](/Users/applew/Downloads/waf/data/supplemental/query_false_positive_v2/dataset_manifest.json)
- [v2 evaluation summary](/Users/applew/Downloads/waf/evaluation_report/query_supplement_v2/evaluation_summary.json)

Active artifacts:

- [payload_model.pkl](/Users/applew/Downloads/waf/transformer/payload_experiment/structured_model/payload_model.pkl)
- [payload_vectorizer.pkl](/Users/applew/Downloads/waf/transformer/payload_experiment/structured_model/payload_vectorizer.pkl)
- [runtime_distilbert/model.safetensors](/Users/applew/Downloads/waf/transformer/runtime_distilbert/model.safetensors)

Relevant v2 files:

- [v2 train.csv](/Users/applew/Downloads/waf/data/supplemental/query_false_positive_v2/train.csv)
- [v2 validation.csv](/Users/applew/Downloads/waf/data/supplemental/query_false_positive_v2/validation.csv)
- [v2 locked_test.csv](/Users/applew/Downloads/waf/data/supplemental/query_false_positive_v2/locked_test.csv)

## 2. Active SVM provenance

**Status: CONFIRMED USED**

The active structured SVM is trained from [data/csic_database.csv](/Users/applew/Downloads/waf/data/csic_database.csv), not from the four historical runtime CSV files.

Evidence:

- [train_csic.py line 27](/Users/applew/Downloads/waf/train_csic.py:27) sets `DATASET_PATH` to `data/csic_database.csv`.
- [train_csic.py lines 29-49](/Users/applew/Downloads/waf/train_csic.py:29) defines `extract_runtime_payload()` and reconstructs query parameters plus request body.
- [train_csic.py lines 320-358](/Users/applew/Downloads/waf/train_csic.py:320) performs the SVM split and fitting.
- [csic_training_report.json](/Users/applew/Downloads/waf/transformer/payload_experiment/structured_model/csic_training_report.json) records `dataset: data/csic_database.csv`, 19,002 training samples, and 4,757 test samples.
- [train_csic.py lines 212-290](/Users/applew/Downloads/waf/train_csic.py:212) additionally defines one-supplement candidate training, but that candidate mode is not the baseline report for the active structured model.

The active SVM uses:

- Character n-grams 2–6
- Sublinear TF-IDF
- `LinearSVC(C=2.0, class_weight="balanced")`
- A grouped 5-fold holdout split

**Four historical CSV direct/indirect use: CONFIRMED NOT USED for the active SVM**

- `runtime_dataset_augmented.csv`: consumed by the legacy payload split in [split_payload_data.py](/Users/applew/Downloads/waf/transformer/payload_experiment/split_payload_data.py:8), then by legacy payload experiments.
- `runtime_dataset_structured.csv`: produced by [prepare_runtime_data.py](/Users/applew/Downloads/waf/transformer/prepare_runtime_data.py:187), but the active CSIC script does not read it.
- `runtime_dataset.csv`: split by [split_runtime_data.py](/Users/applew/Downloads/waf/transformer/split_runtime_data.py:9) for legacy runtime experiments.
- `waf_dataset.csv`: prepared by [prepare_data.py](/Users/applew/Downloads/waf/transformer/prepare_data.py:70) and split by [split_data.py](/Users/applew/Downloads/waf/transformer/split_data.py:7).

The active SVM code path has no load/read reference to any of these four files. The threshold-comparison report corroborates this: [hybrid_waf_threshold_comparison_report.md lines 28-30](/Users/applew/Downloads/waf/evaluation_report/hybrid_complete_csic/hybrid_waf_threshold_comparison_report.md:28) states that runtime, validation and payload-validation files belong to separate historical pipelines and were not used.

**Training and validation**

- Training: 19,002 CSIC payload/label entries in the selected 5-fold training side.
- Validation: the baseline SVM script has no separate validation file. The 4,757 entries are the held-out test side.
- The active report does not establish a separate active-SVM validation split.

**Exact normalized text `mobile`**

- Direct search of the normalized CSIC SVM extraction found zero exact payload matches for `mobile`.
- Direct search found zero exact matches for `q=mobile`, `hello world`, `text=hello world&source=web`, `username=john&password=secret`, `john`, or `name=john`.
- Therefore: **CONFIRMED NOT USED** by the active CSIC SVM for exact normalized `mobile`.

This conclusion does not imply that the historical legacy payload experiments never used `mobile`.

## 3. Active DistilBERT provenance

**Status: CONFIRMED USED**

The active DistilBERT checkpoint was trained from CSIC:

- [train_csic_distilbert.py lines 35-82](/Users/applew/Downloads/waf/transformer/train_csic_distilbert.py:35) reconstructs runtime-like DistilBERT text from CSIC URL, body, path and method.
- [train_csic_distilbert.py lines 124-178](/Users/applew/Downloads/waf/transformer/train_csic_distilbert.py:124) defines a grouped 5-fold test split followed by a grouped 4-fold train/validation split.
- [train_csic_distilbert.py lines 329-390](/Users/applew/Downloads/waf/transformer/train_csic_distilbert.py:329) defines candidate supplementation, but the active report records the CSIC-only run.
- [runtime_distilbert/csic_training_report.json](/Users/applew/Downloads/waf/transformer/runtime_distilbert/csic_training_report.json) records `dataset: data/csic_database.csv`, 15,045 training entries, 5,016 validation entries and 5,016 test entries.

**Four historical CSV direct/indirect use: CONFIRMED NOT USED for the active CSIC DistilBERT**

The active [train_csic_distilbert.py](/Users/applew/Downloads/waf/transformer/train_csic_distilbert.py) loads only `data/csic_database.csv` for the active CSIC run. It does not read:

- `runtime_dataset_augmented.csv`
- `runtime_dataset_structured.csv`
- `runtime_dataset.csv`
- `waf_dataset.csv`

The legacy [train_runtime_transformer.py](/Users/applew/Downloads/waf/transformer/train_runtime_transformer.py:36) does read `runtime_train.csv` and `runtime_validation.csv`, which are derived from `runtime_dataset.csv`. This is direct evidence for a separate historical DistilBERT pipeline, not for the active CSIC checkpoint.

**Training and validation**

- Training: 15,045 CSIC normalized request texts.
- Validation: 5,016 CSIC normalized request texts used for checkpoint selection.
- Test: 5,016 CSIC normalized request texts held out for evaluation.
- Exact normalized text `mobile /search get` was not found in direct CSIC text extraction.

**Exact normalized text `mobile /search get`**

Direct read-only normalization search found:

- Zero exact matches in CSIC.
- Zero exact matches in active DistilBERT training.
- Zero exact matches in active DistilBERT validation.
- Zero exact matches in active DistilBERT test.

Historical representation finding:

- [runtime_dataset_augmented.csv line 5](/Users/applew/Downloads/waf/transformer/data/runtime_dataset_augmented.csv:5) contains `mobile,mobile /search get,0,normal`.
- [runtime_dataset_structured.csv line 6](/Users/applew/Downloads/waf/transformer/data/runtime_dataset_structured.csv:6) contains `mobile,mobile /search get,0,normal`.
- [runtime_dataset.csv line 12](/Users/applew/Downloads/waf/transformer/data/runtime_dataset.csv:12) contains `mobile /search get,0,normal`.
- [runtime_train.csv line 42](/Users/applew/Downloads/waf/transformer/data/runtime_train.csv:42) contains `mobile /search get,0,normal`.
- No exact `mobile /search get` occurrence was found in `runtime_validation.csv`.

Therefore, the text was used in an older runtime DistilBERT training split, but is **CONFIRMED NOT USED** by the active CSIC DistilBERT model.

## 4. Historical CSV usage findings

| Historical file | Direct active SVM use | Direct active DistilBERT use | Legacy pipeline use |
|---|---|---|---|
| [runtime_dataset_augmented.csv](/Users/applew/Downloads/waf/transformer/data/runtime_dataset_augmented.csv) | CONFIRMED NOT USED | CONFIRMED NOT USED | Used for legacy payload split [split_payload_data.py](/Users/applew/Downloads/waf/transformer/payload_experiment/split_payload_data.py:8) |
| [runtime_dataset_structured.csv](/Users/applew/Downloads/waf/transformer/data/runtime_dataset_structured.csv) | CONFIRMED NOT USED | CONFIRMED NOT USED | Prepared legacy runtime structured data [prepare_runtime_data.py](/Users/applew/Downloads/waf/transformer/prepare_runtime_data.py:187) |
| [runtime_dataset.csv](/Users/applew/Downloads/waf/transformer/data/runtime_dataset.csv) | CONFIRMED NOT USED | CONFIRMED NOT USED | Split and used by legacy runtime training scripts |
| [waf_dataset.csv](/Users/applew/Downloads/waf/transformer/data/waf_dataset.csv) | CONFIRMED NOT USED | CONFIRMED NOT USED | Prepared/split for legacy [train_runtime_tfidf.py](/Users/applew/Downloads/waf/transformer/train_runtime_tfidf.py) and related experiments |

Git history confirms all four files and active CSIC artifacts entered the repository in the same initial commit, but it does not establish which artifact was trained from which file. The active training reports and source code establish the active provenance more directly.

## 5. Exact mobile overlap findings

### SVM-side `mobile`

- Active CSIC SVM: zero exact matches.
- Active CSIC SVM training: zero exact matches.
- Active CSIC SVM held-out side: zero exact matches.
- Legacy payload training: exact `mobile` appears in [payload_train.csv line 104](/Users/applew/Downloads/waf/transformer/payload_experiment/data/payload_train.csv:104).
- Legacy payload validation: no exact `mobile` found.
- Historical CSV:
  - `runtime_dataset_augmented.csv` line 5 contains payload `mobile`.
  - `runtime_dataset_structured.csv` line 6 contains payload `mobile`.

### DistilBERT-side `mobile /search get`

- Active CSIC DistilBERT: zero exact matches.
- Active training: zero exact matches.
- Active validation: zero exact matches.
- Active test: zero exact matches.
- Legacy runtime training: exact match in [runtime_train.csv line 42](/Users/applew/Downloads/waf/transformer/data/runtime_train.csv:42).
- Legacy runtime validation: no exact match found.
- Historical CSV:
  - augmented line 5
  - structured line 6
  - runtime_dataset line 12

Status:

- For the active artifacts: **CONFIRMED NOT USED**
- For legacy runtime training artifacts: **CONFIRMED USED**
- For exact active-SVM and active-DistilBERT use: **CONFIRMED NOT USED**

## 6. Seven exact v3 representations

The exact runtime representations specified for v3 are:

| Representation | Active CSIC SVM | Active CSIC DistilBERT | Historical four CSVs | v2 locked test |
|---|---|---|---|---|
| `hello world` / `hello world /test post` | Not found | Not found | Not found | Not found |
| `text=hello world&source=web` / `text=hello world&source=web /message post` | Not found | Not found | Not found | Not found |
| `username=john&password=secret` / `username=john&password=secret /login post` | Not found | Not found | Not found | Not found |
| `mobile` / `mobile /test post` | `mobile` found in two legacy-derived historical files, not active CSIC | `mobile /test post` not found | Standalone `mobile` and `mobile /search get` found; `mobile /test post` not found | Not found |
| `q=mobile` / `q=mobile /search get` | Search context reconstructed from [waf_dataset.csv line 12](/Users/applew/Downloads/waf/transformer/data/waf_dataset.csv:12), but exact active payload was not found in CSIC | Historical `q=mobile /search get` is a similar but not exact lineage | `q=mobile` representation can be reconstructed from historical raw URL, but exact standalone normalized text was not in the four CSV text fields | Not found |
| `john` / `john /test post` | Not found | Not found | Not found | Not found |
| `name=john` / `name=john /profile get` | Not found | Not found | Not found | Not found |

The v2 locked-test search found no exact matches for the seven SVM or DistilBERT representations.

## 7. Missing evidence and uncertainties

- The report does not contain a serialized list of every active SVM training payload. Membership was established from the source script and report but exact cross-checking was based on direct normalized CSIC extraction.
- The report does not contain an exported active DistilBERT split list. Membership was established from the report and split algorithm, then exact normalized text was checked against CSIC extraction.
- Exact historical overlap for malformed or encoded URLs is not exhaustively resolved.
- The active checkpoints themselves were not deserialized or inferred.
- No model decision was measured for this audit.
- Git history proves file addition but does not independently prove model training order.
- Runtime code and training code parity was reviewed for the active CSIC scripts, but this report does not certify every historical artifact lineage.

## 8. Recommendation on historical-overlap exception

### Final recommendation: CONDITIONAL DOCUMENTED EXCEPTION MAY BE SCIENTIFICALLY JUSTIFIED

The evidence supports a narrowly documented exception for v3 exact regression representations in historical runtime CSV files **only** if the exception is explicit and the following facts are recorded:

1. The active SVM and active CSIC DistilBERT were trained directly from `data/csic_database.csv`.
2. The four historical CSV files belong to separate legacy runtime experiments.
3. They are not active CSIC training inputs.
4. Exact `mobile` appears in legacy payload/runtime training splits, but not in the active CSIC model.
5. The exact seven v3 representations do not occur in active CSIC training or validation data.
6. The exact seven representations do not occur in v2 locked, validation or training data.

The exception should not be silent or automatic. It should include:

- A specific historical-file exception list
- Exact representation values and hashes
- A statement that active-CSIC provenance is clean
- A statement that overlap is allowed only for known exact benign regression cases
- A requirement to reject every additional historical overlap
- Revalidation after v3 generation

Scientifically, an overlap exception is not justified for broad corpus overlap or unlabeled similarities. It is justified only for the explicitly identified exact regression cases and only for separation from active CSIC training and v2 partitions.

## 9. Approved v3 historical-overlap exception

The following exception is approved for v3 generation:

- Allowed exact SVM representation: `mobile`
- SHA-256: `d524c1a0811da49592f841085cc0063eb62b3001252a94542795d1ca9824a941`
- Historical source examples: legacy runtime and payload CSV files, including `runtime_dataset_augmented.csv`, `runtime_dataset_structured.csv`, `runtime_dataset.csv`, `payload_train.csv`, and `runtime_train.csv`
- Permitted location: v3 locked test, in the standalone POST `/test` body `mobile`

No other historical overlap is approved. In particular, no overlap is allowed for:

- `hello world`
- `text=hello world&source=web`
- `username=john&password=secret`
- `q=mobile`
- `john`
- `name=john`
- Any DistilBERT representation
- Any additional SVM representation

The exception does not affect active-CSIC or v2 leakage checks. All duplicate, conflict, template, cross-partition and CSIC checks remain mandatory.
