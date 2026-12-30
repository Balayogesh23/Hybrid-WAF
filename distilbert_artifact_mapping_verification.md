# DistilBERT Artifact Provenance and Class-Mapping Verification

**Assessment date:** 2026-12-25  
**Scope:** Read-only inspection of active DistilBERT metadata, training code, saved reports, archived artifacts, hashes, and Git history. No model weights were loaded or deserialized; no inference, calibration, or evaluation was run.

## Conclusion

# UNVERIFIED

The active checkpoint has an exact current-file SHA-256 fingerprint and is present in the repository's initial Git commit alongside a CSIC training report and a training script. The training pipeline and report consistently support the convention **label/output 0 = benign (Normal), 1 = malicious**.

However, the active `config.json` has no explicit `id2label` or `label2id`, the report does not record the checkpoint hash, base-model revision, or training-script revision, and no active checkpoint state or provenance manifest binds the weight file to that specific run. The repository history shows the files co-committed, not that the active weights were produced by that exact run. The active artifact's output-index mapping and complete training provenance therefore cannot be conclusively verified from existing metadata.

## Evidence reviewed

- Active runtime loader: [`waf.py`](./waf.py)
- Active DistilBERT configuration: [`transformer/runtime_distilbert/config.json`](./transformer/runtime_distilbert/config.json)
- Active tokenizer metadata: [`transformer/runtime_distilbert/tokenizer_config.json`](./transformer/runtime_distilbert/tokenizer_config.json) and [`transformer/runtime_distilbert/tokenizer.json`](./transformer/runtime_distilbert/tokenizer.json)
- Active saved training report: [`transformer/runtime_distilbert/csic_training_report.json`](./transformer/runtime_distilbert/csic_training_report.json)
- Training pipeline: [`transformer/train_csic_distilbert.py`](./transformer/train_csic_distilbert.py), including its committed `HEAD` version
- CSIC source: [`data/csic_database.csv`](./data/csic_database.csv)
- Archived pre-CSIC artifacts and metadata under `transformer/runtime_distilbert_before_csic_20261223_235019/` and `transformer/runtime_distilbert_before_csic_20261224_114514/`
- Prior artifact review: [`confidence_aware_fusion_readiness_audit.md`](./confidence_aware_fusion_readiness_audit.md)

## Class-index evidence

### What the training materials establish

The training script reads the CSV `classification` value as an integer and accepts only `0` or `1`. It supplies those labels directly to a two-class sequence classifier (`num_labels=2`) without a visible remapping step. Its metrics use `labels=[0, 1]` and name the corresponding report rows `Normal` and `Malicious`, respectively. The active report uses that same report order and provides the corresponding class metrics.

This is strong evidence that the intended training convention was:

| Integer label | Intended class |
|---:|---|
| 0 | Benign / Normal |
| 1 | Malicious |

### What the active artifact metadata establishes

The active config identifies a `DistilBertForSequenceClassification` with `single_label_classification`, but it contains neither `id2label` nor `label2id`. The runtime loads the local classifier and uses its predicted class index directly; no explicit class-index translation is visible in the loader.

The training convention is not, by itself, proof of the class order encoded by the current weight file. No metadata attached to the active weights records the output-index mapping, and no hash-bound record shows that those weights are exactly the weights emitted by the reported training run.

**Status:** Intended label convention is supported; the active checkpoint's index-0/index-1 mapping remains **UNVERIFIED**.

## Artifact fingerprints and identity

SHA-256 hashes below fingerprint the exact files inspected in the current worktree. Hashing read the files as bytes; it did not deserialize model or training data.

| Artifact | Path | SHA-256 | Relevant metadata |
|---|---|---|---|
| Active model weights | `transformer/runtime_distilbert/model.safetensors` | `a285ce89fa802bacd5158fe38876a1ca0c0ef723e76d95e84682c0a7137ebaac` | Identifies the current weight-file bytes, not their training run or class mapping. |
| Active model config | `transformer/runtime_distilbert/config.json` | `dbe4e44f2043e693ad5901f3b1c802d16e732fbcf45b64251e8e3cba2ea42fac` | Architecture is DistilBERT sequence classification; Transformers version field is `5.27.0`; no explicit label map or base revision. |
| Active tokenizer | `transformer/runtime_distilbert/tokenizer.json` | `79ea220416a57ca8acdf069d71875d5d2ddadef66021aeb6c120a7c546c04344` | Fingerprints tokenizer data; no immutable source revision is recorded. |
| Active tokenizer config | `transformer/runtime_distilbert/tokenizer_config.json` | `e1c2a61a99bda00f6c55303a210b30e2f92dcf8b555e215812e2eb583e177ffd` | Declares `BertTokenizer`, lowercasing, and tokenizer maximum length 512; does not identify an upstream revision. |
| Active training arguments | `transformer/runtime_distilbert/training_args.bin` | `8f9a677817afec6d0ab7b194e4f8e3fba6ba3cb37cf850a6232a9685525709a8` | Present, fingerprinted only; not deserialized or interpreted. |
| Active CSIC report | `transformer/runtime_distilbert/csic_training_report.json` | `506efee5baa12f3f0b450e6b61c6c8e3ce3bdfd3683a38420d6d55f4788ba939` | Names the base model and dataset and records split sizes, seed, and metrics; contains no artifact or source hashes. |
| Current training-script worktree file | `transformer/train_csic_distilbert.py` | `1d8d260f26a085b44ebba7ca1116bd372faef7a3c679f39ee701f461add65dc2` | Worktree file has uncommitted changes relative to `HEAD`; the report does not record this hash. |
| CSIC source dataset | `data/csic_database.csv` | `c420f0bc0464376de75b6c419a0ac226fe69fe12c8ac4908843273721e44e637` | Report records the relative dataset path but not this hash or row-level split manifest. |

The inspected pre-CSIC backup weight files have different hashes from the active weights:

| Archived weights | SHA-256 |
|---|---|
| `transformer/runtime_distilbert_before_csic_20261223_235019/model.safetensors` | `fa166d5a2e13c7e437e02c0cae6982db00b44852f665644c49de2331a883e754` |
| `transformer/runtime_distilbert_before_csic_20261224_114514/model.safetensors` | `8338c6897581c6ac4a7527a51842846fef000dbee6231a4c3d1b32e532611723` |

These differences show the active weight file is not byte-identical to either inspected backup. The matching config hashes across active and archived directories are generic architecture metadata and do not identify a training run.

## Training run and export provenance

The active report records:

- Dataset path `data/csic_database.csv`.
- Base-model name `distilbert/distilbert-base-uncased`.
- Three fine-tuning epochs, sequence length 128, and seed 42.
- A grouped 60%/20%/20% split with 15,045 training, 5,016 validation, and 5,016 test inputs.
- Validation-F1 checkpoint selection.

The training script's main CSIC path is consistent with that high-level description: it uses the named base model, `num_labels=2`, CSIC integer labels, grouped splits, validation F1 for checkpoint selection, and saves model, tokenizer, and report into a candidate directory before promoting that directory to the active path.

There are still important provenance gaps:

1. **No hash-bound model manifest:** the report does not name or hash the exported `model.safetensors`, config, tokenizer, dataset, or script.
2. **No immutable base-model revision:** the name `distilbert/distilbert-base-uncased` is recorded, but no Hub commit/revision, download digest, or resolved source snapshot is recorded.
3. **No training-script revision binding:** the worktree training script differs from its committed `HEAD` version. The existing report contains no script hash or commit ID showing which version produced the weights. The main CSIC path is present in both, but this does not prove which file was executed.
4. **No retained active Trainer state:** the active directory has `training_args.bin` but no `trainer_state.json` or retained checkpoint directory linking the exported root weights to a selected checkpoint. Archived Trainer-state files refer to a `runtime_distilbert/checkpoints/checkpoint-54` path; they are not a manifest for the active root weight file.
5. **Dataset/split identity is incomplete:** the report names the dataset and split method/counts, but does not record the dataset hash, row IDs, group IDs, or a split-manifest hash.
6. **No explicit output mapping:** active config lacks class-index metadata, and no hash-bound export record declares output 0 benign and output 1 malicious.

## Git history findings

The active weights, active config, active report, and training script are tracked in the repository. The observed Git history for these paths contains the single initial commit `c9548459de500663e291693c56620ee37678d596` (`2026-12-24 21:50:56 +0530`). The active artifacts are clean relative to that commit, while the training script has worktree modifications.

The commit provides a reproducible snapshot of the tracked artifact and report files together. It does not provide a cryptographic relation between the model weights and report, a training-run identifier, the upstream model revision, or a record of the exact source/data consumed by the run. Co-presence in a Git commit is not sufficient proof of derivation.

## Verification matrix

| Requested claim | Finding | Reason |
|---|---|---|
| Output index 0 = benign | **UNVERIFIED for the active checkpoint** | Training code/report support label 0 = Normal, but active weights have no explicit mapping and are not hash-bound to that run. |
| Output index 1 = malicious | **UNVERIFIED for the active checkpoint** | Same evidence limitation; no explicit active-artifact class map. |
| Exact checkpoint identity | **FINGERPRINTED, run linkage UNVERIFIED** | Current active weight bytes are identified by SHA-256, but no run manifest binds that hash to the report. |
| Base-model revision | **UNVERIFIED** | Only a repository/model name is saved; no immutable revision or digest. |
| Training script identity | **UNVERIFIED for the producing run** | A current worktree hash and committed version exist, but the report does not identify which script bytes produced the checkpoint. |
| Dataset provenance and split identity | **PARTIALLY DOCUMENTED; run linkage UNVERIFIED** | Dataset path, label handling, split strategy/counts, and seed are reported; dataset digest and split/group manifest are absent from the report. |

## Final determination

**UNVERIFIED.** Existing evidence makes `0 = benign` and `1 = malicious` the expected output order for a checkpoint produced by the documented CSIC training path. It does not conclusively establish that order for the active `model.safetensors`, nor does it completely bind the active checkpoint to a specific training run, immutable base-model revision, exact training script, and dataset/split snapshot.

To resolve this without inference, future provenance should include an export manifest generated with the model that records the active weight/config/tokenizer hashes, explicit `id2label`/`label2id`, training-run ID, source commit and script hash, immutable base-model revision, dataset hash and split/group-manifest hashes, and relevant environment versions. Such a manifest would establish provenance going forward; it would not retroactively prove the origin of current weights unless authenticated run records already exist.
