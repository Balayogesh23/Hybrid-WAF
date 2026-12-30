# DistilBERT Provenance Recovery Audit

**Assessment date:** 2026-12-25  
**Scope:** Read-only inspection of saved model metadata, archived checkpoints and Trainer states, reports, training code, file hashes and Git history. Model weight files were only fingerprinted as bytes; they were not loaded or deserialized. No inference, calibration, training or evaluation was performed.

## Final decision: UNVERIFIED

The active checkpoint is fingerprinted as:

`transformer/runtime_distilbert/model.safetensors`  
SHA-256: `a285ce89fa802bacd5158fe38876a1ca0c0ef723e76d95e84682c0a7137ebaac`

None of the other saved `model.safetensors` files inspected under `transformer/` has the same SHA-256. There are archived Trainer states that identify selected checkpoints and exact hash matches between those *older* checkpoints and their corresponding archived export roots. Those matches do not extend to the active checkpoint.

The active report, config, tokenizer files, training arguments and weights share a filesystem modification time of `2026-12-24T11:45:14+0530`, and the report is consistent with the checked-in CSIC training path. This is suggestive of a common export/run, but timestamps and co-presence are not an authenticated linkage. No retained Trainer state or manifest binds the active weight hash to a run, selected checkpoint, exact script revision, immutable base-model revision, or dataset/split snapshot.

The training pipeline supports the intended label convention **0 = benign/Normal; 1 = malicious**, but the active config has no explicit `id2label` or `label2id`, and there is no hash-bound class-map record for the active weights. Therefore the active checkpoint's class-index mapping remains **UNVERIFIED**.

## Active export evidence

The active artifacts below all have filesystem modification time `2026-12-24T11:45:14+0530`.

| File | SHA-256 | Evidence |
|---|---|---|
| [`model.safetensors`](./transformer/runtime_distilbert/model.safetensors) | `a285ce89fa802bacd5158fe38876a1ca0c0ef723e76d95e84682c0a7137ebaac` | Exact current weight-file fingerprint. |
| [`config.json`](./transformer/runtime_distilbert/config.json) | `dbe4e44f2043e693ad5901f3b1c802d16e732fbcf45b64251e8e3cba2ea42fac` | Declares DistilBERT sequence classification and Transformers `5.27.0`; no `id2label`, `label2id`, or immutable base revision. |
| [`tokenizer.json`](./transformer/runtime_distilbert/tokenizer.json) | `79ea220416a57ca8acdf069d71875d5d2ddadef66021aeb6c120a7c546c04344` | Tokenizer file fingerprint; no immutable upstream revision recorded. |
| [`tokenizer_config.json`](./transformer/runtime_distilbert/tokenizer_config.json) | `e1c2a61a99bda00f6c55303a210b30e2f92dcf8b555e215812e2eb583e177ffd` | Identifies `BertTokenizer` and lowercasing, not an upstream revision. |
| [`training_args.bin`](./transformer/runtime_distilbert/training_args.bin) | `8f9a677817afec6d0ab7b194e4f8e3fba6ba3cb37cf850a6232a9685525709a8` | Fingerprinted only; not deserialized. |
| [`csic_training_report.json`](./transformer/runtime_distilbert/csic_training_report.json) | `506efee5baa12f3f0b450e6b61c6c8e3ce3bdfd3683a38420d6d55f4788ba939` | Names CSIC and the base-model repository; records split counts, seed and metrics but no artifact/source hashes. |

The report describes `data/csic_database.csv`, `distilbert/distilbert-base-uncased`, three epochs, seed 42, and a grouped 60%/20%/20% split. The current dataset fingerprint recorded by the prior project audit is `c420f0bc0464376de75b6c419a0ac226fe69fe12c8ac4908843273721e44e637`; the training report does not include it or a row/group-level split manifest.

## Archived checkpoint and export comparison

All saved `model.safetensors` files located under `transformer/` were fingerprinted. “Exact match” here means byte-identical SHA-256 fingerprints; it does not imply semantic equivalence.

| Saved file | SHA-256 | Filesystem mtime (+0530) |
|---|---|---|
| `runtime_distilbert/model.safetensors` (active) | `a285ce89fa802bacd5158fe38876a1ca0c0ef723e76d95e84682c0a7137ebaac` | `2026-12-24T11:45:14` |
| `runtime_distilbert_before_csic_20261224_114514/model.safetensors` | `8338c6897581c6ac4a7527a51842846fef000dbee6231a4c3d1b32e532611723` | `2026-12-23T23:50:19` |
| `runtime_distilbert_before_csic_20261223_235019/model.safetensors` | `fa166d5a2e13c7e437e02c0cae6982db00b44852f665644c49de2331a883e754` | `2026-12-09T21:42:18` |
| `runtime_distilbert_before_csic_20261223_235019/checkpoints/checkpoint-54/model.safetensors` | `fa166d5a2e13c7e437e02c0cae6982db00b44852f665644c49de2331a883e754` | `2026-12-09T21:41:58` |
| `runtime_distilbert_before_csic_20261223_235019/checkpoints/checkpoint-135/model.safetensors` | `9f771239d4cdb172853f4d13bcc14724d0ca3280db086351f5de2fd7f9f4774f` | `2026-12-09T21:42:17` |
| `trained_model/model.safetensors` | `81c8e2f6b885a5a559fe90fbdd09dea9d5c523d7434e08c2e60ae5d3308c35af` | `2026-12-09T21:23:32` |
| `trained_model/checkpoint-64/model.safetensors` | `81c8e2f6b885a5a559fe90fbdd09dea9d5c523d7434e08c2e60ae5d3308c35af` | `2026-12-09T21:22:56` |
| `trained_model/checkpoint-128/model.safetensors` | `fb224636f87694b8f5e549027691eed36e5e86233dc929ca65159837a2f49f31` | `2026-12-09T21:23:04` |
| `trained_model/checkpoint-192/model.safetensors` | `d83a91257a59151871a7f8b334c1a68436a0f834ba51cfc3383fc178307355ba` | `2026-12-09T21:23:13` |
| `trained_model/checkpoint-256/model.safetensors` | `e9a5b52c827139c80bf3c2508b09fc2f1dc55f183116c3a38ae4c5ab840f919b` | `2026-12-09T21:23:22` |
| `trained_model/checkpoint-320/model.safetensors` | `b6a7246235bd982bcc577806a69a8538f415cf856e62bbd0b9d4587311be3ac4` | `2026-12-09T21:23:31` |
| `trained_model_before_dedup/model.safetensors` | `7fd29d1b15cec6f31acd2ce8132c59b93938f0c4644acaa5ae36540533224cdb` | `2026-12-09T21:09:32` |
| `trained_model_before_dedup/checkpoint-65/model.safetensors` | `7fd29d1b15cec6f31acd2ce8132c59b93938f0c4644acaa5ae36540533224cdb` | `2026-12-09T21:08:58` |
| `trained_model_before_dedup/checkpoint-130/model.safetensors` | `fd5971a3b232651e22773a3686f68c1997c04c2c28d17be015d0f618a1466498` | `2026-12-09T21:09:06` |
| `trained_model_before_dedup/checkpoint-195/model.safetensors` | `9bce8e79eac1eec93a25a23c9759d388c4635cb6fbf1e265cec83e6396bf8678` | `2026-12-09T21:09:14` |
| `trained_model_before_dedup/checkpoint-260/model.safetensors` | `a1c2fe1545a161b5f4781ceca2b55eaa0d4db2bbe3f74f8351c39900b687c1b4` | `2026-12-09T21:09:23` |
| `trained_model_before_dedup/checkpoint-325/model.safetensors` | `bec794d9a48976f7018c851c512c50ba03fb7c32a9faf57f8b6b9c8451fdad31` | `2026-12-09T21:09:31` |
| `candidate_models/query_supplement_v2/distilbert/model.safetensors` | `c0f5fc9e18903881bde15f60462307816464dd4dd0c2f08e74244a4834706e5b` | `2026-12-25T12:51:55` |

The hash output shows two older export/checkpoint identity matches:

- The root export at `runtime_distilbert_before_csic_20261223_235019/model.safetensors` is byte-identical to its `checkpoints/checkpoint-54/model.safetensors`. The checkpoint-54 Trainer state records `best_global_step=54`, `best_metric=1.0`, and a `best_model_checkpoint` path ending in `runtime_distilbert/checkpoints/checkpoint-54`. Its checkpoint-135 Trainer state also identifies step 54 as best. This is evidence linking that **archived older export** to checkpoint 54.
- `trained_model/model.safetensors` is byte-identical to `trained_model/checkpoint-64/model.safetensors`; `trained_model_before_dedup/model.safetensors` is byte-identical to `trained_model_before_dedup/checkpoint-65/model.safetensors`. These are older saved model directories, not the active runtime artifact.

None of these matches is the active SHA-256. The active checkpoint is not byte-identical to any archived checkpoint, archived root export, or the saved query-supplement candidate. The only archived CSIC report, [`runtime_distilbert_before_csic_20261224_114514/csic_training_report.json`](./transformer/runtime_distilbert_before_csic_20261224_114514/csic_training_report.json), has SHA-256 `3105684a39fb77f87af1539b6fee1fdc3203509b37669c3d529a240806aea188` and filesystem mtime `2026-12-23T23:50:19+0530`. It describes different split counts from the active report; its root weights also have a different SHA-256.

## Trainer states, selection records and logs

- The active `runtime_distilbert/` directory has no retained `trainer_state.json` or checkpoint subdirectory. Its `training_args.bin` was fingerprinted but not deserialized.
- The archived pre-CSIC `checkpoint-54` Trainer state has SHA-256 `def488a0747bc1499924320fc01b800ba872d82f77cf5c04f05dc19c1aff1950` and mtime `2026-12-09T21:41:59+0530`; checkpoint-135's state has SHA-256 `0d9afb8d167fa1791244c2339754bf62a71f6e7b5845832c1c2b4d8dd118244d` and mtime `2026-12-09T21:42:18+0530`. They do not contain the active weight hash. Their `best_model_checkpoint` value points to the pre-archive path `runtime_distilbert/checkpoints/checkpoint-54`.
- The current active report records `best_validation_f1`, but it does not identify a checkpoint path, checkpoint step, weight hash, export/run ID, or class mapping.
- The previous CSIC report under `runtime_distilbert_before_csic_20261224_114514/` records 15,035 train, 5,004 validation and 5,014 test inputs; it is not an exact active-weight identity record.
- No standalone `.log`, `.out`, `.stdout` or `.stderr` training log was found under `transformer/` in the inspected tree.
- Archived Trainer-state files under the older `trained_model/` directories do identify best checkpoint steps, but hashes show only their own historical export/checkpoint matches. No active-hash match was found.

The folder suffix `20261224_114514` and the active files' `2026-12-24T11:45:14+0530` mtimes are consistent with an export/promotion at that time. The folder's archived files themselves have `2026-12-23T23:50:19+0530` mtimes. Filesystem mtimes and directory names can be preserved or changed during copying/renaming and are not cryptographic run identifiers.

## Training script, label mapping and base model

The active report names the dataset `data/csic_database.csv` and base model `distilbert/distilbert-base-uncased`. The training code reads `classification` as integer 0/1, passes the labels to a two-class model without an explicit permutation, and evaluates with `labels=[0, 1]` and `target_names=["Normal", "Malicious"]`. This establishes the training pipeline's intended convention as 0 Normal/benign and 1 malicious.

The active config declares `DistilBertForSequenceClassification` and `single_label_classification`, but has no `id2label` or `label2id`. A source/config search found no explicit class-index metadata for the active artifact. Therefore the pipeline convention cannot independently verify the active model head's mapping without a binding from those exact weights to the run or an explicit trusted export manifest.

The source names the base model but does not specify an immutable Hugging Face revision/commit or artifact digest. The report does not record the source commit, training-script hash, dataset hash, split IDs/group IDs, or weight hash. The current training script has worktree changes relative to the version in Git; its current SHA-256 is `1d8d260f26a085b44ebba7ca1116bd372faef7a3c679f39ee701f461add65dc2`, while the committed version's SHA-256 is `e1bce05b98a0ff005ce15f30c3cdc3059a83b3ad37d456b89f30b2b6b16ce85d`. The training report does not state which script version produced the active file.

## Git history

The active model, config and report are tracked in the repository's only relevant commit:

`c9548459de500663e291693c56620ee37678d596` (`2026-12-24T21:50:56+05:30`, “Initial commit - WAF project”)

Their Git blob IDs are:

| File | Git blob ID (SHA-1) |
|---|---|
| Active `model.safetensors` | `ab892751be6c850d5dbf8c02ff7546708f6de0fd` |
| Active `config.json` | `803556ccd4dc21838c23b8061b2ac2db2a54a57d` |
| Active `csic_training_report.json` | `9ce06729e63d1001fcad579279c3f52573f1deb4` |

The worktree model/config/report match that committed snapshot; the training script has local modifications. The initial commit proves which bytes were checked in together, not that the report was generated from those exact weight bytes or that the committed script/data were used to create them.

## Class mapping and checkpoint linkage determination

| Question | Finding |
|---|---|
| Is active checkpoint SHA-256 known? | Yes: `a285ce89fa802bacd5158fe38876a1ca0c0ef723e76d95e84682c0a7137ebaac`. |
| Does an archived checkpoint/export have the same hash? | No. Hash matches were found only among older, non-active export/checkpoint pairs. |
| Does the active checkpoint have a retained Trainer state naming its selected step? | No. The active directory has no Trainer state or retained checkpoint directory. |
| Do timestamps or Git co-presence prove the active run? | No. They are consistent with the report/export being produced together, but are not run-level or cryptographic linkage. |
| Is `0 = benign`, `1 = malicious` explicitly recorded for the active weights? | No. It is the documented training convention, but not explicitly attached to the active weight hash. |
| Can the exact base-model revision and training-data/split provenance be recovered? | No. The report has model/dataset names and split summary, but not immutable revisions, hashes, or split manifests. |

**Final decision: UNVERIFIED.** Existing records identify the active checkpoint bytes and support the intended label order, but do not recover its exact training-run identity or prove its active output-index mapping. No weights were loaded and no inference was used to fill these gaps.
