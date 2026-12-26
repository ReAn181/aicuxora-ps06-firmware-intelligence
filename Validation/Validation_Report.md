# FIRM-TRACE | Round 1 validation

## What the team can demonstrate

Four current YARA files compiled under yara-python 4.5.4 without warnings. Seven categories each received two inert positive controls and two negative controls. Native YARA and the Python fallback each agreed with all 28 expected outcomes on the same examples. Zero of the 14 negative controls triggered. Real-world false-positive rates remain unknown.

Synthetic MIPS32, ARM32, AArch64 and x86-64 headers passed 24/24 cases. Each architecture had a clean control, four isolated conditions and a truncated-input rejection. These are structure checks, not tests on four physical devices. The ten existing repository unit tests also passed.

## Three evidence streams

| Evidence | Verified result | Scope |
|---|---|---|
| Current fixture run | 28 of 28 patterns per engine, 24 of 24 ELF cases | Synthetic, no firmware executed |
| Earlier assessment 07 | 1,015 and 1,018 files reported screened, 148 and 151 ELF records, 40 context matches, zero review matches, zero reported scan errors | Separate historical six-rule run. All five archived replay outputs matched their reference bytes. Both firmware hashes and the archive digest matched the recorded project. |
| Recorded dashboard | One authentication review indicator per release, 14 CVE rows including four mandatory reviews | Separate 24-check catalogue. No confirmed backdoor or validated exploitability claim. |

The prior results do not establish that the current seven YARA rules ran on either firmware image. Native fixtures measure the committed rules directly. No TempFirm data, new firmware scan or live model inference was used.

## Drive B training and performance

The source notebook AICUXORA_PS06_Dataset_B_(2).ipynb sets TARGET to is_kev, MAX_TRAIN_NEGATIVES to 60,000 and SEED to 42. The 203,681 training IDs contain 753 positives and 202,928 negatives. All positives plus 60,000 sampled negatives give 60,753 rows, matching the fitting log. The 50,921 test IDs include 188 positives and share zero IDs with the training set. Sampling explains the row count. The individual sampled IDs were not independently reconstructed.

The original notebook uses a 0.5 decision threshold and stores average precision in the pr_auc column. Accuracy, precision, recall and F1 were recomputed from all four saved confusion matrices. ROC-AUC and average precision are recorded results and require prediction scores for independent recomputation.

| Shared test split | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Logistic regression | 98.60% | 20.32% | 95.74% | 33.52% |
| Random forest | 98.78% | 19.52% | 73.94% | 30.89% |
| XGBoost | 99.21% | 29.83% | 84.57% | 44.11% |

The separate time-split logistic regression row reports 99.62% accuracy with 90 positives. It uses a different cohort. On the common split an always-negative classifier reaches 99.63% accuracy but finds zero positives. XGBoost identified 159 of 188 KEV members within 533 flags. Its 374 false positives and 29 missed members motivate independent review. These results describe catalogue membership at a snapshot. Temporal feature availability requires further evidence before any claim about future exploitation.

## Repeat the checks

Use Python 3.11+ on Linux. Install the pinned optional dependency from validation/requirements.txt. From the project root run the following commands, or use Round1_Validation.ipynb with the extracted folder.

```sh
python3 -m pip install -r validation/requirements.txt
python3 validation/check_fixtures.py
python3 validation/check_records.py
```

The full repository also supports python3 -m unittest discover -s tests -v. The portable bundle contains the required inputs for the notebook and the saved repository test log. The benchmark in fixture_summary.json times the synthetic checks only. Rerunning replaces the generated CSVs and JSON summaries. The prior run reconciliation is a saved comparison record.

## Outstanding evidence

- Review the four mandatory rows in results/review_register.csv using applicable vendor and build records. All 14 rows remain candidates.
- Obtain point-in-time inputs and per-record predictions before testing prospective performance. The models were not retrained.
- Keep the six-rule historical assessment and seven-rule fixture results distinct in the deck. Confirm video, access and portal receipt separately.
