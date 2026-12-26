# FIRM-TRACE | Model B • Round 1

Open **Model_B_Dashboard.html** in a browser for the recorded demo. It needs no server, model loading or internet connection. Open **01_architecture/Model_B_Architecture.svg** for the editable diagram. The PNG is ready for slides.

## Read in this order

1. **02_firmware** starts from preserved OpenWrt inventory records. Check sample_manifest.csv, test_log.txt, the two original SBOMs, repeated component lists and dataset_a_cve_epss.csv. The priority policy is CVSS ≥ 7. These are 14 pending records across ten distinct CVEs. This package does not perform firmware extraction or discovery.
2. **03_model_b** contains the adapted Colab notebook and equivalent Python training source. The 2022–2026 NVD validation report covers 261,032 records. Removing 6,430 rejected records leaves 254,602. Join EPSS by CVE ID and label by known CISA KEV membership. Identifiers and KEV fields stay outside the predictors. The saved log contains earlier download attempts for additional years. The evaluated cohort follows nvd_file_validation.csv.
3. **04_results** contains the original train/test identifiers, models, preprocessor, plots, metadata, log and metrics. These are the saved Drive B results. The recorded model used 300 trees, depth 6, learning rate 0.10, row and column sampling 0.8, histogram trees and a positive weight of 60,000/753. Inputs are standardised numerical features with median imputation, one-hot categorical data and up to 2,000 TF-IDF terms. Classification threshold is 0.50. Average precision is labelled pr_auc in the original CSV.
4. **05_review** contains standard-library checks and the dashboard builder. Run from the extracted root with Python 3.11 or newer.

```sh
python 05_review/verify.py
python 05_review/build_dashboard.py
```

## Optional retraining

Use an isolated Python environment. Only load trusted joblib files. The dependency list is for rebuilding, not a verified lockfile of the historical environment.

```sh
python -m pip install -r 03_model_b/requirements.txt
python 03_model_b/train_from_features.py /path/to/dataset_b_features.csv
```

The shortcut accepts the original Drive B feature CSV named in drive_sources.csv. Alternatively, run train.py or the notebook from the start. Set SNAPSHOT to a local directory containing raw/NVD, raw/EPSS and raw/KEV. The default uses online feeds that may change. Both workflows write to new run folders. Notebook cells were adapted for isolated output and syntax checked. Training was not repeated for this release. A CSV reload may change inferred data types. Compare any rerun with the recorded splits before presenting new metrics.

Large original files are indexed in **03_model_b/drive_sources.csv** with private Drive URLs, byte counts and checksums. They require existing access. Keep this index private. It is omitted from this public repository; obtain it privately from the original archive. Files embedded in the package do not need Drive access. The original model source is adapted from AICUXORA_PS06_Dataset_B_(2).ipynb. The firmware SBOM copies omit publisher emails. The raw firmware images and extraction tooling are outside this analysis package.

## Recommended presentation wording

On the shared held-out split XGBoost identified 159 of 188 KEV members in 533 flags. The result corresponds to 84.57% recall, 29.83% precision and an F1 of 0.4411. Logistic regression recovered more positives but generated 706 false positives compared with 374 for XGBoost. We chose XGBoost for the higher F1 and smaller review queue. The separate logistic regression time split contains 90 positives and should be reported separately.

This benchmark describes catalogue membership at one snapshot. Exact KEV lookups remain authoritative. Nine firmware CVE IDs were in the training partition and one in the test partition. The firmware records illustrate the review policy, not unseen-device performance. Neither prospective prediction nor live firmware inference has been validated.
