# FIRM-TRACE — Actual Dataset B integration | 25 Dec 2026

## Completion status
All three notebooks were independently executed with actual user-provided Dataset B records and previously verified Dataset A findings. No synthetic inputs were used. Snapshot: 22 December 2026. SHA-256 hashes of all 12 supplied input files are in outputs/dataset_b_audit.json. Original downloaded upstream feed bytes were not supplied, so initial acquisition was not rerun.

## Scientific findings
- 261,032 consolidated records; 254,602 unique cleaned CVEs; 6,430 rejected records removed; 941 KEV positives; 6,892 EPSS top-decile labels; 4 missing EPSS scores.
- Independently reproduced all 3 legacy models on original 50,921-row test split, using scikit-learn 1.6.1 and XGBoost 3.4.1. Nine router CVEs were in original training; one was in testing. The original models are not appropriate for independent router scoring.
- New cohort: 2022–24 train (85,687), 2025 validation (47,571), 2026 holdout (121,334); all 10 router CVEs excluded from development and holdout. Preprocessing fitted on training data, natural prevalence retained, validation average precision chooses winner from 5 configurations per experiment. Validation F1 threshold frozen. Missing EPSS labels excluded from surrogate task.
- Separate tasks: NVD-only EPSS surrogate; NVD-only KEV membership; NVD+EPSS KEV membership. EPSS and descriptions may reflect existing exploitation information; contemporary data is not prospective forecasting. No KEV-derived fields, CVE ID or modification date used.
- All 14 router finding rows matched actual Dataset B. Two unique CVEs are above the new EPSS-proxy threshold; none above either KEV model threshold. Actual reference EPSS percentiles are below 90 for all ten, and all ten are not listed in KEV; the two EPSS flags are false positives relative to the label. No true positives in this small router case, so sensitivity cannot be evaluated. Preserve critical/high/KEV review independent of the model. Neither proxy score estimates device-specific exploitation probability. Scanner not independently rerun.

## Run in Colab
1. Upload/extract this archive to /content/FIRM_TRACE_B_Integrated or a Drive folder; set ROOT if necessary.
2. The original 12 source files must be in MyDrive/AICUXORA_PS06/dataset_b or set INPUT (or environment variable FIRMTRACE_INPUT_DIR) to their containing folder. This archive does not duplicate the 533 MB user-owned CSVs and models. Original input hashes are in dataset_b_audit.json. The actual candidate metadata is included.
3. Run 01, 02 and 03 in order. Prefer separate runtimes because 01 uses legacy packages, 02–03 use newer pinned versions; restart after installing if dependencies were already imported. Keep the package directory and all outputs/models in persistent Drive if using separate runtimes. Optional mount cell was added for Colab convenience after independent local execution. Original code notebook is included under source_reference.
4. Results already exist; rerunning is optional unless independently reproducing or changing inputs. Model files are trusted project joblib bundles; never unpickle untrusted files.
5. All 15 new fitted configurations were compared on validation only. Only selected configurations and direct baselines are evaluated on 2026 holdout. This is a bounded search, not a claim of global optimal parameters.

## Held-out metrics

| task | model | type | AP | ROC_AUC | precision | recall | F1 | threshold | positive | rows |
|---|---|---|---|---|---|---|---|---|---|---|
| epss_proxy | LR_text_C0.15 | selected_ml | 0.14836 | 0.89861 | 0.20361 | 0.26930 | 0.23190 | 0.68435 | 1088 | 121330 |
| epss_proxy | CVSS_only | direct_baseline | 0.03588 | 0.79320 | 0.02902 | 0.62960 | 0.05547 | 8.70000 | 1088 | 121330 |
| kev_nvd_only | XGB_d4_n200_w13.7 | selected_ml | 0.06059 | 0.91506 | 0.12952 | 0.15412 | 0.14075 | 0.63837 | 279 | 121334 |
| kev_nvd_only | CVSS_only | direct_baseline | 0.01207 | 0.79585 | 0.02968 | 0.09319 | 0.04502 | 10.00000 | 279 | 121334 |
| kev_nvd_only | EPSS_only | direct_baseline | 0.59054 | 0.98948 | 0.83333 | 0.39427 | 0.53528 | 0.64468 | 279 | 121334 |
| kev_nvd_plus_epss | LR_text_C1.0 | selected_ml | 0.60732 | 0.99521 | 0.57475 | 0.62007 | 0.59655 | 0.94278 | 279 | 121334 |
| kev_nvd_plus_epss | CVSS_only | direct_baseline | 0.01207 | 0.79585 | 0.02968 | 0.09319 | 0.04502 | 10.00000 | 279 | 121334 |
| kev_nvd_plus_epss | EPSS_only | direct_baseline | 0.59054 | 0.98948 | 0.83333 | 0.39427 | 0.53528 | 0.64468 | 279 | 121334 |

## Dashboard
outputs/dashboard_dataset_b.json is ready for UI consumption. outputs/integrated_findings_B_verified.csv is the detailed register. Old reference model_score is retained; new epss_proxy_, kev_nvd_only_, kev_nvd_plus_epss_ fields are separate. Direct dataset_b_epss_score, dataset_b_epss_percentile, dataset_b_is_kev and mandatory_review_updated remain independent. Use outputs/independent_holdout_metrics.csv for actual measured performance, and outputs/validation_model_search.csv for parameter choice. Three PR curves, selected model artifacts, holdout predictions, cohort assignment and verified integration provenance are included.
