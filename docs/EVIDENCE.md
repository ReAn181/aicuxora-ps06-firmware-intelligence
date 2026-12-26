# FIRM-TRACE evidence guide

[Recorded demo](https://aicuxora-ps06-firmware-intelligence.vercel.app/) · [Drive file register](exports/drive_evidence.csv)

## Follow the case study

1. [Drive A](../tracks/a_inventory/evidence/firmware-pipeline) records two Archer C2 v3 releases. Check sample_manifest.csv for the digests, test_log.txt for the original eight checks, output/ for CycloneDX SBOMs and component lists, and repro_test/ for repeated SBOM exports. The 138 and 140 opkg packages are a subset of the inventory. SBOM component totals include other entries.
2. [Firmware review register](../tracks/a_inventory/data/processed/dataset_a_cve_epss.csv) retains all 14 candidate rows across ten CVEs. Four rows meet the CVSS ≥ 7 policy. A match requires an applicability decision.
3. [Drive B](../tracks/b_prioritisation/evidence/dataset_b/outputs) is an independent experiment on membership in CISA's Known Exploited Vulnerabilities catalogue. See [metrics](../tracks/b_prioritisation/evidence/dataset_b/outputs/reports/model_evaluation.csv), [inputs](../tracks/b_prioritisation/evidence/dataset_b/outputs/reports/feature_descriptions.csv), [plots](../tracks/b_prioritisation/evidence/dataset_b/outputs/plots) and [split IDs](../tracks/b_prioritisation/evidence/dataset_b/processed/splits). The sibling member2 directory records separate preparation work. Its label counts must not be combined with the KEV run.
4. [Independent static review](../tracks/c_screening) provides indicators for analyst review. The recorded tool version alone does not establish that native YARA ran.

## How to read the models

| Recorded evaluation | What it ranks | Result | Interpretation |
|---|---|---|---|
| Integrated cohort, 43,372 test records | High EPSS percentile | XGBoost AP 0.1192 versus CVSS AP 0.0722 | 65.1% relative AP gain on this cohort. Recall at the selected threshold was 7.12%. |
| Earlier repository benchmark, 7,704 test records | High EPSS percentile | XGBoost AP 0.1916 and recall 37.06% | Separate stratified sample, distinct from the integrated cohort. |
| Drive B, 50,921 test records | Recorded KEV membership | XGBoost PR-AUC 0.6454, precision 29.83%, recall 84.57%, F1 0.4411 | 159 of 188 members recovered, 374 false positives, 29 missed. |

[Integrated cohort metrics](../tracks/b_prioritisation/models/metrics/integrated_cohort.json) · [Earlier benchmark](../tracks/b_prioritisation/models/metrics/metrics_summary.json)

Drive B uses EPSS as an input. The integrated model uses EPSS to define the target. The KEV run measures catalogue membership at a snapshot. It cannot validate future exploitation or a firmware backdoor. Logistic regression on the same split recovered 180 of 188 positives with 706 false positives. Its time-split row has a different cohort. Keep the website's text model separate too.

The KEV log lists 203,681 training IDs and 60,753 fitting rows. The reason for the reduction is unverified. Preserve the preprocessing and sampling code before claiming training reproducibility. Audit the dates of all features relative to KEV inclusion before making any forward-looking claims. The split tests check ID separation, not temporal validity.

## Scope of this public copy

The register covers 30 selected files from A and 51 from B. It excludes extracted filesystem trees, cache directories, nested run workspaces and ZIP interiors. 40 files are included, with SHA-256 values for all 81 original files. Six SBOMs omit publisher emails and one manifest omits local Drive paths. The two ID lists are losslessly gzip compressed. Original hashes apply before those transformations.

Reference-only entries include original firmware, scanner workflows, raw feeds, large intermediate data, serialised models and ZIP bundles. No Drive sharing permissions were changed. Tool outputs retain source attribution. The website build still publishes only the original website assets.

From the repository root run `python3 -m unittest discover -s tests -v`. The ten checks include repeated component lists, input hashes for unchanged evidence, split integrity and metrics derived from confusion matrices. They do not retrain a model, recalculate PR-AUC from predictions or execute firmware.
