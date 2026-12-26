# FIRM-TRACE | AICUXORA 2027

**Cybersecurity Round 1 · PS-06 — Firmware evidence and review prioritisation**

FIRM-TRACE combines firmware inventory, candidate vulnerability matching, ML-based KEV classification and independent static indicator screening. The public dashboard presents recorded evidence for TP-Link Archer C2 v3 OpenWrt releases 22.03.5 and 23.05.3. It does not execute firmware or perform live inference.

## Submission deliverables

- [Live dashboard](https://aicuxora-ps06-firmware-intelligence.vercel.app)
- [Backdoor analysis view](https://aicuxora-ps06-firmware-intelligence.vercel.app/evidence.html#backdoor)
- Technical report: **Public URL pending**
- Presentation: **Public URL pending**
- Demonstration video: **Public URL pending**

## Architecture

![Final selected Model B architecture](Dataset_B/01_architecture/Model_B_Architecture.png)

[Editable SVG](Dataset_B/01_architecture/Model_B_Architecture.svg) · [Full system architecture and evidence flow](docs/ARCHITECTURE.md)

| Track | Workflow | Recorded evidence |
| --- | --- | --- |
| A — Firmware inventory | Download, extract, identify components, generate SBOM, match candidate CVEs and compare releases | 14 release-CVE pairs, 10 distinct CVEs, 4 mandatory reviews at CVSS ≥ 7; applicability pending |
| B — Prioritisation | NVD, EPSS and CISA KEV integration, preprocessing, training and held-out evaluation | Selected XGBoost classifier; 254,602 retained CVEs |
| C — Static screening | Independent ELF and indicator checks, review and synthetic validation | Review indicators only; no confirmed backdoor |

## Selected Model B

The target is CISA KEV membership at the recorded snapshot, not future exploitation probability. Of 261,032 NVD records, 254,602 were retained. A stratified 80:20 split (seed 42) yields 203,681 training and 50,921 test IDs. Training uses 753 positives and 60,000 sampled negatives. Features combine imputed/scaled numerical data, one-hot encoding and TF-IDF. XGBoost uses 300 trees, depth 6, learning rate 0.10, row and column sampling 0.8, and threshold 0.50.

| Model (shared test split) | Accuracy | Precision | Recall | F1 | ROC-AUC | Average precision |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Logistic regression | 98.60% | 20.32% | 95.74% | 33.52% | 0.9954 | 0.6120 |
| Random forest | 98.78% | 19.52% | 73.94% | 30.89% | 0.9883 | 0.2773 |
| **XGBoost (selected)** | **99.21%** | **29.83%** | **84.57%** | **44.11%** | **0.9966** | **0.6454** |

XGBoost was selected for its higher F1 and average precision and smaller false-positive queue, not maximum recall. It detected 159 of 188 KEV positives (TP 159, FN 29, FP 374, TN 50,359). An always-negative classifier reaches approximately 99.63% accuracy on this imbalanced split but has zero recall. The separate logistic regression time-split result is not directly comparable.

[Training notebook](Dataset_B/03_model_b/Model_B_Training.ipynb) · [Metrics CSV](Dataset_B/04_results/outputs/reports/model_evaluation.csv) · [Confusion matrix](Dataset_B/04_results/outputs/plots/confusion_xgboost.png) · [Model and preprocessor](Dataset_B/04_results/outputs/models/)

## Backdoor analysis and validation

The [backdoor notebook](Backdoor_Analysis/code/Backdoor_Analysis.ipynb) records 33 findings requiring review and a separate synthetic test detecting 8 of 9 planted changes. Original image verification for that notebook was unavailable. The recorded dashboard uses a separate 24-check catalogue with one authentication review indicator per release. Current validation fixtures report 28/28 expected pattern outcomes per engine and 24/24 ELF cases. These distinct evidence streams must not be combined as one scan or interpreted as proof of malicious intent or absence of backdoors.

[Findings](Backdoor_Analysis/outputs/findings.csv) · [Synthetic validation](Backdoor_Analysis/outputs/synthetic_validation.csv) · [Run log](Backdoor_Analysis/outputs/run_log.txt) · [Validation report](Validation/Validation_Report.md)

## Repository layout

| Location | Contents |
| --- | --- |
| [Dataset_A/](Dataset_A/) | Firmware notebook, Python pipeline, firmware images, inventories, SBOMs, vulnerability candidates and reproducibility records |
| [Dataset_B/](Dataset_B/) | Architecture, firmware evidence, selected training notebook/scripts, XGBoost and preprocessor, metrics, plots and review tools |
| [Backdoor_Analysis/](Backdoor_Analysis/) | Notebook, findings, synthetic validation, logs and screenshots |
| [Experiments/](Experiments/) | E1 stratified EPSS, E2 2025 cohort, E3 2026 holdout; historical evidence, not active models |
| [Validation/](Validation/) | Recorded fixtures, metric reconciliation, review register and test logs |
| [src/pipelines/](src/pipelines/) and [yara_rules/](yara_rules/) | Supporting analysis code and static rules |
| [data/processed/](data/processed/) | Dashboard candidate register |
| [docs/](docs/) and [tests/](tests/) | Documentation and repository checks |
| Root HTML, JS, media and vercel.json | Public dashboard assets |

## Reproducibility

Use Python 3.11+ in an isolated environment. From the repository root:

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python verify.py
```

For firmware extraction, see [Dataset A instructions](Dataset_A/README.md). For optional model retraining, see [Model B instructions](Dataset_B/START_HERE.md); original large feature files and snapshot inputs may be required separately. Only load trusted joblib files. The backdoor notebook requires its referenced Drive inputs. Saved outputs are historical; no new training or scan is implied by this repository release.

## Limitations

- Candidate CVE matches require vendor/build applicability review; CVSS ≥ 7 is a review policy, not proof of exploitability.
- Nine of ten firmware CVEs were in the Model B training partition. Independent device-level validation and new per-CVE inference are not established.
- Temporal feature availability and prospective exploitation prediction require further validation.
- Static indicators and synthetic fixtures do not establish real-world detection rates or confirm backdoors.
- Raw extracted filesystem trees, redundant historical weights and private source indexes are omitted. TempFirm is excluded.

[Submission packaging notes](SUBMISSION_NOTES.md) · [Setup guide](docs/SETUP_GUIDE.md)
