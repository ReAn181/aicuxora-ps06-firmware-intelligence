# FIRM-TRACE — Final architecture

![Selected Model B architecture](../Dataset_B/01_architecture/Model_B_Architecture.png)

```mermaid
flowchart TD
 A[OpenWrt releases 22.03.5 and 23.05.3] --> B[Extraction and component inventory]
 B --> C[SBOM and candidate CVE matching]
 C --> D[CVSS review policy and recorded EPSS / KEV]
 E[NVD 2022–2026 + EPSS + CISA KEV] --> F[Clean and join 254602 CVEs]
 F --> G[Stratified 80:20 split seed 42]
 G --> H[Training preprocessing and negative sampling]
 H --> I[LR / RF / XGBoost comparison]
 I --> J[Selected XGBoost]
 J --> K[Held-out evaluation at threshold 0.50]
 B --> L[Independent static indicator screening]
 L --> M[Review findings and synthetic validation]
 D --> N[Recorded dashboard]
 K --> N
 M --> N
```

## Dataset A
The [firmware pipeline](../Dataset_A/) contains original firmware images, extraction scripts, inventories, SBOMs and release comparison. The [candidate register](../data/processed/dataset_a_cve_epss.csv) has 14 release-CVE pairs, ten unique CVEs and four mandatory CVSS ≥ 7 reviews. Applicability is pending.

## Dataset B
The [selected training source](../Dataset_B/03_model_b/) uses KEV membership as its target. The 203,681 training IDs include 753 positives; the fit uses those positives and 60,000 sampled negatives. Numerical imputation/scaling, one-hot encoding and TF-IDF produce the model features. XGBoost uses 300 trees, depth 6, learning rate 0.10, row/column sampling 0.8 and positive weight 60000/753. The held-out 50,921 CVEs include 188 positives. See [recorded metrics](../Dataset_B/04_results/outputs/reports/model_evaluation.csv) and [model guide](../Dataset_B/START_HERE.md). KEV classification is not a forecast of future exploitation; no new firmware-level model inference is claimed.

## Static screening
The [backdoor notebook](../Backdoor_Analysis/code/Backdoor_Analysis.ipynb) records 33 review findings and a separate synthetic test detecting 8/9 planted changes. The [validation report](../Validation/Validation_Report.md) distinguishes the 24-check dashboard assessment, historical six-rule scan and current synthetic fixtures. These are separate evidence streams, not a single combined scan. No confirmed backdoor is established.

## Deployment
Vercel serves recorded evidence through the root HTML pages, app.js and data.js. It does not execute firmware or load the trained model. Historical experiments remain in [Experiments](../Experiments/) and are not active model results.
