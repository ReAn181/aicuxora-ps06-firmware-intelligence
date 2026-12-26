# PS-06 Real CVE ML Experiment 01
Executed 21 Dec 2026, independent preliminary experiment.

1. Open PS06_Real_CVE_ML_Experiment_01.ipynb in Google Colab via File > Upload notebook.
2. Existing outputs show the completed run. To reproduce the exact cohort, upload results/joined_dataset.csv into the Colab session and set INPUT_CSV="/content/joined_dataset.csv" in the first code cell, then run all. Install XGBoost if necessary (%pip install -q xgboost). The default empty INPUT_CSV downloads current feeds, so the result can change.
3. For exact source provenance, preserve results/source_manifest.json from this original run. The ZIP does not include raw 25 MB NVD or 3 MB EPSS compressed feeds; the joined dataset and SHA-256 source fingerprints are included.
4. The model artifact was generated locally. Do not load untrusted joblib files. For reproducibility, train the model using the notebook instead. The artifact uses Python 3.12 and the versions in requirements.txt.
5. This is a current, cross-sectional top-decile EPSS proxy, not ground truth of exploitation. 2024 CVE ID feed only. Do not present as a real firmware scan. Direct EPSS lookup remains preferable when available. Random CVE split is not temporal/external validation.
6. The original Graphite UI still accepts synthetic reports only. This separate preliminary ML experiment does not change that dashboard or teammates’ data contracts.
