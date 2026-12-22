# AICUXORA PS-06 | Firmware intelligence dashboard
Local Streamlit prototype, version 0.2. **Synthetic demo only until team data is supplied.**
## Windows quick start (PowerShell)
Open this folder in VS Code and run:
```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-tested.txt
.\.venv\Scripts\python.exe ml_pipeline.py
.\.venv\Scripts\python.exe -m streamlit run app.py
```
For macOS/Linux use python3 -m venv .venv and .venv/bin/python.
Open the local URL shown; Ctrl+C stops the app. If needed regenerate invented data with generate_demo.py.
## ML notebook
Open notebooks/01_baseline.ipynb in VS Code or Jupyter; run from the extracted project folder or notebooks subfolder. Train script handles the reproducible 60/20/20 split and evaluation. A separate optional XGBoost comparison is available: install requirements-ml-extra.txt, then run compare_models.py. The dashboard retains logistic regression as its demonstration baseline.
## Real integration
Place the authorized consolidated CVE table in data/cve/dataset_B.csv (see docs/CONTRACT.md). Ensure provenance and as-of date are appropriate; run:
```powershell
.\.venv\Scripts\python.exe ml_pipeline.py --csv data/cve/dataset_B.csv --mode real
```
Switch dashboard to Team outputs and upload agreed JSON files. Model artifacts are generated locally; never load untrusted pickle/joblib. Train real model separately (never use synthetic model in real mode). Validate CVE holdout and label availability before making performance claims.
## Presentation
See docs/PRESENT_TOMORROW.md and docs/ARCHITECTURE.md. Test with python -m unittest discover -s tests
