# PS-06 | 22 December 2026 presentation
## Open the demo
Open PS06_Graphite_Dashboard.html in Chrome/Edge (fully offline). Alternatively, from this directory run `python -m http.server 8000 --bind 127.0.0.1`, then open http://localhost:8000/PS06_Graphite_Dashboard.html. This address works only while your laptop's server is running; it is not a hosted website. Vercel remains paused/private by request.
## Walkthrough (3 minutes)
1. Graphite overview: switch built-in samples and explain severity vs ML priority.
2. Data & integration -> Import assessment JSON -> select demo_files/DEMO_FILE_01_assessment.json. Notice 4 components, 4 findings, 2 critical/high, 1 high proxy priority.
3. Vulnerabilities: filter Critical; select the row to show the exact fictional advisory name/version match. Show the configuration rule and Unknown finding.
4. ML intelligence: scores 0.936 and 0.497; unknown CVE score unavailable. Change threshold to 0.45 (two prioritized); reset to 0.50.
5. Reports -> Download JSON. Version comparison is the separate built-in 1.0 vs 2.0 fixture, not a comparison of the imported file.
6. Show the held-out synthetic benchmark. CVSS-only AP 71.69%, logistic 57.85%, XGBoost 44.04%; ML did not beat CVSS on this fixture.
## Reproduce the file demo
From project root, install Python deps using `python -m pip install -r python_pipeline/requirements-tested.txt`. Run `python python_pipeline/run_file_demo.py`. It reads sample_firmware_manifest.json and mock_advisories.json, matches exact invented name/version, checks a debug flag, calls assessment engine, trains the synthetic model in a temporary directory and performs inference. It saves DEMO_FILE_01_assessment.json. This is actual local execution on invented inputs, NOT extraction or real scanner validation.
## GitHub instructions
Visit https://github.com/new, create a PRIVATE repository named aicuxora-ps06-firmware-intelligence, without initializing a README. Extract the GitHub-ready ZIP. In GitHub Desktop choose File > Add local repository (or create a local repository in the extracted folder), commit the source, add the newly created private remote, and push. Alternatively from the extracted project root:
```
git init -b main
git add .
git commit -m "PS-06 Graphite research prototype"
git remote add origin https://github.com/ReAn181/aicuxora-ps06-firmware-intelligence.git
git push -u origin main
```
Sign in through GitHub Desktop/credential manager if prompted. Check repository visibility is private. The URL is proposed, not yet created or verified. Do not add real firmware, secrets or model binaries.
## Next team actions
Member 1: authorized firmware extraction, metadata/hash/tool provenance, components, SBOM, static/scan evidence.
Member 2: vulnerability match validation; dated NVD/EPSS/KEV joined CVE CSV; dataset provenance and audit; no exploit claims.
Member 3: real data exchange contract, retrain and compare models, integrate validated inference, evaluate real-data holdout, dashboard report, private deployment after verification.
