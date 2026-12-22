# 22 December progress demonstration
1. Open the dashboard; explain synthetic warning. Show firmware overview and two sample versions.
2. Show component inventory and evidence-backed candidate CVE schema. Explain Binwalk/Syft/Grype handoffs (not implemented by this package).
3. Show ML target: top EPSS percentile decile. Show dataset, split, logistic regression baseline and held-out synthetic metrics.
4. Explain inference bridge by CVE ID; demonstrate missing CVE handling and model scores.
5. Show component comparison and export risk_report.json.
6. State next steps: teammate real JSON and labelled CSV; data-audit, retrain, evaluate; test end-to-end. No independent validation dataset.
## Suggested 90-second script
We are building an ML-assisted firmware assessment workbench. The extraction path uses OpenWrt firmware and structured SBOMs, while the learning path uses a CVE table joined from NVD, EPSS and KEV. The two meet at CVE identifiers identified by the scanner. Today this prototype demonstrates the data contract, evidence review, version comparison and the inference interface with entirely invented data. Our first logistic regression baseline estimates whether a CVE is in the top EPSS decile; it does not prove exploitability. The displayed held-out metrics are synthetic software tests, not cybersecurity performance. The next milestone is to ingest the teammates' actual outputs and evaluate the real model on a held-out CVE split.
