# Final run summary

Verified firmware: OpenWrt 22.03.5 and 23.05.3 (TP-Link Archer C2 v3).
Both SHA-256 matched OpenWrt; installed opkg inventory count 138 / 140. Comparison: 22 added, 20 removed, 104 changed, 14 unchanged.
Original attached notebook reported 6 / 8 Grype CVE candidates and 8/8 reproducibility checks. Scanner results were recovered, not regenerated; candidate applicability remains unverified.
NVD years 2022–2025; frozen EPSS date 2026-12-21. Parsed records 138,524; eligible unique CVEs excluding all router IDs 138,299.
Selected by validation AP: XGB unweighted.
2025 held-out results: AP 0.1192; ROC-AUC 0.8100; precision 0.2081; recall 0.0712; F1 0.1061.
CVSS baseline holdout AP 0.0722, ROC-AUC 0.7511.
All 14 scanner candidate rows joined to dated NVD/EPSS metadata and received model outputs. One row predicted high proxy priority; none in the reference global EPSS top decile. Reference snapshot differs from attached notebook's EPSS values; both preserved. Inference probabilities are not calibrated and are not proof of exploitability. Never suppress Critical or High CVSS candidates based on model output. Low holdout recall precludes using model as sole prioritization mechanism.
