# Two-dataset architecture
```mermaid
flowchart TD
 A[OpenWrt firmware A/B] --> B[Binwalk extraction]
 B --> C[Package inventory and Syft SBOM]
 C --> D[Grype CVE candidates]
 B --> E[Static checks]
 F[NVD metadata] --> I[Join by CVE ID]
 G[EPSS snapshot] --> I
 H[CISA KEV context] --> I
 I --> J[Label and feature preparation]
 J --> K[Logistic regression baseline]
 K --> L[Held-out evaluation and model export]
 D --> M[CVE feature lookup]
 I --> M
 M --> N[ML inference]
 L --> N
 N --> O[Security assessment dashboard]
 D --> O
 E --> O
 C --> O
 O --> P[Version comparison and export]
```
## Handoff
Member 1: firmware_metadata.json, components.json, sbom.json, comparison.json.
Member 2: vulnerabilities.json, static_findings.json, dataset_B.csv and source manifest.
Member 3: baseline, inference, dashboard, comparison and report.
## Demonstration boundary
Tomorrow's prototype uses invented firmware and CVEs. No actual extraction, scanner output, or real-world model performance has been validated.
