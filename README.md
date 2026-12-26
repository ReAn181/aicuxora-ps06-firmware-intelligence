# FIRM-TRACE · AICUXORA 2027

**Cybersecurity Round 1 · PS-06** | Firmware evidence and review prioritisation

The Vercel site displays recorded assessments of two OpenWrt releases for the TP-Link Archer C2 v3. Start with Overview, compare releases in Analysis, then filter Evidence by review tier and export the matching candidates. Reports provides a printable view. The browser never uploads or executes firmware.

| Track | Evidence | Interpretation |
| --- | --- | --- |
| A · Inventory | [14 BusyBox candidates](tracks/a_inventory/data/processed/dataset_a_cve_epss.csv) across 22.03.5 and 23.05.3, ten distinct CVEs | CVSS ≥ 7 triggers mandatory review. Applicability remains pending for every row. |
| B · Prioritisation | [Recorded experiment](tracks/b_prioritisation/models/metrics/metrics_summary.json) on 7,704 test CVEs | XGBoost selected by validation average precision. Test ROC-AUC 0.8361, AP 0.1916, precision 19.92%, recall 37.06%, F1 0.2592, accuracy 92.13%. |
| C · Screening | [ELF checks](tracks/c_screening/elf_yara_scanner.py) and [seven indicator categories](tracks/c_screening/yara_rules) | Static flags are review indicators. They cannot establish malicious intent or confirm a backdoor. |

The model missed 180 of 286 positives. Its target is a high EPSS percentile, so the classifier cannot establish exploitation or justify dropping a candidate. TempFirm v1.0 is excluded due to label shortcuts that could inflate evaluation results.

## Review the evidence

[Live demo](https://aicuxora-ps06-firmware-intelligence.vercel.app/) · [Evidence guide](docs/EVIDENCE.md) · [File register](docs/exports/drive_evidence.csv)

- [Drive A · Release inventories and repeated SBOMs](tracks/a_inventory/evidence/firmware-pipeline)
- [Drive B · KEV evaluation and plots](tracks/b_prioritisation/evidence/dataset_b/outputs)

Drive B recovered 159 of 188 catalogue members on its held-out split. This is a different target from the EPSS benchmark above. The evidence guide details the splits, limitations and publication scope.

## Repository map

Each track keeps its implementation beside the files it uses or produces.

- [A · Firmware inventory](tracks/a_inventory) contains the enrichment script, manifests and candidate CSV.
- [B · CVE prioritisation](tracks/b_prioritisation) contains the feature schema, evaluation functions, model metrics and space for plots and notebooks.
- [C · Static screening](tracks/c_screening) contains the ELF inspector and four YARA rule files.
- [Documentation and exports](docs), [shared tools](tools) and [tests](tests) support all three tracks.

The live website, deployment configuration, checksums and website verifier remain at the root to preserve existing URLs and the Vercel build.

## Reproduce the checks

Use Python 3.11+ on Linux. Run `python3 -m unittest discover -s tests -v` and `python3 verify.py`. See the [setup guide](docs/SETUP_GUIDE.md), [architecture](docs/ARCHITECTURE.md) and [active code inventory](docs/exports/active_code_inventory.csv).

The [archived prototype](archive/PS06_Graphite) includes synthetic examples. Only the explicitly identified real-CVE metrics file supplies the Track B summary. Vercel publishes the ten website assets only.
