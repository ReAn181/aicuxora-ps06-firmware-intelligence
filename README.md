# FIRM-TRACE · AICUXORA 2027

**Cybersecurity Round 1 · PS-06** | Firmware evidence and review prioritisation

The Vercel site displays recorded assessments of two OpenWrt releases for the TP-Link Archer C2 v3. Start with Overview, compare releases in Analysis, then filter Evidence by review tier and export the matching candidates. Reports provides a printable view. The browser never uploads or executes firmware.

| Track | Evidence | Interpretation |
| --- | --- | --- |
| A · Inventory | [14 BusyBox candidates](data/processed/dataset_a_cve_epss.csv) across 22.03.5 and 23.05.3, ten distinct CVEs | CVSS ≥ 7 triggers mandatory review. Applicability remains pending for every row. |
| B · Prioritisation | [Recorded experiment](models/metrics/metrics_summary.json) on 7,704 test CVEs | XGBoost selected by validation average precision. Test ROC-AUC 0.8361, AP 0.1916, precision 19.92%, recall 37.06%, F1 0.2592, accuracy 92.13%. |
| C · Screening | [ELF checks](src/pipelines/elf_yara_scanner.py) and [seven indicator categories](yara_rules) | Static flags are review indicators. They cannot establish malicious intent or confirm a backdoor. |

The model missed 180 of 286 positives. Its target is a high EPSS percentile, so the classifier cannot establish exploitation or justify dropping a candidate. TempFirm v1.0 is excluded due to label shortcuts that could inflate evaluation results.

## Reproduce the checks

Use Python 3.11+ on Linux. Run `python3 -m unittest discover -s tests -v` and `python3 verify.py`. See the [setup guide](docs/SETUP_GUIDE.md), [architecture](docs/ARCHITECTURE.md) and [active code inventory](dashboard_artifacts/exports/active_code_inventory.csv).

The [archived prototype](dashboard_artifacts/legacy_graphite/PS06_Graphite) includes synthetic examples. Only the explicitly identified real-CVE metrics file supplies the Track B summary. Vercel publishes the ten website assets only.
