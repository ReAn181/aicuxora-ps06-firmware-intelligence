# FIRM-TRACE · AICUXORA 2027

**Cybersecurity Round 1 · PS-06** | Firmware evidence and review prioritisation

The Vercel site displays recorded assessments of two OpenWrt releases for the TP-Link Archer C2 v3. Start with Overview, compare releases in Analysis, then filter Evidence by review tier and export the matching candidates. Reports provides a printable view. The browser never uploads or executes firmware.

| Track | Evidence | Interpretation |
| --- | --- | --- |
| A · Inventory | [14 BusyBox candidates](data/processed/dataset_a_cve_epss.csv) across 22.03.5 and 23.05.3, ten distinct CVEs | CVSS ≥ 7 triggers mandatory review. Applicability remains pending for every row. |
| B · Prioritisation | [Selected Model B source](https://drive.google.com/drive/folders/1xw9IMsVWuKkCSG_bO98Xiqt1UoNmFsfy) · 50,921 held-out CVEs | XGBoost KEV classification: recall 84.57%, precision 29.83%, F1 0.4411, AP 0.6454, ROC-AUC 0.9966, accuracy 99.21%. |
| C · Screening | [ELF checks](src/pipelines/elf_yara_scanner.py) and [seven indicator categories](yara_rules) | Static flags are review indicators. They cannot establish malicious intent or confirm a backdoor. |

The selected model missed 29 of 188 KEV positives. KEV membership is not future exploitation probability. Nine of ten firmware CVEs occurred in training; device-level independent validation and new per-CVE inference are not established. TempFirm is excluded.

## Reproduce the checks

Use Python 3.11+ on Linux. Run `python3 -m unittest discover -s tests -v` and `python3 verify.py`. See the [setup guide](docs/SETUP_GUIDE.md), [architecture](docs/ARCHITECTURE.md) and [active code inventory](dashboard_artifacts/exports/active_code_inventory.csv).

The selected Model B source above supplies the active dashboard metrics; older repository artifacts are superseded and must not be used for active inference. Vercel publishes the ten website assets only.

## Submission source folders

- [Compiled Model B and experiments](https://drive.google.com/drive/folders/12Oc9V5-fWLIUqnW1ZTTaKxJTWxM-efp4)
- [Backdoor notebook and outputs](https://drive.google.com/drive/folders/1b1ohBkxhqYUO6V-Tov4hzP3gJHoBOp6w)
- [Dataset A firmware pipeline](https://drive.google.com/drive/folders/1TtEfCL395oH2cpRTi3cX-NV5hHjvk0b-)
- [Original inputs and intermediate data](https://drive.google.com/drive/folders/1wWq7lArGf__zzXGv-MyPa7Aap-A3I9br)

These are source references, not a claim that all files have been copied into this repository.

## Submission links

- [Public dashboard](https://aicuxora-ps06-firmware-intelligence.vercel.app)
- Technical report: **ADD PUBLIC REPORT URL**
- Presentation: **ADD PUBLIC PPT URL**

## Repository layout

- [Dataset A](Dataset_A/): firmware pipeline and recorded outputs.
- [Selected Model B](Dataset_B/): XGBoost and preprocessing artifacts.
- [Backdoor analysis](Backdoor_Analysis/): notebook and recorded outputs.
- [Historical experiments](Experiments/): separate targets and cohorts; not active models.
- [Validation](Validation/): recorded checks and limitations.

Raw extracted filesystem trees and redundant experiment weights are omitted; original archives remain the source of those artifacts. Private source index omitted. No retraining performed.
