# Firmware security pipeline (AICUXORA PS-06)

Acquisition -> extraction -> component ID -> SBOM (Syft) -> version
comparison -> CVE matching (Grype + CISA KEV + EPSS).

## Files -> what they do -> what they produce

| File | Step | Produces |
|---|---|---|
| `setup_environment.py` | env setup | `tool_version_log.txt` |
| `download_firmware.py` | firmware acquisition | `sample_manifest.csv`, two firmware files |
| `extraction.py` | extraction (Binwalk) | `firmware_metadata.json` per sample, extraction log |
| `component_identification.py` | component ID | `components_<id>.json`, `file_inventory_<id>.json` |
| `sbom_generation.py` | SBOM generation (Syft) | `sbom_<id>.json` (CycloneDX) |
| `comparison.py` | version comparison | `comparison.json` |
| `test_reproducibility.py` | reproducibility test | `test_log.txt` |
| `vulnerability_matching.py` | CVE matching (Grype + CISA KEV + EPSS) | `vulnerabilities_<id>.json` |
| `run_dataset_a.py` | orchestrator for everything up to comparison | all of the above except CVE matching |

Run the Colab notebook (`FIRM_TRACE_Dataset_A_Colab.ipynb`) to go through all
of this end to end, with results saved into Google Drive.

## Tested, not just written

Every module here was run against a real extracted firmware filesystem
(a real statically-linked BusyBox ELF plus a real OpenWrt-style `opkg`
package database) before being handed to you:

- `extraction.py` correctly classified both samples as `full` extraction
  with the right architecture.
- `component_identification.py` correctly parsed the opkg status file
  AND cross-checked it against binary version-banner scanning — it
  initially had a path bug (binwalk nests the real filesystem root one
  level down, e.g. `<root>/squashfs-root/...`) which was caught and
  fixed by this testing, not left for you to discover.
- `sbom_generation.py` (Syft) correctly found 0 components on a sample
  with no package database, and all 3 real packages on the one with
  one — with the coverage cross-check correctly flagging the gap.
- `comparison.py` correctly diffed the two samples' SBOMs.
- `test_reproducibility.py`: all 8 checks pass on real runs (file hash
  unchanged by extraction, metadata schema correct, SBOM identical
  across two independent runs).
- `vulnerability_matching.py`: parsing/schema logic tested against a
  synthetic Grype result (correct CVSS extraction, match-type ->
  confidence mapping); the **live CISA KEV fetch was tested for real**
  — pulled the current catalog (1,861 entries) and correctly flagged
  CVE-2021-44228 (Log4Shell).

## What's not tested here (will work in Colab)

- **Firmware download** (`download_firmware.py`): this sandbox's
  network can't reach `downloads.openwrt.org`; Colab's can. Run it
  once before committing to a device for your demo — confirm the
  SHA-256 check passes and that the chosen device actually shows a
  meaningful component diff between versions.
- **Grype's CVE matching itself**: `grype.anchore.io` (its vulnerability
  database host) isn't reachable from this sandbox either. First run
  in Colab downloads several hundred MB — budget a few minutes.
- **EPSS API** (`api.first.org`): same situation, untested here but
  follows FIRST's documented request format.

## Honest limitations

- `component_identification.py`'s version-banner regex list is short
  (BusyBox, OpenSSL, Dropbear, dnsmasq, uClibc) — it's a lightweight
  cross-check of Syft, not meant to replace it.
- Architecture detection in `extraction.py` is a `file`-based heuristic,
  good enough to log, not a substitute for Binwalk's own signature
  output if you need to cite it more precisely.
- `comparison.py` keys components by `(name, purl-ecosystem)`. If Syft
  tags the same real package under a different ecosystem across the
  two versions, it'll show as "removed" + "added" rather than
  "changed" — worth a manual glance at the diff.
- Grype's match confidence (`exact-indirect-match` vs `cpe-match`) is
  mapped to high/medium — CPE-based matches are heuristic and deserve
  more scrutiny before citing a CVE as confirmed.
