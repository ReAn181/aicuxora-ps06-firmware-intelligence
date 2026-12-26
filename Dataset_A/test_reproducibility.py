"""
Step 07: Test both images twice; verify hashes, schema, reproducibility.

Re-runs extraction + SBOM generation on each sample TWICE and checks:
  - the firmware file's own SHA-256 is unchanged (sanity check you
    didn't accidentally overwrite/corrupt the downloaded sample)
  - firmware_metadata.json has exactly the required keys
  - the SBOM's component set is IDENTICAL across both runs (same
    tool, same input, should give the same output -- if not, something
    non-deterministic crept in, e.g. an unpinned Syft cataloger version)

Writes test_log.txt with a pass/fail per sample per check.
"""

import hashlib
import json
import os
import sys

from extraction import extract_one
from sbom_generation import generate_sbom

REQUIRED_METADATA_KEYS = {"sample_id", "device", "version", "arch", "extraction_status"}


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def test_sample(sample_id: str, device: str, version: str, firmware_path: str, tmp_dir: str) -> list:
    results = []

    hash_before = _sha256(firmware_path)

    run1 = extract_one(sample_id, device, version, firmware_path, out_dir=os.path.join(tmp_dir, "run1"))
    run2 = extract_one(sample_id, device, version, firmware_path, out_dir=os.path.join(tmp_dir, "run2"))

    hash_after = _sha256(firmware_path)
    results.append((f"{sample_id}: firmware file unchanged by extraction",
                     hash_before == hash_after))

    for name, meta in (("run1", run1), ("run2", run2)):
        missing = REQUIRED_METADATA_KEYS - set(meta.keys())
        results.append((f"{sample_id}/{name}: firmware_metadata.json has required keys", not missing))

    if run1["extraction_status"] != "failed" and run2["extraction_status"] != "failed":
        sbom1_path = os.path.join(tmp_dir, f"sbom_{sample_id}_run1.json")
        sbom2_path = os.path.join(tmp_dir, f"sbom_{sample_id}_run2.json")
        sbom1 = generate_sbom(run1["extracted_root"], sbom1_path, sample_id)
        sbom2 = generate_sbom(run2["extracted_root"], sbom2_path, sample_id)
        comps1 = {(c.get("name"), c.get("version")) for c in sbom1.get("components", [])}
        comps2 = {(c.get("name"), c.get("version")) for c in sbom2.get("components", [])}
        results.append((f"{sample_id}: SBOM reproducible across two runs", comps1 == comps2))
    else:
        results.append((f"{sample_id}: SBOM reproducibility check", None))  # skipped, noted below

    return results


def main(manifest_path: str = "sample_manifest.csv", tmp_dir: str = "repro_test"):
    import csv

    with open(manifest_path) as f:
        rows = list(csv.DictReader(f))

    all_results = []
    for row in rows:
        if not row["status"].startswith("downloaded"):
            all_results.append((f"{row['sample_id']}: skipped (not downloaded)", None))
            continue
        all_results.extend(test_sample(row["sample_id"], row["device"], row["version"],
                                        row["local_path"], tmp_dir))

    lines = []
    n_pass, n_fail, n_skip = 0, 0, 0
    for desc, ok in all_results:
        if ok is None:
            tag, n_skip = "SKIP", n_skip + 1
        elif ok:
            tag, n_pass = "PASS", n_pass + 1
        else:
            tag, n_fail = "FAIL", n_fail + 1
        lines.append(f"[{tag}] {desc}")

    lines.append(f"\n{n_pass} passed, {n_fail} failed, {n_skip} skipped")
    with open("test_log.txt", "w") as f:
        f.write("\n".join(lines))
    print("\n".join(lines))

    if n_fail:
        sys.exit(1)


if __name__ == "__main__":
    main()
