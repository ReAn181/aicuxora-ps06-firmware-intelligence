"""
Orchestrator: runs steps 02-06 end-to-end for two firmware samples.

    python run_dataset_a.py

Produces, per the shared file contract:
  sample_manifest.csv
  extracted/<sample_id>/firmware_metadata.json
  file_inventory_<sample_id>.json
  components_<sample_id>.json
  sbom_<sample_id>.json
  comparison.json   (between sample 1 and sample 2)

Edit download_firmware.py's TARGET/SUBTARGET/DEVICE/VERSIONS constants
for your chosen device before running this.
"""

import csv
import json
import os

from download_firmware import fetch_samples
from extraction import extract_one
from component_identification import run as run_component_id
from sbom_generation import generate_sbom, coverage_check
from comparison import compare


def main(out_dir: str = "output"):
    os.makedirs(out_dir, exist_ok=True)

    print("=== Step 02: firmware acquisition ===")
    manifest_rows = fetch_samples(out_dir=os.path.join(out_dir, "firmware_samples"))

    sample_results = []
    for row in manifest_rows:
        sample_id = row["sample_id"]
        if not row["status"].startswith("downloaded"):
            print(f"[{sample_id}] SKIPPED (not downloaded: {row['status']})")
            continue

        print(f"\n=== Step 03: extraction ({sample_id}) ===")
        meta = extract_one(sample_id, row["device"], row["version"], row["local_path"],
                            out_dir=os.path.join(out_dir, "extracted"))
        if meta["extraction_status"] == "failed":
            print(f"[{sample_id}] extraction failed, skipping remaining steps for this sample")
            continue

        print(f"=== Step 04: component identification ({sample_id}) ===")
        run_component_id(sample_id, meta["extracted_root"], out_dir=out_dir)

        print(f"=== Step 05: SBOM generation ({sample_id}) ===")
        sbom_path = os.path.join(out_dir, f"sbom_{sample_id}.json")
        components_path = os.path.join(out_dir, f"components_{sample_id}.json")
        sbom = generate_sbom(meta["extracted_root"], sbom_path, sample_id)
        coverage_check(sbom, components_path)

        sample_results.append({"sample_id": sample_id, "sbom_path": sbom_path, **meta})

    if len(sample_results) >= 2:
        print(f"\n=== Step 06: version comparison "
              f"({sample_results[0]['sample_id']} vs {sample_results[1]['sample_id']}) ===")
        result = compare(
            sample_results[0]["sbom_path"], sample_results[1]["sbom_path"],
            sample_results[0]["sample_id"], sample_results[1]["sample_id"],
        )
        with open(os.path.join(out_dir, "comparison.json"), "w") as f:
            json.dump(result, f, indent=2)
        s = result["summary"]
        print(f"added={s['n_added']} removed={s['n_removed']} "
              f"changed={s['n_changed']} unchanged={s['n_unchanged']}")
    else:
        print("\nStep 06 skipped: need 2 successfully-extracted samples to compare, "
              f"got {len(sample_results)}.")

    print(f"\nAll Dataset-A deliverables are under {out_dir}/ and sample_manifest.csv "
          "-- hand sbom_*.json and components_*.json to Member 2.")


if __name__ == "__main__":
    main()
