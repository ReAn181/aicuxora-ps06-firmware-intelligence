"""
Step 05: SBOM generation (Syft).

Runs Syft against an extracted firmware root and writes sbom.json in
CycloneDX JSON format (an industry-standard SBOM schema Grype and most
other vuln scanners read natively -- this is what you hand to Member 2).

Also prints a coverage sanity-check: how many components Syft found
vs. how many your own components_<sample_id>.json found, so you
notice early if Syft is missing something your lightweight scan
caught (or vice versa) -- the two are meant to cross-check each
other, not just duplicate effort.
"""

import json
import os
import shutil
import subprocess


def check_syft_installed():
    if shutil.which("syft") is None:
        raise RuntimeError(
            "syft not found on PATH. Install it with:\n"
            "  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh "
            "| sh -s -- -b /usr/local/bin\n"
            "(see https://github.com/anchore/syft#installation for other options)"
        )


def generate_sbom(extracted_root: str, out_path: str, sample_id: str = "") -> dict:
    check_syft_installed()
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    cmd = ["syft", extracted_root, "-o", f"cyclonedx-json={out_path}"]
    env = dict(os.environ)
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"  # avoid a network call Colab/offline runs don't need
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"syft failed: {proc.stderr[-2000:]}")

    with open(out_path) as f:
        sbom = json.load(f)
    n_components = len(sbom.get("components", []))
    print(f"[{sample_id or extracted_root}] syft found {n_components} components -> {out_path}")
    return sbom


def coverage_check(sbom: dict, components_json_path: str):
    """Compares Syft's component count against your own components.json."""
    syft_names = {c.get("name", "").lower() for c in sbom.get("components", [])}
    if os.path.isfile(components_json_path):
        with open(components_json_path) as f:
            own = json.load(f)
        own_names = {c["name"].lower() for c in own}
        missing_from_syft = own_names - syft_names
        missing_from_own = syft_names - own_names
        print(f"  syft: {len(syft_names)} unique names | own scan: {len(own_names)} unique names")
        if missing_from_syft:
            print(f"  found by own scan, not syft: {sorted(missing_from_syft)}")
        if missing_from_own:
            print(f"  found by syft, not own scan: {sorted(missing_from_own)}")


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("usage: python sbom_generation.py <extracted_root> <out_sbom.json> [components.json] [sample_id]")
        sys.exit(1)
    extracted_root, out_path = sys.argv[1], sys.argv[2]
    components_path = sys.argv[3] if len(sys.argv) > 3 else None
    sample_id = sys.argv[4] if len(sys.argv) > 4 else ""

    sbom = generate_sbom(extracted_root, out_path, sample_id)
    if components_path:
        coverage_check(sbom, components_path)
