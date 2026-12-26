"""
Step 06: Firmware version comparison.

Diffs the components found in two firmware samples (same device, two
versions) and writes comparison.json: added / removed / version-changed
/ persistent, keyed by a STABLE identifier (name + ecosystem) rather
than file path, since paths can shift between builds even when the
underlying package hasn't changed.

Reads straight from the CycloneDX SBOMs Syft produced in step 05 (the
primary source), not from the lightweight components_<id>.json files,
since Syft's version strings are the ones Member 2/Grype will also be
matching CVEs against -- comparing on the same source Member 2 uses
keeps "added/removed/changed" consistent with their vulnerability
matching.
"""

import json
import sys


def _load_sbom_components(sbom_path: str) -> dict:
    """Returns {(name, ecosystem_or_type): version}."""
    with open(sbom_path) as f:
        sbom = json.load(f)
    out = {}
    for c in sbom.get("components", []):
        name = c.get("name", "")
        # CycloneDX doesn't have a bare "ecosystem" field; purl's scheme
        # segment (e.g. pkg:opkg/..., pkg:generic/...) is the closest
        # stable proxy for it.
        purl = c.get("purl", "")
        ecosystem = purl.split(":")[1].split("/")[0] if purl.startswith("pkg:") else c.get("type", "unknown")
        key = (name, ecosystem)
        out[key] = c.get("version", "unknown")
    return out


def compare(sbom_a_path: str, sbom_b_path: str, sample_id_a: str, sample_id_b: str) -> dict:
    comps_a = _load_sbom_components(sbom_a_path)
    comps_b = _load_sbom_components(sbom_b_path)

    keys_a, keys_b = set(comps_a), set(comps_b)
    added = sorted(keys_b - keys_a)
    removed = sorted(keys_a - keys_b)
    shared = keys_a & keys_b
    changed = sorted(k for k in shared if comps_a[k] != comps_b[k])
    unchanged = sorted(k for k in shared if comps_a[k] == comps_b[k])

    result = {
        "sample_id_a": sample_id_a,
        "sample_id_b": sample_id_b,
        "added": [{"name": n, "ecosystem": e, "version": comps_b[(n, e)]} for n, e in added],
        "removed": [{"name": n, "ecosystem": e, "version": comps_a[(n, e)]} for n, e in removed],
        "changed": [
            {"name": n, "ecosystem": e, "version_a": comps_a[(n, e)], "version_b": comps_b[(n, e)]}
            for n, e in changed
        ],
        "unchanged": [{"name": n, "ecosystem": e, "version": comps_a[(n, e)]} for n, e in unchanged],
        "summary": {
            "n_added": len(added), "n_removed": len(removed),
            "n_changed": len(changed), "n_unchanged": len(unchanged),
        },
    }
    return result


if __name__ == "__main__":
    if len(sys.argv) < 5:
        print("usage: python comparison.py <sbom_a.json> <sbom_b.json> <sample_id_a> <sample_id_b> [out.json]")
        sys.exit(1)
    result = compare(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])
    out = sys.argv[5] if len(sys.argv) > 5 else "comparison.json"
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    s = result["summary"]
    print(f"added={s['n_added']} removed={s['n_removed']} changed={s['n_changed']} "
          f"unchanged={s['n_unchanged']} -> {out}")
