"""
Step 04: Component identification.

Walks an extracted firmware root and produces two files per the shared
contract:
  - file_inventory.json: every file found, with path, size, type (elf/
    text/other), so Member 2's static analysis (YARA) has a full list
    to scan without re-walking the filesystem itself.
  - components.json: name/version/ecosystem/path for anything that
    looks like an installed package, normalized so Member 2 can match
    the same component across two firmware samples. Unknown versions
    are kept as "unknown" rather than dropped, since Member 2 may still
    be able to fingerprint them some other way (e.g. a file hash match
    against a known CVE-affected binary).

Package discovery here is intentionally simple (OpenWrt's opkg status
file + a few version-banner regexes for common embedded components) --
Syft (sbom_generation.py, step 05) does a much more thorough job and is
the primary source Member 2 should trust; this file is a lightweight,
fast, dependency-free cross-check of Syft's coverage.
"""

import json
import os
import re
from pathlib import Path

OPKG_STATUS_PATHS = ("usr/lib/opkg/status", "lib/opkg/status")

# name -> (ecosystem, regex capturing version)
VERSION_BANNER_PATTERNS = {
    "busybox": ("embedded-binary", re.compile(rb"BusyBox v([\d.]+)")),
    "openssl": ("embedded-binary", re.compile(rb"OpenSSL ([\d.]+[a-z]?)")),
    "dropbear": ("embedded-binary", re.compile(rb"dropbear_([\d.]+)")),
    "dnsmasq": ("embedded-binary", re.compile(rb"dnsmasq-([\d.]+)")),
    "uclibc": ("embedded-binary", re.compile(rb"uClibc ([\d.]+)")),
}


def _parse_opkg_status(path: str) -> list:
    """Parses a Debian-control-file-style opkg status DB into package dicts."""
    packages = []
    current = {}
    with open(path, "r", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                if current.get("Package"):
                    packages.append(current)
                current = {}
                continue
            if ":" in line:
                key, _, val = line.partition(":")
                current[key.strip()] = val.strip()
        if current.get("Package"):
            packages.append(current)

    return [{
        "name": p["Package"],
        "version": p.get("Version", "unknown"),
        "ecosystem": "opkg",
        "path": "usr/lib/opkg/status",
    } for p in packages]


def _scan_version_banners(extracted_root: str) -> list:
    found = []
    seen = set()
    for path in Path(extracted_root).rglob("*"):
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except Exception:
            continue
        for name, (ecosystem, pattern) in VERSION_BANNER_PATTERNS.items():
            m = pattern.search(data)
            if not m:
                continue
            version = m.group(1).decode("utf-8", "replace")
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            found.append({
                "name": name,
                "version": version,
                "ecosystem": ecosystem,
                "path": str(path.relative_to(extracted_root)),
            })
    return found


def build_file_inventory(extracted_root: str) -> list:
    inventory = []
    for path in Path(extracted_root).rglob("*"):
        if not path.is_file():
            continue
        rel = str(path.relative_to(extracted_root))
        try:
            size = path.stat().st_size
            with open(path, "rb") as f:
                magic = f.read(4)
        except Exception:
            continue
        file_type = "elf" if magic == b"\x7fELF" else (
            "text" if os.path.splitext(rel)[1] in (".sh", ".conf", ".cfg", ".xml", ".json", "") else "other"
        )
        inventory.append({"path": rel, "size_bytes": size, "type": file_type})
    return inventory


def _find_opkg_status(extracted_root: str) -> str:
    """
    Binwalk extraction nests the real root one level down (e.g.
    <root>/squashfs-root/...), so search for the status file anywhere
    under extracted_root rather than assuming a fixed top-level path.
    """
    for suffix in OPKG_STATUS_PATHS:
        for candidate in Path(extracted_root).rglob(os.path.basename(suffix)):
            if str(candidate).replace("\\", "/").endswith(suffix):
                return str(candidate)
    return ""


def identify_components(extracted_root: str) -> list:
    components = []
    status_file = _find_opkg_status(extracted_root)
    if status_file:
        components.extend(_parse_opkg_status(status_file))
    components.extend(_scan_version_banners(extracted_root))
    return components


def run(sample_id: str, extracted_root: str, out_dir: str = ".") -> dict:
    os.makedirs(out_dir, exist_ok=True)
    inventory = build_file_inventory(extracted_root)
    components = identify_components(extracted_root)

    with open(os.path.join(out_dir, f"file_inventory_{sample_id}.json"), "w") as f:
        json.dump(inventory, f, indent=2)
    with open(os.path.join(out_dir, f"components_{sample_id}.json"), "w") as f:
        json.dump(components, f, indent=2)

    print(f"[{sample_id}] {len(inventory)} files, {len(components)} components identified")
    return {"sample_id": sample_id, "n_files": len(inventory), "n_components": len(components)}


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("usage: python component_identification.py <sample_id> <extracted_root> [out_dir]")
        sys.exit(1)
    out_dir = sys.argv[3] if len(sys.argv) > 3 else "."
    run(sys.argv[1], sys.argv[2], out_dir)
