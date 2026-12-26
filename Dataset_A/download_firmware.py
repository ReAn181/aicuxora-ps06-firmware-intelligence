"""
Step 02: Firmware acquisition.

Downloads two OpenWrt firmware images for the SAME device and hardware
revision, at two different OpenWrt release versions, and records
everything needed to prove provenance: source URL, SHA-256, version,
and a stable sample_id. Writes sample_manifest.csv (the Dataset-A file
contract's first deliverable).

Why same device + same hardware revision: version comparison (step 06)
only means something if the only thing that changed between the two
samples is the firmware version. Different hardware would make every
"difference" in the SBOM ambiguous (is it a version change, or just a
different board?).

OpenWrt publishes a sha256sums file next to every release's images, so
this script verifies the download against the official checksum rather
than trusting whatever got downloaded.

Edit TARGET, SUBTARGET, DEVICE and VERSIONS below for your chosen device.
Find these three values for any device at https://openwrt.org/toh (table
of hardware) -- e.g. for a TP-Link Archer C2 v3, TARGET=ath79,
SUBTARGET=generic, DEVICE=tplink_archer-c2-v3.
"""

import csv
import hashlib
import os
import re
import sys
import urllib.request

TARGET = "ath79"
SUBTARGET = "generic"
DEVICE = "tplink_archer-c2-v3"
VERSIONS = ["22.03.5", "23.05.3"]  # two releases of the SAME device/hw revision
IMAGE_SUFFIX = "squashfs-sysupgrade.bin"  # sysupgrade images are smaller than
                                           # factory images and still carry
                                           # the full rootfs we need to extract

BASE_URL_TMPL = "https://downloads.openwrt.org/releases/{version}/targets/{target}/{subtarget}/"
OUT_DIR = "firmware_samples"


def _download(url: str, dest: str):
    print(f"  downloading {url}")
    urllib.request.urlretrieve(url, dest)


def _sha256_of_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _official_sha256(base_url: str, filename: str) -> str:
    """
    Fetches the release's sha256sums file and returns the checksum
    OpenWrt published for `filename`, so we verify against the source
    of truth rather than just recording whatever we happened to get.
    """
    sums_url = base_url + "sha256sums"
    with urllib.request.urlopen(sums_url) as resp:
        text = resp.read().decode("utf-8", "replace")
    for line in text.splitlines():
        m = re.match(r"([0-9a-f]{64})\s+\*?(.+)", line.strip())
        if m and m.group(2) == filename:
            return m.group(1)
    raise ValueError(f"{filename} not found in {sums_url}")


def fetch_samples(target=TARGET, subtarget=SUBTARGET, device=DEVICE,
                   versions=VERSIONS, out_dir=OUT_DIR) -> list:
    os.makedirs(out_dir, exist_ok=True)
    manifest_rows = []

    for i, version in enumerate(versions, start=1):
        base_url = BASE_URL_TMPL.format(version=version, target=target, subtarget=subtarget)
        filename = f"openwrt-{version}-{target}-{subtarget}-{device}-{IMAGE_SUFFIX}"
        dest = os.path.join(out_dir, filename)
        sample_id = f"{device}_v{i}"

        print(f"[{sample_id}] fetching version {version}")
        try:
            if not os.path.exists(dest):
                _download(base_url + filename, dest)
            expected_sha = _official_sha256(base_url, filename)
            actual_sha = _sha256_of_file(dest)
            hash_match = expected_sha == actual_sha
            status = "downloaded_verified" if hash_match else "downloaded_hash_mismatch"
            if not hash_match:
                print(f"  WARNING: SHA-256 mismatch for {filename} -- "
                      f"expected {expected_sha}, got {actual_sha}. Do not use this file.")
        except Exception as e:
            print(f"  FAILED: {e}")
            expected_sha = ""
            actual_sha = ""
            status = f"download_failed: {e}"

        manifest_rows.append({
            "sample_id": sample_id,
            "device": device,
            "hardware_revision": device.split("-")[-1] if "-" in device else "",
            "target": target,
            "subtarget": subtarget,
            "version": version,
            "filename": filename,
            "source_url": base_url + filename,
            "sha256_expected": expected_sha,
            "sha256_actual": actual_sha,
            "status": status,
            "local_path": dest,
            "license_note": "OpenWrt is GPL-licensed; images are freely redistributable "
                             "for analysis. Cite https://openwrt.org and the target device page.",
        })

    manifest_path = "sample_manifest.csv"
    with open(manifest_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(manifest_rows[0].keys()))
        writer.writeheader()
        writer.writerows(manifest_rows)
    print(f"\nWrote {manifest_path} with {len(manifest_rows)} samples.")
    return manifest_rows


if __name__ == "__main__":
    fetch_samples()
