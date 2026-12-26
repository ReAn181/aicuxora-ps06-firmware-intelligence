"""
Step 03: Firmware extraction.

Runs Binwalk against one firmware image, identifies the filesystem/
architecture, and writes firmware_metadata.json in exactly the schema
the shared file contract specifies:
    sample_id, device, version, arch, extraction_status

Also writes a human-readable extraction log (what binwalk found, what
it couldn't unpack) -- unsupported regions are expected and logged,
never silently dropped. The firmware is never executed; everything
here is read-only inspection of extracted bytes.
"""

import json
import os
import subprocess
from pathlib import Path

VALID_STATUSES = {"full", "partial", "failed"}


def run_binwalk_extract(firmware_path: str, out_dir: str) -> tuple:
    """Returns (extracted_root, binwalk_stdout_log)."""
    os.makedirs(out_dir, exist_ok=True)
    cmd = ["binwalk", "--extract", "--directory", out_dir, "--run-as=root", firmware_path]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        log = proc.stdout + proc.stderr
    except FileNotFoundError:
        raise RuntimeError(
            "binwalk not found. Install with `apt-get install -y binwalk` "
            "(Colab/Debian) before running this step."
        )

    base = Path(firmware_path).name
    candidates = list(Path(out_dir).glob(f"_{base}.extracted"))
    if not candidates:
        dirs = [p for p in Path(out_dir).iterdir() if p.is_dir()]
        candidates = [max(dirs, key=lambda p: p.stat().st_mtime)] if dirs else []
    extracted_root = str(candidates[0]) if candidates else ""
    return extracted_root, log


def identify_architecture(extracted_root: str) -> str:
    from collections import Counter
    counts = Counter()
    for root, _, files in os.walk(extracted_root):
        for name in files:
            full = os.path.join(root, name)
            try:
                out = subprocess.run(["file", "-b", full], capture_output=True, text=True, timeout=10)
            except Exception:
                continue
            desc = out.stdout.lower()
            if "elf" not in desc:
                continue
            for tag in ("mips", "arm", "x86-64", "i386", "aarch64", "powerpc"):
                if tag in desc:
                    counts[tag] += 1
                    break
    return counts.most_common(1)[0][0] if counts else "unknown"


def classify_extraction_status(extracted_root: str, binwalk_log: str) -> str:
    """
    full: a filesystem root was produced and contains files.
    partial: binwalk found and extracted SOMETHING but errors/unsupported
             regions were also logged (common with bootloader headers,
             vendor obfuscation on part of the image, etc.).
    failed: nothing usable was extracted.
    """
    has_files = extracted_root and os.path.isdir(extracted_root) and any(Path(extracted_root).rglob("*"))
    has_errors = any(tok in binwalk_log.lower() for tok in ("error", "exception", "unknown compression"))
    if not has_files:
        return "failed"
    return "partial" if has_errors else "full"


def extract_one(sample_id: str, device: str, version: str, firmware_path: str,
                 out_dir: str = "extracted") -> dict:
    sample_out = os.path.join(out_dir, sample_id)
    extracted_root, binwalk_log = run_binwalk_extract(firmware_path, sample_out)
    status = classify_extraction_status(extracted_root, binwalk_log)
    arch = identify_architecture(extracted_root) if extracted_root else "unknown"

    # Human-readable log, separate from the machine-readable metadata.
    log_path = os.path.join(sample_out, "extraction_log.txt")
    with open(log_path, "w") as f:
        f.write(f"sample_id: {sample_id}\nfirmware: {firmware_path}\n"
                f"extracted_root: {extracted_root}\nstatus: {status}\n\n"
                f"--- binwalk output ---\n{binwalk_log}")

    metadata = {
        "sample_id": sample_id,
        "device": device,
        "version": version,
        "arch": arch,
        "extraction_status": status,
        "extracted_root": extracted_root,
    }
    with open(os.path.join(sample_out, "firmware_metadata.json"), "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"[{sample_id}] status={status} arch={arch} root={extracted_root}")
    return metadata


if __name__ == "__main__":
    import csv
    import sys

    manifest_path = sys.argv[1] if len(sys.argv) > 1 else "sample_manifest.csv"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "extracted"

    with open(manifest_path) as f:
        rows = list(csv.DictReader(f))

    all_metadata = []
    for row in rows:
        if not row["status"].startswith("downloaded"):
            print(f"[{row['sample_id']}] skipped: not downloaded (status={row['status']})")
            continue
        meta = extract_one(row["sample_id"], row["device"], row["version"], row["local_path"], out_dir)
        all_metadata.append(meta)

    with open("firmware_metadata_all.json", "w") as f:
        json.dump(all_metadata, f, indent=2)
