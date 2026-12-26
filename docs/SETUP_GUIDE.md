# Local review

From the repository root on Linux with Python 3.11 or newer, run the following. No pip packages are needed.

```sh
python3 tracks/a_inventory/dataset_a_enrich.py
python3 -m unittest discover -s tests -v
python3 tools/export_code_inventory.py
python3 verify.py
git status --short
```

Expect six passing tests and no tracked changes. Node and FFmpeg add optional script and video checks. The tests use fixtures and recorded data. They do not retrain models or authenticate raw firmware.

For a local website preview, copy only the public assets into a temporary directory.

```sh
site=$(mktemp -d)
cp index.html analysis.html evidence.html reports.html app.js data.js dark.jpg light.jpg dark.mp4 light.mp4 "$site/"
python3 -m http.server 8080 --bind 127.0.0.1 --directory "$site"
```

Open http://127.0.0.1:8080/ and check theme switching, release selection and filtered CSV export.

## Optional local checks

Use only authorised, offline regular files in a stable directory. Replace the example names with your own paths. Keep raw files out of Git.

```python
from tracks.a_inventory.dataset_a_enrich import verify_sha256
from tracks.c_screening.elf_yara_scanner import export_csv

if not verify_sha256("tracks/a_inventory/data/raw/release.bin", "22.03.5"):
    raise ValueError("Unexpected firmware digest")
with open("indicators.csv", "x", newline="") as output:
    export_csv(["tracks/a_inventory/data/raw/sample"], output)
```

The Python scanner uses regex directly. The four YARA files are standalone equivalents. Each Python inspection reads at most the first MiB and accepts up to 4,096 program headers. Symlinks and invalid tables raise errors. A file with no matches contributes no rows. Unread bytes and packed content remain unassessed.
