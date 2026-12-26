"""Run with python3 verify.py from the repository root."""
from pathlib import Path
import hashlib, json, shutil, subprocess
root = Path(__file__).resolve().parent
for line in (root / "SHA256SUMS").read_text().splitlines():
    expected, name = line.split()
    if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
        raise SystemExit("File mismatch: " + name)
data = json.loads((root / "data.js").read_text().split("=",1)[1].strip().rstrip(";"))
for release in data["summary"]:
    rows = [r for r in data["findings"] if r["firmware_release"] == release["firmware_release"]]
    assert len(rows) == release["candidate_rows"]
    assert sum(r["mandatory_review_updated"] for r in rows) == release["mandatory_review"]
if shutil.which("node"):
    for script in ("app.js", "data.js"):
        subprocess.run(["node","--check",str(root / script)],check=True)
if shutil.which("ffmpeg"):
    for theme in ("dark", "light"):
        subprocess.run(["ffmpeg","-v","error","-xerror","-i",str(root / (theme + ".mp4")),"-f","null","-"],check=True)
print("Website files and release totals verified.")
