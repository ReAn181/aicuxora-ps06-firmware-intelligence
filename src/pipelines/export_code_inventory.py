"""Deterministic inventory of active source files and configuration."""
import csv
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'dashboard_artifacts/exports/active_code_inventory.csv'


def export():
    files = list(ROOT.glob('*'))
    for folder in ('src', 'tests', 'yara_rules', 'notebooks'):
        files.extend((ROOT / folder).rglob('*'))
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open('w', encoding='utf8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['relative_path', 'extension', 'size', 'sha256'])
        for path in sorted(files):
            if path.is_symlink() or not path.is_file():
                continue
            if path.suffix not in {'.html', '.js', '.py', '.yar', '.ipynb', '.css'} and (
                    path.name not in {'vercel.json', 'requirements.txt'}):
                continue
            data = path.read_bytes()
            writer.writerow([path.relative_to(ROOT).as_posix(), path.suffix,
                             len(data), hashlib.sha256(data).hexdigest()])


if __name__ == '__main__':
    export()
