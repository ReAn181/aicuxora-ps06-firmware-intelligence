"""Rebuild the recorded candidate export. Run only against trusted input records."""
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HASHES = {
    '22.03.5': 'f82ac12fbbad2434181de0694510ef138eb6dcf6bed48ca275710cdc892b0ce8',
    '23.05.3': '5b9039e90b637379cedb81d05ffec25672af4b69c062ea5734366ac250d4f75b',
}


def verify_sha256(path, release):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest() == HASHES[release]


def enrich(row):
    score = float(row['CVSS'])
    epss, pct = (float(row['dataset_b_epss_' + key]) for key in ('score', 'percentile'))
    if not (0 <= score <= 10 and 0 <= epss <= 1 and 0 <= pct <= 1):
        raise ValueError('Invalid CVSS or EPSS')
    return {key: row[key] for key in ('sample_id', 'firmware_release', 'component',
                                      'component_version', 'cve_id')} | dict(
        cvss_score=score, epss_score=epss, epss_percentile=pct,
        epss_snapshot_date='2026-12-22',
        review_tier='Mandatory' if score >= 7 else 'Standard',
        applicability_status='candidate_pending_verification')


def write_csv(rows, path):
    records = [enrich(row) for row in rows]
    with open(path, 'w', encoding='utf8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(records)


if __name__ == '__main__':
    data = json.loads((ROOT / 'data.js').read_text().split('=', 1)[1])
    write_csv(data['findings'], ROOT / 'tracks/a_inventory/data/processed/dataset_a_cve_epss.csv')
