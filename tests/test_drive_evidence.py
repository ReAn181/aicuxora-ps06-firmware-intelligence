"""Offline verification of recorded evidence. No firmware or model is executed."""
import csv
import gzip
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
A = ROOT / 'tracks/a_inventory/evidence/firmware-pipeline'
B = ROOT / 'tracks/b_prioritisation/evidence/dataset_b'


def rows(path):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        return list(csv.DictReader(stream))


class EvidenceTests(unittest.TestCase):
    def test_catalogue(self):
        manifest = rows(ROOT / 'docs/exports/drive_evidence.csv')
        self.assertEqual(len({r['source_path'] for r in manifest}), 81)
        for record in manifest:
            if record['publication'] == 'reference only':
                self.assertFalse(record['repository_path'])
                continue
            data = (ROOT / record['repository_path']).read_bytes()
            if record['publication'] == 'lossless gzip':
                data = gzip.decompress(data)
            if record['publication'] in ('original', 'lossless gzip'):
                self.assertEqual(hashlib.sha256(data).hexdigest(), record['original_sha256'])

    def test_sbom_components(self):
        for release in rows(A / 'sample_manifest.csv'):
            self.assertEqual(release['sha256_actual'], release['sha256_expected'])
            stem = 'sbom_' + release['sample_id']
            original = json.loads((A / 'output' / (stem + '.json')).read_bytes())
            for suffix in ('_run1', '_run2'):
                copy = json.loads((A / 'repro_test' / (stem + suffix + '.json')).read_bytes())
                self.assertTrue(original['components'] == copy['components'], stem + suffix)

    def test_kev_splits(self):
        sets = []
        for name, count, positive in [('train', 203681, 753), ('test', 50921, 188)]:
            with gzip.open(B / 'processed/splits' / (name + '_ids.csv.gz'), 'rt') as f:
                records = list(csv.DictReader(f))
            ids = {r['cve_id'] for r in records}
            self.assertEqual(len(records), count)
            self.assertEqual(len(ids), count)
            self.assertEqual(sum(int(r['target']) for r in records), positive)
            sets.append(ids)
        self.assertTrue(sets[0].isdisjoint(sets[1]))

    def test_kev_metrics(self):
        for r in rows(B / 'outputs/reports/model_evaluation.csv'):
            tn, fp, fn, tp = (int(r[k]) for k in ('tn', 'fp', 'fn', 'tp'))
            self.assertAlmostEqual(float(r['precision']), tp / (tp + fp))
            self.assertAlmostEqual(float(r['recall']), tp / (tp + fn))
            self.assertAlmostEqual(float(r['f1']), 2 * tp / (2 * tp + fp + fn))
            self.assertAlmostEqual(float(r['accuracy']), (tp + tn) / (tp + tn + fp + fn))
