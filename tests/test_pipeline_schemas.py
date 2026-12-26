import csv
import json
import struct
import tempfile
import unittest
from pathlib import Path

from src.pipelines import dataset_a_enrich as a, dataset_b_features as b
from src.pipelines import elf_yara_scanner as c, train_evaluate as model

ROOT = a.ROOT


class PipelineTests(unittest.TestCase):
    def test_enrichment(self):
        rows = json.loads((ROOT / 'data.js').read_text().split('=', 1)[1].strip().rstrip(';'))['findings']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rows.csv'
            a.write_csv(rows, path)
            self.assertEqual(path.read_bytes(), (ROOT / 'data/processed/dataset_a_cve_epss.csv').read_bytes())
            self.assertFalse(a.verify_sha256(path, '22.03.5'))
            records = list(csv.DictReader(path.read_text().splitlines()))
        self.assertEqual((len(records), len({r['cve_id'] for r in records})), (14, 10))
        self.assertEqual(sum(r['review_tier'] == 'Mandatory' for r in records), 4)
        self.assertEqual(a.enrich(rows[0] | {'CVSS': 7})['review_tier'], 'Mandatory')

    def test_schema(self):
        self.assertEqual(len(b.GROUPS), 3)
        b.assert_no_leakage(['age_days', 'cwe', 'AV'])
        for name in 'cve_id epss_score epss_percentile kev_status label target'.split():
            with self.assertRaises(ValueError):
                b.assert_no_leakage([name])

    def test_xgboost(self):
        with (ROOT / 'Dataset_B/04_results/outputs/reports/model_evaluation.csv').open() as f:
            summary = next(r for r in csv.DictReader(f) if r['model'] == 'xgboost')
        m = model.compute_binary_metrics([0]*50733 + [1]*188, [0]*50359 + [1]*374 + [0]*29 + [1]*159)
        self.assertEqual(m['confusion_matrix'], [[50359, 374], [29, 159]])
        for key in ('precision', 'recall', 'accuracy'):
            self.assertAlmostEqual(m[key], float(summary[key]))
        self.assertAlmostEqual(m['F1'], float(summary['f1']))
        self.assertEqual(model.recall_at_k([1, 0], [.8, .2], 1), 1)
        self.assertEqual(model.threshold_sweep([1], [.5], [.5])[0]['recall'], 1)

    def test_elf(self):
        data = bytearray(84)
        data[:6] = b'\x7fELF\x01\x01'
        struct.pack_into('<HHIIIIIHHH', data, 16, 2, 8, 1, 0, 52, 0, 0, 52, 32, 1)
        struct.pack_into('<I', data, 52, 1)
        struct.pack_into('<I', data, 76, 7)
        self.assertEqual(c.inspect_elf(data), ['ELF02', 'ELF04'])
        wide = bytearray(120)
        wide[:6] = b'\x7fELF\x02\x02'
        struct.pack_into('>HHIQQQIHHH', wide, 16, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1)
        struct.pack_into('>II', wide, 64, 0x6474e551, 1)
        self.assertEqual(c.inspect_elf(wide), ['ELF01', 'ELF03'])
        with self.assertRaises(ValueError):
            c.inspect_elf(wide[:-1])

    def test_patterns(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'sample'
            p.write_bytes(b'password=test telnetd rc.local wget https://example.invalid base64 -d chmod 777')
            self.assertEqual(len(c.scan_file(p)), 7)
            link = p.with_name('alias')
            link.symlink_to(p)
            with self.assertRaises((OSError, ValueError)):
                c.scan_file(link)
            self.assertFalse(c.scan_patterns(b' ' * c.LIMIT + b'telnetd'))

    def test_rules(self):
        for name in ('creds_and_keys', 'debug_and_persistence', 'network_and_obfuscation',
                     'privilege_anomalies'):
            self.assertTrue((ROOT / 'yara_rules' / (name + '.yar')).is_file())
