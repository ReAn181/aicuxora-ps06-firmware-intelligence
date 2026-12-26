import unittest
from pathlib import Path
from risk_engine import assess, load_directory, compare
from report_generator import make_report
ROOT=Path(__file__).resolve().parents[1]
class TestEngine(unittest.TestCase):
    def setUp(self): self.a=load_directory(ROOT/"data/demo_v1");self.b=load_directory(ROOT/"data/demo_v2")
    def test_counts(self):
        r=assess(self.a);self.assertEqual(r["counts"]["High"],2);self.assertTrue(r["coverage_complete"])
    def test_duplicate(self):
        rows=self.a["vulnerabilities.json"]["findings"];rows.append(dict(rows[0]))
        self.assertEqual(len(assess(self.a)["findings"]),7)
    def test_missing(self):
        del self.a["static_findings.json"]
        self.assertFalse(assess(self.a)["coverage_complete"])
    def test_mismatch(self):
        self.a["components.json"]["sample_id"]="wrong"
        with self.assertRaises(ValueError):assess(self.a)
    def test_compare(self):
        a,b=assess(self.a),assess(self.b);self.assertEqual(len(compare(a,b)),5)
        self.assertIn("Synthetic data",make_report(a,compare(a,b)))
if __name__=="__main__":unittest.main()
