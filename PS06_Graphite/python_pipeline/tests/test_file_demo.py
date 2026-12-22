import json,unittest
from pathlib import Path
from run_file_demo import match
class FileDemoTests(unittest.TestCase):
    def setUp(self):
        root=Path(__file__).resolve().parents[2]/'demo_files'
        self.manifest=json.loads((root/'sample_firmware_manifest.json').read_text())
        self.advisories=json.loads((root/'mock_advisories.json').read_text())
    def test_matching_and_nonmatching(self):
        r=match(self.manifest,self.advisories)
        self.assertEqual(len(r['components']),4)
        self.assertEqual(len(r['findings']),4)
        self.assertNotIn('DEMO-0292',[f['id'] for f in r['findings']])
        self.assertIn('DEMO-CONFIG-DEBUG',[f['id'] for f in r['findings']])
    def test_rule_absent_when_disabled(self):
        self.manifest['configuration']['debug_enabled']=False
        self.assertEqual(len(match(self.manifest,self.advisories)['findings']),3)
    def test_real_rejected(self):
        self.manifest['metadata']['data_type']='authorized'
        with self.assertRaises(ValueError):match(self.manifest,self.advisories)
