import tempfile, unittest
from pathlib import Path
import pandas as pd
import joblib
from ml_pipeline import ROOT, audit, feature_frame, train, infer
from risk_engine import assess,load_directory
class TestML(unittest.TestCase):
    def setUp(self): self.csv=ROOT/'data/cve/demo_cves.csv'; self.data=pd.read_csv(self.csv)
    def test_features(self):
        self.assertEqual(list(feature_frame(self.data)),['cvss','cwe','age_days'])
    def test_duplicate(self):
        with self.assertRaises(ValueError): audit(pd.concat([self.data,self.data.iloc[:1]]),'synthetic')
    def test_real_rejects_demo(self):
        with self.assertRaises(ValueError): audit(self.data,'real')
    def test_unlabelled(self):
        d=self.data.copy();d.loc[0,'epss_percentile']=None
        a,s=audit(d,'synthetic');self.assertEqual(s['rows_excluded'],1)
    def test_train_inference(self):
        with tempfile.TemporaryDirectory() as p:
            m=train(self.csv,'synthetic',p)
            self.assertEqual(m['test_rows'],120)
            split=pd.read_csv(Path(p)/'split_manifest.csv')
            self.assertEqual(split.cve_id.nunique(),600)
            artifact=joblib.load(Path(p)/'model.joblib')
            r=assess(load_directory(ROOT/'data/demo_v1'))
            rows=infer(r['findings'],self.data,artifact,'synthetic')
            self.assertEqual(len(rows),6); self.assertTrue(all(v['model_score'] is not None for v in rows))
            missing=infer(r['findings'],self.data.iloc[0:0],artifact,'synthetic')
            self.assertTrue(all(v['model_score'] is None for v in missing))
            with self.assertRaises(ValueError): infer(r['findings'],self.data,artifact,'real')
if __name__=='__main__':unittest.main()
