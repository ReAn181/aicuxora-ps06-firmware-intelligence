"""Check previously recorded evidence without opening serialised models."""
from pathlib import Path
import csv, json, hashlib
root=Path(__file__).resolve().parents[1]
for line in (root/'SHA256SUMS').read_text().splitlines():
    digest,name=line.split('  ',1)
    assert hashlib.sha256((root/name).read_bytes()).hexdigest()==digest,name
def read(name):
    with (root/name).open(encoding='utf-8-sig') as f:return list(csv.DictReader(f))
splits=[]
for name,n,p in [('train',203681,753),('test',50921,188)]:
    rows=read('04_results/processed/splits/'+name+'_ids.csv')
    ids={r['cve_id'] for r in rows}
    assert len(ids)==len(rows)==n and sum(int(r['target']) for r in rows)==p
    splits.append(ids)
assert splits[0].isdisjoint(splits[1])
print('Split IDs verified. No overlap. Fitting population = 753 + 60,000.')
for row in read('04_results/outputs/reports/model_evaluation.csv'):
    tn,fp,fn,tp=[int(row[k]) for k in ['tn','fp','fn','tp']]
    for key,v in zip(['accuracy','precision','recall','f1'],[(tp+tn)/(tp+tn+fp+fn),tp/(tp+fp),tp/(tp+fn),2*tp/(2*tp+fp+fn)]):
        assert abs(float(row[key])-v)<1e-9
print('Four confusion matrices reconcile with reported threshold metrics.')
rows=read('02_firmware/dataset_a_cve_epss.csv')
assert len(rows)==14 and sum(r['review_tier']=='Mandatory' for r in rows)==4
ids={r['cve_id'] for r in rows}
assert [len(ids&s) for s in splits]==[9,1]
for r in read('02_firmware/sample_manifest.csv'):
    assert r['sha256_actual']==r['sha256_expected']
    f='sbom_'+r['sample_id']
    original=json.loads((root/'02_firmware/output'/(f+'.json')).read_bytes())
    for run in ['_run1','_run2']:
        assert original['components']==json.loads((root/'02_firmware/repro_test'/(f+run+'.json')).read_bytes())['components']
print('Firmware inventory repeats, tier counts and identifier overlap verified.')
