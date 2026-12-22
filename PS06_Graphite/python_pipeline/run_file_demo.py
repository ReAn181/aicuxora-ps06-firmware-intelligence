"""Defensive, synthetic manifest matching exercise; not a firmware scanner."""
import argparse,json,tempfile
from pathlib import Path
import joblib,pandas as pd
from risk_engine import assess
from ml_pipeline import train,infer
ROOT=Path(__file__).resolve().parent
def match(manifest, advisories):
    meta=manifest['metadata']
    if meta.get('data_type')!='synthetic' or not meta['sample_id'].startswith('DEMO_'):
        raise ValueError('Synthetic fixture only.')
    sid=meta['sample_id']; comps=manifest['components']; config=manifest['configuration']
    if any(not c['name'].startswith('Example package ') for c in comps):raise ValueError('Invented packages only.')
    candidates=[]
    for c in comps:
        for a in advisories:
            if c['name']==a['name'] and c['version']==a['version']:
                if not a['cve_id'].startswith('DEMO-'):raise ValueError('Synthetic advisories only.')
                candidates.append(dict(id=a['cve_id'],cve_id=a['cve_id'],component=c['name'],version=c['version'],severity=a['severity'],confidence='medium',evidence=f"Exact synthetic advisory name/version match: {c['name']} {c['version']}",source='mock_advisories.json (invented)',cvss=a['cvss']))
    rules=[]
    if config.get('debug_enabled') is True:
        rules.append(dict(id='DEMO-CONFIG-DEBUG',component='Example configuration',version=meta['version'],severity='Medium',confidence='high',evidence='configuration.debug_enabled=true in the invented manifest',source='Synthetic configuration rule',cvss=None))
    return assess({'firmware_metadata.json':meta,'components.json':{'sample_id':sid,'status':'complete','components':comps},'vulnerabilities.json':{'sample_id':sid,'status':'complete','findings':candidates},'static_findings.json':{'sample_id':sid,'status':'complete','findings':rules}})
def run(manifest,advisories,out):
    v=match(json.loads(Path(manifest).read_text()),json.loads(Path(advisories).read_text()))
    csv=ROOT/'data/cve/demo_cves.csv'
    with tempfile.TemporaryDirectory() as tmp:
        m=train(csv,'synthetic',tmp)
        artifact=joblib.load(Path(tmp)/'model.joblib')
        ml=infer(v['findings'],pd.read_csv(csv),artifact,'synthetic')
    report={'schema_version':'1.0','data_type':'synthetic','sample_id':v['metadata']['sample_id'],'metadata':v['metadata'],'components':v['components'],'findings':v['findings'],'counts':v['counts'],'coverage_complete':v['coverage_complete'],'ml':ml,'threshold':.5,'comparison':[],'finding_changes':[],'metrics':m,'disclaimer':'Invented manifest and mock advisory records; actual local matching and model inference on synthetic inputs. Not real vulnerability scanning or proof of exploitability.'}
    Path(out).write_text(json.dumps(report,indent=2))
    print(json.dumps({'sample':report['sample_id'],'components':len(v['components']),'findings':len(v['findings']),'counts':v['counts'],'scored':sum(x['model_score'] is not None for x in ml),'abstained':sum(x['model_score'] is None for x in ml),'report':str(out)},indent=2))
    return report
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--manifest',default=str(ROOT.parent/'demo_files/sample_firmware_manifest.json'));p.add_argument('--advisories',default=str(ROOT.parent/'demo_files/mock_advisories.json'));p.add_argument('--output',default=str(ROOT.parent/'demo_files/DEMO_FILE_01_assessment.json'));a=p.parse_args();run(a.manifest,a.advisories,a.output)
