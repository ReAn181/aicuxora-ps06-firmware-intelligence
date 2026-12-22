"""Invented data only. No real CVEs, exploits, scores, or firmware results."""
from pathlib import Path
import json
import numpy as np
import pandas as pd
ROOT=Path(__file__).resolve().parent
def generate():
    rng=np.random.default_rng(42); n=600
    cvss=np.round(rng.uniform(1,10,n),1)
    cwe=rng.choice(['CWE-79','CWE-20','CWE-125','CWE-787','CWE-400'],n)
    age=rng.integers(30,3000,n)
    latent=0.8*cvss + (cwe=='CWE-787')*1.8 + (cwe=='CWE-125')*.8 + rng.normal(0,1.9,n)
    percentile=pd.Series(latent).rank(pct=True).to_numpy()
    df=pd.DataFrame({'cve_id':[f'DEMO-{i:04d}' for i in range(n)],'snapshot_date':'2026-12-21',
        'published_date':(pd.Timestamp('2026-12-21')-pd.to_timedelta(age,unit='D')).strftime('%Y-%m-%d'),
        'cvss':cvss,'cwe':cwe,'description':'Invented demonstration record','epss_percentile':percentile,
        'label':(percentile>=.90).astype(int),'kev_status':False,'data_type':'synthetic'})
    (ROOT/'data/cve').mkdir(exist_ok=True);df.to_csv(ROOT/'data/cve/demo_cves.csv',index=False)
    # Use held-out-independent fictional ID examples. They may belong to train/val/test; demo is not evaluation.
    high=df.sort_values('epss_percentile',ascending=False).iloc[:3]
    mid=df.iloc[[30,31,32]]
    for ver,ids in [('demo_v1',pd.concat([high,mid])),('demo_v2',pd.concat([high.iloc[:1],mid.iloc[:2]]))]:
        p=ROOT/'data'/ver
        meta={'sample_id':ver.upper(),'device':'Illustrative IoT gateway','hardware_revision':'DEMO','version':'Simulated 1.0' if ver=='demo_v1' else 'Simulated 2.0','architecture':'ARM (illustrative)','source':'Synthetic fixture only','data_type':'synthetic','extraction_status':'simulated'}
        components=[{'name':f'Example package {i+1}','version':'1.0' if ver=='demo_v1' or i%3 else '2.0','ecosystem':'example','path':f'/demo/pkg{i+1}'} for i in range(12 if ver=='demo_v1' else 13)]
        findings=[]
        for i,(_,r) in enumerate(ids.iterrows()):
            v=float(r.cvss)
            findings.append({'id':r.cve_id,'cve_id':r.cve_id,'component':components[i]['name'],'version':components[i]['version'],'severity':'Critical' if v>=9 else 'High' if v>=7 else 'Medium' if v>=4 else 'Low','confidence':'medium','evidence':'Invented component-match evidence for interface testing','source':'Synthetic fixture','cvss':v})
        static=[{'id':'DEMO-RULE-01','component':'Example configuration','version':'unknown','severity':'Medium','confidence':'low','evidence':'Illustrative configuration observation; not a real file','source':'Synthetic fixture','cvss':None}]
        for name,doc in [('firmware_metadata.json',meta),('components.json',{'sample_id':meta['sample_id'],'status':'complete','components':components}),('vulnerabilities.json',{'sample_id':meta['sample_id'],'status':'complete','findings':findings}),('static_findings.json',{'sample_id':meta['sample_id'],'status':'complete','findings':static})]:
            (p/name).write_text(json.dumps(doc,indent=2),encoding='utf-8')
    return df
if __name__=='__main__': generate()
