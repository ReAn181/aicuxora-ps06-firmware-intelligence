import json,gzip,hashlib,re,io
from pathlib import Path
import pandas as pd,numpy as np,joblib
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder,StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import average_precision_score,roc_auc_score,precision_recall_curve,precision_score,recall_score,f1_score,confusion_matrix
from xgboost import XGBClassifier
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
ROOT=Path(__file__).resolve().parent; RAW=ROOT.parent/'raw'
SNAP=pd.Timestamp('2026-12-21T12:00:20Z')
seed=42
findings=pd.read_csv(ROOT/'firmware_findings.csv')
router_ids=set(findings.cve_id)
def parse(c):
 if c.get('vulnStatus','').lower()=='rejected': return None
 cw=sorted({d['value'] for x in c.get('weaknesses',[]) for d in x.get('description',[]) if re.fullmatch(r'CWE-\d+',d['value'])})
 for key in ('cvssMetricV31','cvssMetricV30','cvssMetricV40','cvssMetricV2'):
  rows=sorted(c.get('metrics',{}).get(key,[]),key=lambda x:(x.get('source')!='nvd@nist.gov',x.get('type')!='Primary',x.get('source','')))
  for row in rows:
   d=row.get('cvssData',{})
   if not isinstance(d.get('baseScore'),(int,float)):continue
   result=dict(cve_id=c['id'],published_date=c['published'],last_modified=c['lastModified'],cvss=d['baseScore'],cvss_version=d.get('version','Unknown'),cwe=cw[0] if cw else 'Unknown')
   # use version-specific vector tokens rather than pretending v2/v4 metrics are equivalent
   vect=dict(x.split(':',1) for x in d.get('vectorString','').split('/') if ':' in x and not x.startswith('CVSS:'))
   for tag in ['AV','AC','PR','UI','S','C','I','A','Au','AT','VC','VI','VA','SC','SI','SA']:
    result[tag]=str(result['cvss_version'])+':'+vect[tag] if tag in vect else 'NotApplicable'
   return result
 return None
rows=[]
for y in range(2022,2026):
 with gzip.open(RAW/f'nvd-{y}.gz','rt') as f: items=json.load(f)['vulnerabilities']
 for x in items:
  p=parse(x['cve'])
  if p: rows.append(p)
 print('Parsed year',y,len(items),flush=True)
 del items
nvd=pd.DataFrame(rows); assert nvd.cve_id.is_unique
ep=pd.read_csv(RAW/'epss-2026-12-21.gz',comment='#').rename(columns={'cve':'cve_id','epss':'epss_score','percentile':'epss_percentile'})
assert ep.cve_id.is_unique
all_df=nvd.merge(ep,on='cve_id',how='left',validate='one_to_one')
pub=pd.to_datetime(all_df.published_date,utc=True,format='mixed');mod=pd.to_datetime(all_df.last_modified,utc=True,format='mixed')
all_df['age_days']=(SNAP-pub).dt.total_seconds()/86400
all_df['year']=all_df.cve_id.str.split('-').str[1].astype(int)
all_df['eligible']=pub.le(SNAP)&mod.le(SNAP)&all_df.cvss.between(0,10)&all_df.epss_percentile.between(0,1)
all_df['label']=np.where(all_df.epss_percentile.notna(),(all_df.epss_percentile>=.9).astype(int),np.nan)
df=all_df[all_df.eligible & ~all_df.cve_id.isin(router_ids)].copy().reset_index(drop=True)
dev=df[df.year<2025];te=df[df.year==2025];tr,va=train_test_split(dev,test_size=.2,stratify=dev.label,random_state=seed)
assert not set(tr.cve_id)&set(te.cve_id) and not set(va.cve_id)&set(te.cve_id)
assert not set(df.cve_id)&router_ids
print('split',[(n,len(t),int(t.label.sum())) for n,t in [('train',tr),('validation',va),('test',te)]],flush=True)
base=['cvss','age_days','cwe']
expanded=base+['cvss_version','AV','AC','PR','UI','S','C','I','A','Au','AT','VC','VI','VA','SC','SI','SA']
def make(cols,model):
 num=[x for x in cols if x in ('cvss','age_days')];cat=[x for x in cols if x not in num]
 return Pipeline([('features',ColumnTransformer([('num',StandardScaler(),num),('cat',OneHotEncoder(handle_unknown='ignore'),cat)])),('model',model)])
ratio=float((tr.label==0).sum()/(tr.label==1).sum())
def xgb(depth=4,trees=200,weight=ratio,lr=.05):
 return XGBClassifier(n_estimators=trees,max_depth=depth,learning_rate=lr,subsample=.85,colsample_bytree=.85,scale_pos_weight=weight,n_jobs=4,random_state=seed,eval_metric='logloss',tree_method='hist')
configs=[('LR baseline',base,LogisticRegression(class_weight='balanced',max_iter=1000)),('XGB baseline',base,xgb()),('LR expanded',expanded,LogisticRegression(class_weight='balanced',max_iter=1000)),('XGB expanded',expanded,xgb()),('XGB depth 6',expanded,xgb(6,250)),('XGB unweighted',expanded,xgb(4,200,1))]
def thr(y,s):
 p,r,t=precision_recall_curve(y,s);f=2*p[:-1]*r[:-1]/np.maximum(p[:-1]+r[:-1],1e-10);return float(t[np.argmax(f)])
def metric(y,s,t):
 pred=s>=t
 return dict(AP=average_precision_score(y,s),ROC_AUC=roc_auc_score(y,s),precision=precision_score(y,pred,zero_division=0),recall=recall_score(y,pred,zero_division=0),F1=f1_score(y,pred,zero_division=0),threshold=t,confusion_matrix=confusion_matrix(y,pred,labels=[0,1]).tolist())
val={}; pipes={};columns={}
s=va.cvss.to_numpy()/10;val['CVSS ranking']=metric(va.label,s,thr(va.label,s))
for name,cols,m in configs:
 pipe=make(cols,m);pipe.fit(tr[cols],tr.label.astype(int));s=pipe.predict_proba(va[cols])[:,1];val[name]=metric(va.label,s,thr(va.label,s));pipes[name]=pipe;columns[name]=cols
 print(name,val[name]['AP'],val[name]['F1'],flush=True)
best=max(pipes,key=lambda x:val[x]['AP']);p=pipes[best];cols=columns[best]
test={};curves={}
# test evaluated only after development choice frozen
for name in ['CVSS ranking',best]:
 score=te.cvss.to_numpy()/10 if name=='CVSS ranking' else p.predict_proba(te[cols])[:,1]
 test[name]=metric(te.label,score,val[name]['threshold']);curves[name]=precision_recall_curve(te.label,score)
print('SELECTED',best,'test',test,flush=True)
joblib.dump(p,ROOT/'best_pipeline.joblib',compress=3)
meta=all_df[all_df.cve_id.isin(router_ids)].copy()
meta.to_csv(ROOT/'router_feature_metadata.csv',index=False)
# Only inference fields from enriched metadata, no EPSS as model inputs.
joined=findings.merge(meta[['cve_id','eligible','last_modified','cvss','cvss_version','cwe','age_days']+expanded[4:]+['epss_score','epss_percentile']].rename(columns={'epss_score':'reference_epss_score','epss_percentile':'reference_epss_percentile','cvss':'nvd_cvss'}),on='cve_id',how='left',validate='many_to_one')
joined['model_score']=np.nan;joined['model_class']='Unavailable';joined['applicability']='Scanner candidate; vendor patch/configuration review required'
ok=joined.eligible.eq(True)
Xin=joined.loc[ok].rename(columns={'nvd_cvss':'cvss'})
joined.loc[ok,'model_score']=p.predict_proba(Xin[cols])[:,1]
joined.loc[ok,'model_class']=np.where(joined.loc[ok,'model_score']>=val[best]['threshold'],'High proxy priority','Standard proxy priority')
joined['reference_class']=np.where(joined.reference_epss_percentile.isna(),'Unavailable',np.where(joined.reference_epss_percentile>=.9,'High EPSS decile','Below high EPSS decile'))
joined['score_note']='Experimental high-EPSS-decile proxy, not exploitability; use reference EPSS when available'
joined.to_csv(ROOT/'integrated_findings.csv',index=False)
# compact reproducible training data and split assignment
splits=pd.concat([tr.assign(split='train'),va.assign(split='validation'),te.assign(split='test')])
splits[['cve_id','split','label']+expanded].to_csv(ROOT/'dataset_B_features.csv.gz',index=False,compression='gzip')
pd.DataFrame([{'model':n,**{k:v for k,v in q.items() if k!='confusion_matrix'}} for n,q in val.items()]).to_csv(ROOT/'validation_model_comparison.csv',index=False)
metrics={'selected':best,'features':cols,'seed':seed,'snapshot':str(SNAP),'raw_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in RAW.glob('*.gz')},'parsed':len(all_df),'eligible_excluding_router_cves':len(df),'excluded_router_ids':len(router_ids),'split':{n:{'rows':len(t),'positive':int(t.label.sum())} for n,t in [('train',tr),('validation',va),('test',te)]},'validation':val,'test':test,'router_model_rows':int(ok.sum()),'router_rows':len(joined),'limitations':'Cross-sectional EPSS proxy; CVE-ID-year holdout not prospective temporal validation; later NVD revisions excluded. Scan candidates from attached notebook, not rescanned here.'}
(ROOT/'metrics.json').write_text(json.dumps(metrics,indent=2))
plt.figure(figsize=(7,4))
for n,(pr,re,_) in curves.items():plt.plot(re,pr,label=f'{n}, AP={test[n]["AP"]:.3f}')
plt.axhline(te.label.mean(),ls='--',color='gray',label='positive prevalence');plt.xlabel('Recall');plt.ylabel('Precision');plt.legend();plt.tight_layout();plt.savefig(ROOT/'test_precision_recall.png',dpi=150)
print(joined[['sample_id','model_class','reference_class','model_score']].to_string(index=False),flush=True)
