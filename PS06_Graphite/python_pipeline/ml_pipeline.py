"""EPSS proxy classifier. Inputs exclude EPSS, KEV, label and CVE ID."""
from pathlib import Path
import argparse,json
import numpy as np
import pandas as pd
import joblib
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder,StandardScaler
ROOT=Path(__file__).resolve().parent
FEATURES=['cvss','cwe','age_days']
REQUIRED=['cve_id','snapshot_date','published_date','cvss','cwe','epss_percentile']
def feature_frame(df):
    out=pd.DataFrame(index=df.index)
    out['cvss']=pd.to_numeric(df['cvss'],errors='coerce').where(lambda s:s.between(0,10))
    out['cwe']=df['cwe'].fillna('Unknown').astype(str)
    dates=pd.to_datetime(df['snapshot_date'],errors='coerce',utc=True)
    pub=pd.to_datetime(df['published_date'],errors='coerce',utc=True)
    out['age_days']=(dates-pub).dt.days.where(lambda s:s>=0)
    return out
def audit(df,mode):
    missing=set(REQUIRED)-set(df.columns)
    if missing: raise ValueError(f'Missing required columns: {sorted(missing)}')
    df=df.copy()
    if df.cve_id.isna().any() or df.cve_id.duplicated().any(): raise ValueError('Supply one unique, nonblank row per CVE.')
    if mode=='real' and (not df.cve_id.astype(str).str.fullmatch(r'CVE-\d{4}-\d{4,}').all() or 'data_type' in df and not df.data_type.eq('authorized').all()): raise ValueError('Real training requires real CVE identifiers, never DEMO records.')
    if mode=='synthetic' and not df.cve_id.astype(str).str.startswith('DEMO-').all(): raise ValueError('Synthetic mode only accepts DEMO IDs.')
    dates=pd.to_datetime(df.snapshot_date,errors='coerce',utc=True)
    if dates.isna().any() or dates.dt.date.nunique()!=1: raise ValueError('Use one valid fixed snapshot date.')
    df['epss_percentile']=pd.to_numeric(df.epss_percentile,errors='coerce')
    mask=df.epss_percentile.between(0,1)&feature_frame(df).age_days.notna()
    clean=df.loc[mask].copy()
    clean['label']=(clean.epss_percentile>=.90).astype(int)
    if len(clean)<50 or clean.label.value_counts().min()<10 or clean.label.nunique()!=2: raise ValueError('Need >=50 eligible CVEs and >=10 examples of each class.')
    return clean,{'rows_received':len(df),'rows_eligible':len(clean),'rows_excluded':int((~mask).sum()),'class_counts':{str(k):int(v) for k,v in clean.label.value_counts().items()},'snapshot_date':str(dates.dt.date.iloc[0])}
def build_model():
    numeric=Pipeline([('impute',SimpleImputer(strategy='median')),('scale',StandardScaler())])
    pre=ColumnTransformer([('num',numeric,['cvss','age_days']),('cat',OneHotEncoder(handle_unknown='ignore'),['cwe'])])
    return Pipeline([('prep',pre),('model',LogisticRegression(max_iter=1500,class_weight='balanced',random_state=42))])
def evaluate(y,score,threshold=.5):
    pred=(score>=threshold).astype(int)
    return {'pr_auc':float(average_precision_score(y,score)),'precision':float(precision_score(y,pred,zero_division=0)),'recall':float(recall_score(y,pred,zero_division=0)),'f1':float(f1_score(y,pred,zero_division=0)),'confusion_matrix':confusion_matrix(y,pred,labels=[0,1]).tolist(),'threshold':threshold}
def train(path,mode='synthetic',outdir=None):
    df,summary=audit(pd.read_csv(path),mode); X=feature_frame(df); y=df.label
    train_i,rest_i=train_test_split(df.index,test_size=.4,stratify=y,random_state=42)
    val_i,test_i=train_test_split(rest_i,test_size=.5,stratify=y.loc[rest_i],random_state=42)
    model=build_model(); model.fit(X.loc[train_i],y.loc[train_i])
    # Fixed threshold avoids tuning on held-out test set. Validation is reported separately.
    val=evaluate(y.loc[val_i],model.predict_proba(X.loc[val_i])[:,1])
    test=evaluate(y.loc[test_i],model.predict_proba(X.loc[test_i])[:,1])
    cvss_score=X.loc[test_i,'cvss'].fillna(X.loc[train_i,'cvss'].median()).fillna(0).values/10
    metrics={'data_type':mode,'target':'EPSS percentile >= 0.90 (proxy, not exploitation)','model':'Logistic regression baseline','features':FEATURES,'split':'stratified unique CVE 60/20/20, random_state=42','train_rows':len(train_i),'validation_rows':len(val_i),'test_rows':len(test_i),'audit':summary,'validation':val,'test':test,'cvss_baseline_pr_auc':float(average_precision_score(y.loc[test_i],cvss_score))}
    dest=Path(outdir or ROOT/'models'/mode);dest.mkdir(parents=True,exist_ok=True)
    joblib.dump({'model':model,'data_type':mode,'features':FEATURES,'target':metrics['target']},dest/'model.joblib')
    (dest/'metrics.json').write_text(json.dumps(metrics,indent=2),encoding='utf-8')
    pd.DataFrame({'cve_id':df.cve_id,'split':pd.Series({**{i:'train' for i in train_i},**{i:'validation' for i in val_i},**{i:'test' for i in test_i}})}).to_csv(dest/'split_manifest.csv',index=False)
    return metrics
def infer(findings,lookup,artifact,mode):
    if artifact.get('data_type')!=mode: raise ValueError('Model/data mode mismatch.')
    if lookup.cve_id.duplicated().any(): raise ValueError('Duplicate CVE lookup IDs.')
    byid=lookup.set_index('cve_id',drop=False)
    results=[]
    for f in findings:
        key=f.get('cve_id') or f.get('id')
        if f.get('kind')!='CVE candidate': continue
        row={'cve_id':key,'component':f['component'],'severity':f['severity'],'cvss':f.get('cvss'),'model_score':None,'priority':'Unavailable','reason':'No matching CVE metadata'}
        if key in byid.index:
            match=byid.loc[[key]]
            X=feature_frame(match)
            if X[['cvss','age_days']].notna().all(axis=1).iloc[0]:
                p=float(artifact['model'].predict_proba(X)[:,1][0])
                row.update(model_score=p,priority='High proxy priority' if p>=.5 else 'Standard proxy priority',reason='Model score, not exploit probability')
            else: row['reason']='Missing CVSS or valid age'
            if 'kev_status' in match:
                value=match.kev_status.iloc[0]
                row['kev_status']=None if pd.isna(value) else str(value)
        results.append(row)
    return results
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--csv',default=str(ROOT/'data/cve/demo_cves.csv'));p.add_argument('--mode',choices=['synthetic','real'],default='synthetic');args=p.parse_args()
    print(json.dumps(train(args.csv,args.mode),indent=2))
