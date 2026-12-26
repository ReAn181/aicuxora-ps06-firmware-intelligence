"""Fixed-split synthetic XGBoost comparison, separate from dashboard baseline."""
from pathlib import Path
import json
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier
from ml_pipeline import audit, feature_frame, build_model, evaluate
root=Path(__file__).resolve().parent
df,_=audit(pd.read_csv(root/'data/cve/demo_cves.csv'),'synthetic')
X=feature_frame(df); y=df.label
train,rest=train_test_split(df.index,test_size=.4,stratify=y,random_state=42)
val,test=train_test_split(rest,test_size=.5,stratify=y.loc[rest],random_state=42)
ratio=float((y.loc[train]==0).sum()/(y.loc[train]==1).sum())
model=Pipeline([('prep',build_model().named_steps['prep']),('model',XGBClassifier(n_estimators=100,max_depth=3,learning_rate=.06,scale_pos_weight=ratio,random_state=42,n_jobs=1,eval_metric='logloss'))])
model.fit(X.loc[train],y.loc[train])
result={'data_type':'synthetic','model':'XGBoost','threshold':.5,'split':'same fixed stratified CVE split as logistic baseline','validation':evaluate(y.loc[val],model.predict_proba(X.loc[val])[:,1]),'test':evaluate(y.loc[test],model.predict_proba(X.loc[test])[:,1]),'note':'No test-set tuning; no real-world validity.'}
dest=root/'models/synthetic/xgboost_comparison.json'
dest.write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2))
