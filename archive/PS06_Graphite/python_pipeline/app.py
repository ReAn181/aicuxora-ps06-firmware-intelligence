import json
from pathlib import Path
import joblib
import pandas as pd
import streamlit as st
from risk_engine import FILES, load_directory, assess, compare
from ml_pipeline import ROOT, infer, train
st.set_page_config(page_title='Firmware Intelligence | PS-06',page_icon='🛡️',layout='wide')
st.markdown("""<style>
[data-testid="stSidebar"]{background:#101E31}
[data-testid="stMetric"]{background:#14243A;border:1px solid #263E58;padding:16px;border-radius:12px}
[data-testid="stMetricLabel"]{color:#B3C6DA}
h1,h2,h3{letter-spacing:-.025em}
.stTabs [data-baseweb="tab-list"]{gap:14px}
.block-container{padding-top:2.1rem;max-width:1450px}
</style>""",unsafe_allow_html=True)
st.sidebar.title('FIRMWARE / INTELLIGENCE')
st.sidebar.caption('AICUXORA · PS-06')
mode=st.sidebar.radio('Workspace',['Synthetic demo','Team outputs'])
st.sidebar.divider()
st.sidebar.caption('Local static-analysis review. No firmware execution.')
def uploads(label,key):
    files=st.sidebar.file_uploader(label,type=['json'],accept_multiple_files=True,key=key)
    bundle={}
    for f in files or []:
        if f.name in (*FILES,'sbom.json'):
            if f.name in bundle: raise ValueError('Duplicate file: '+f.name)
            bundle[f.name]=json.loads(f.getvalue())
    return bundle
try:
    if mode=='Synthetic demo':
        a=st.sidebar.selectbox('Primary firmware',['demo_v1','demo_v2'],format_func=lambda x:'Simulated 1.0' if x=='demo_v1' else 'Simulated 2.0')
        bundle=load_directory(ROOT/'data'/a); second=load_directory(ROOT/'data'/('demo_v2' if a=='demo_v1' else 'demo_v1'))
        dtype='synthetic'
    else:
        bundle=uploads('Primary firmware JSON','a'); second=uploads('Comparison firmware JSON','b'); dtype='real'
        if not bundle:
            st.title('Firmware intelligence');st.info('Upload firmware_metadata.json, components.json, vulnerabilities.json and static_findings.json. Optional: sbom.json and a second bundle.');st.stop()
    r=assess(bundle); b=assess(second) if second else None
    if dtype=='real' and any(x['metadata']['data_type']!='authorized' for x in [r]+([b] if b else [])): raise ValueError('Team mode requires authorized, non-synthetic outputs.')
except (ValueError,TypeError,KeyError,OSError) as e:
    st.error(str(e));st.stop()
st.title('Firmware intelligence workbench')
st.caption('Static firmware assessment  /  CVE evidence  /  ML-assisted prioritization')
if dtype=='synthetic': st.warning('SYNTHETIC DEMONSTRATION — all firmware findings, CVE IDs, labels and ML evaluation data are invented. Not a real security assessment.')
else: st.info('Review mode: candidate observations, not proof of exploitability or absence of vulnerabilities.')
model_dir=ROOT/'models'/dtype
lookup_path=ROOT/'data/cve'/('demo_cves.csv' if dtype=='synthetic' else 'dataset_B.csv')
ml=[]; metrics=None; model_status='No fitted model or CVE table'
try:
    if lookup_path.exists():
        if dtype=='synthetic' and not (model_dir/'model.joblib').exists(): train(lookup_path,dtype)
        if (model_dir/'model.joblib').exists():
            # Local trusted artifacts only. No uploaded pickle files.
            art=joblib.load(model_dir/'model.joblib')
            metrics=json.loads((model_dir/'metrics.json').read_text())
            lookup=pd.read_csv(lookup_path)
            ml=infer(r['findings'],lookup,art,dtype);model_status='Baseline available'
except Exception as exc:
    model_status='Inference unavailable: '+str(exc); metrics=None; ml=[]
cv=[f for f in r['findings'] if f['kind']=='CVE candidate']; high=sum(x['priority']=='High proxy priority' for x in ml)
k=st.columns(4)
k[0].metric('Firmware version',r['metadata']['version'])
k[1].metric('Components',len(r['components']))
k[2].metric('CVE candidates',len(cv))
k[3].metric('High ML priority',high if ml else '—')
if r['warnings']: st.warning('Coverage: '+' | '.join(r['warnings']))
tabs=st.tabs(['Overview','Inventory / SBOM','Security findings','ML prioritization','Version comparison','Report'])
with tabs[0]:
    left,right=st.columns([1,1])
    with left:
        st.subheader('Firmware profile');st.json(r['metadata'],expanded=True)
    with right:
        st.subheader('Observation severity');st.bar_chart(pd.Series(r['counts'],name='Count'))
        st.caption('CVE candidates and static indicators are counted separately in the findings view.')
    st.subheader('Processing coverage');st.dataframe([{'artifact':k,'status':v} for k,v in r['status'].items()],hide_index=True,use_container_width=True)
with tabs[1]:
    st.subheader('Software inventory')
    q=st.text_input('Search component or version')
    data=[x for x in r['components'] if q.lower() in json.dumps(x).lower()]
    st.dataframe(data,hide_index=True,use_container_width=True)
    st.download_button('Download component inventory',json.dumps(r['components'],indent=2),file_name='components_export.json',mime='application/json')
    if 'sbom.json' in bundle: st.download_button('Download source SBOM',json.dumps(bundle['sbom.json']),file_name='sbom.json')
    else: st.caption('Raw SBOM not supplied; component inventory is not a full SBOM.')
with tabs[2]:
    st.subheader('Evidence review')
    c1,c2=st.columns(2); sev=c1.multiselect('Severity',list(r['counts']),default=list(r['counts'])); kind=c2.multiselect('Finding type',['CVE candidate','Static indicator'],default=['CVE candidate','Static indicator'])
    rows=[f for f in r['findings'] if f['severity'] in sev and f['kind'] in kind]
    st.dataframe(rows,hide_index=True,use_container_width=True)
    if not rows: st.info('No matching reported observations. Check processing coverage.')
    st.caption('Confidence refers to evidence quality, CVSS to technical severity.')
with tabs[3]:
    st.subheader('ML vulnerability priority')
    st.info('Target: EPSS percentile ≥ 0.90 at one snapshot. Classification score is not a probability of actual exploitation.')
    st.caption(model_status)
    if ml: st.dataframe(sorted(ml,key=lambda v:v['model_score'] if v['model_score'] is not None else -1,reverse=True),hide_index=True,use_container_width=True,column_config={'model_score':st.column_config.NumberColumn('Proxy score',format='%.3f')})
    else: st.warning('No ML scores available. Candidate findings remain visible without fabricated predictions.')
    if metrics:
        st.subheader('Held-out baseline evaluation')
        st.caption(('SYNTHETIC TEST RESULTS — ' if dtype=='synthetic' else '')+metrics['split'])
        vals=metrics['test']; cs=st.columns(4)
        for c,key,title in zip(cs,['pr_auc','precision','recall','f1'],['Average precision','Precision','Recall','F1']): c.metric(title,f'{vals[key]:.3f}')
        st.caption(f"CVSS-only average precision: {metrics['cvss_baseline_pr_auc']:.3f} · test n={metrics['test_rows']}")
        st.dataframe(pd.DataFrame(vals['confusion_matrix'],index=['Actual 0','Actual 1'],columns=['Predicted 0','Predicted 1']))
        st.caption('Model inputs: CVSS, CWE and CVE age. EPSS, label, KEV and CVE ID are excluded from predictors.')
delta=None; finding_changes=None
with tabs[4]:
    st.subheader('Version comparison')
    if b:
        st.caption(f"{r['metadata']['version']} → {b['metadata']['version']}")
        try:
            if r['metadata'].get('device') and b['metadata'].get('device') and r['metadata']['device']!=b['metadata']['device']: raise ValueError('Different devices — comparison unavailable.')
            delta=compare(r,b);st.dataframe(delta,hide_index=True,use_container_width=True)
            if all(x['status'].get('vulnerabilities.json')=='complete' for x in [r,b]):
                ids=lambda x:{(f.get('cve_id') or f['id'],f['component']) for f in x['findings'] if f['kind']=='CVE candidate'}
                x,y=ids(r),ids(b)
                finding_changes=[{'cve_id':i[0],'component':i[1],'change':status} for status,ss in [('Not matched in comparison',x-y),('Newly matched',y-x),('Persistent',x&y)] for i in sorted(ss)]
                st.dataframe(finding_changes,hide_index=True,use_container_width=True)
                st.caption('Not matched does not mean fixed; confirm vendor information and applicability.')
            else: st.warning('CVE comparison requires complete finding reports for both samples.')
        except ValueError as e: st.warning(str(e))
    else: st.info('Select a second sample to compare.')
with tabs[5]:
    st.subheader('Export assessment')
    report={'data_type':dtype,'firmware':r,'ml_status':model_status,'ml_inference':ml,'model_metrics':metrics,'component_comparison':delta,'finding_comparison':finding_changes,'limitations':['CVE matches are candidate findings','ML score estimates an EPSS-derived class, not exploitation','No guaranteed zero-day detection']}
    st.download_button('Download assessment JSON',json.dumps(report,indent=2),file_name='risk_report.json',mime='application/json')
    summary=f"# Firmware assessment ({dtype})\n\nFirmware: {r['metadata']['version']}\n\nComponents: {len(r['components'])}\n\nCandidate CVEs: {len(cv)}\n\nML high priority: {high if ml else 'Unavailable'}\n\nLimitations: "+'; '.join(report['limitations'])
    st.download_button('Download readable summary',summary,file_name='assessment.md',mime='text/markdown')
    st.caption('Reports inherit the workspace data type and must not be represented as actual assessment if synthetic.')
