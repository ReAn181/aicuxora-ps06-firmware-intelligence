"""Rebuild recorded results offline. Only the Python standard library is used."""
from pathlib import Path
import csv, html, json
R=Path(__file__).resolve().parents[1]
def read(path):
    with (R/path).open(encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))
metrics=read('04_results/outputs/reports/model_evaluation.csv')
rows=read('02_firmware/dataset_a_cve_epss.csv')
def pct(x):return f'{float(x)*100:.2f}%'
def cells(items):
    return ''.join('<td>'+html.escape(str(x))+'</td>' for x in items)
page="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>FIRM-TRACE • Model B</title><style>
*{box-sizing:border-box}body{margin:0 auto;width:min(1120px,92%);background:#f6f7f3;color:#163936;font:16px/1.55 system-ui;padding:42px 0}h1,h2{font:normal clamp(28px,4vw,46px) Georgia;margin:12px 0}h2{font-size:29px}header{color:#076858;font-size:13px;letter-spacing:2px}section{padding:26px;background:white;border:1px solid #dbe5df;border-radius:18px;margin:22px 0}.k{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:20px;padding:25px;background:#123e39;color:#e8f6eb;border-radius:15px}.k b{display:block;font:32px Georgia;color:#a4dec9}table{width:100%;border-collapse:collapse;text-align:left;white-space:nowrap}th,td{padding:10px;border-bottom:1px solid #dce3de}th{font-size:13px}tr.selected{background:#e1f3eb}article{overflow:auto}small{color:#486b63}select{background:white;padding:9px;border:1px solid #b6c8bf;border-radius:8px;color:inherit;font:inherit}label{margin-right:12px;display:inline-block;margin-bottom:10px}output{font-weight:600}summary{cursor:pointer} @media print{article{overflow:visible}table{font-size:10px}td,th{padding:4px}}
</style><header>FIRM-TRACE &nbsp; / &nbsp; PS-06 &nbsp; • &nbsp; RECORDED RESULTS &nbsp; / &nbsp; 22 DEC 2026</header>
<h1>Which records merit review?</h1><p>Model B classifies recorded CISA KEV membership. The firmware review below uses direct evidence and a separate severity policy.</p>
<div class="k"><div><b>254,602</b>CVEs</div><div><b>50,921</b>Held out</div><div><b>84.57%</b>Recall</div><div><b>29.83%</b>Precision</div><div><b>0.6454</b>Average precision</div></div>
<section><h2>Model B · XGBoost</h2><p>Of 188 catalogue members, the model identified 159 and missed 29. The 533 flags included 374 false positives. At a threshold of 0.50, the model achieved the highest F1 on the shared split.</p><article><table><thead><tr><th>Shared split</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>AP</th><th>ROC-AUC</th></tr></thead><tbody>"""
for r in metrics:
    if 'time_split' in r['model']: continue
    label={'xgboost':'XGBoost','logistic_regression':'Logistic regression','random_forest':'Random forest'}[r['model']]
    page+=('<tr class="selected">' if label=='XGBoost' else '<tr>')+cells([label]+[pct(r[k]) for k in ['accuracy','precision','recall']]+[f'{float(r[k]):.4f}' for k in ['f1','pr_auc','roc_auc']])+'</tr>'
page+="""</tbody></table></article><p><small>Only 0.369% of the shared test records were positive. An always-negative baseline would have 99.63% accuracy and zero recall. The separate time-split logistic regression row in the CSV has 90 positives and is excluded from this comparison.</small></p>
<details><summary>Training design</summary><p>Stratified 80/20 split, seed 42. The fitting population comprised all 753 training positives and 60,000 sampled negatives. Numeric, one-hot and TF-IDF inputs produced 2,618 columns. XGBoost used 300 trees, depth 6 and a learning rate of 0.10.</p></details></section>
<section><h2>Firmware evidence · Archer C2 v3</h2><p>Four records meet the mandatory CVSS ≥ 7 threshold. All candidates await applicability review. Nine of ten distinct IDs occurred in the training partition, so these releases are not an independent ML validation set.</p>
<label>Release <select id="rel"><option value="">Both</option><option>22.03.5</option><option>23.05.3</option></select></label>
<label>Priority <select id="tier"><option value="">All</option><option>Mandatory</option><option>Standard</option></select></label><output id="count">14 rows</output>
<article><table><thead><tr><th>Release</th><th>BusyBox</th><th>Candidate</th><th>CVSS</th><th>EPSS</th><th>Review</th></tr></thead><tbody id="items">"""
for r in rows:
    page+='<tr>'+cells([r['firmware_release'],r['component_version'],r['cve_id'],r['cvss_score'],pct(r['epss_score']),r['review_tier']])+'</tr>'
page+="""</tbody></table></article></section><small>Recorded snapshot • No live inference. Catalogue membership does not establish device applicability or future exploitation.</small>
<script>
const rel=document.querySelector('#rel'),tier=document.querySelector('#tier');
function update(){
 let n=0;
 for(const tr of document.querySelectorAll('#items tr')){
 tr.hidden=!!((rel.value&&rel.value!==tr.cells[0].textContent)||(tier.value&&tier.value!==tr.cells[5].textContent));
 if(!tr.hidden)n++;
 }
 document.querySelector('#count').textContent=n+' of 14 records'
}
rel.onchange=tier.onchange=update;update()
</script></html>"""
(R/'Model_B_Dashboard.html').write_text(page,encoding='utf8')
