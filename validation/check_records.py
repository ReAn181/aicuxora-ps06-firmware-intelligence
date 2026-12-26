"""Reconcile saved split counts, metrics and review tiers without loading trained models."""
import csv
import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'validation/results'
B = ROOT / 'tracks/b_prioritisation/evidence/dataset_b'


def verify():
    OUT.mkdir(exist_ok=True)
    sets = {}
    counts = {}
    for name in ('train','test'):
        with gzip.open(B / f'processed/splits/{name}_ids.csv.gz','rt') as stream:
            rows = list(csv.DictReader(stream))
        ids = {item['cve_id'] for item in rows}
        if len(ids) != len(rows) or any(item['target'] not in ('0','1') for item in rows):
            raise ValueError(name)
        sets[name] = ids
        counts[name] = dict(rows=len(rows), positives=sum(int(i['target']) for i in rows))
    if sets['train'] & sets['test']:
        raise ValueError('Split overlap')
    # Original AICUXORA_PS06_Dataset_B_(2).ipynb, MAX_TRAIN_NEGATIVES=60000.
    fit_rows = counts['train']['positives'] + min(60000, counts['train']['rows']-counts['train']['positives'])
    if f'Train matrix ({fit_rows},' not in (B / 'outputs/processing.log').read_text():
        raise ValueError('Sampling reconciliation failed')
    metrics = []
    with (B / 'outputs/reports/model_evaluation.csv').open() as source:
        for row in csv.DictReader(source):
            tn,fp,fn,tp = (int(row[k]) for k in ('tn','fp','fn','tp'))
            n = tn+fp+fn+tp
            if 'time_split' not in row['model'] and (n != counts['test']['rows'] or tp+fn != counts['test']['positives']):
                raise ValueError('Unexpected cohort')
            recalculated = dict(accuracy=(tp+tn)/n,precision=tp/(tp+fp),recall=tp/(tp+fn),f1=2*tp/(2*tp+fp+fn))
            if any(abs(v-float(row[k]))>1e-10 for k,v in recalculated.items()):
                raise ValueError('Metric mismatch')
            metrics.append(dict(model=row['model'],test_rows=n,flagged=tp+fp,**recalculated,
                                enrichment=recalculated['precision']/((tp+fn)/n)))
    with (OUT / 'recalculated_metrics.csv').open('w',newline='') as stream:
        writer = csv.DictWriter(stream, list(metrics[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(metrics)
    with (ROOT / 'tracks/a_inventory/data/processed/dataset_a_cve_epss.csv').open() as stream:
        records = list(csv.DictReader(stream))
    with (OUT / 'review_register.csv').open('w',newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['release','component','version','candidate','tier','applicability','review_evidence'])
        for row in records:
            tier = 'Mandatory' if float(row['cvss_score']) >= 7 else 'Standard'
            if row['review_tier'] != tier:
                raise ValueError('Review tier mismatch')
            writer.writerow([row[k] for k in ('firmware_release','component','component_version','cve_id',
                            'review_tier','applicability_status')] + ['Vendor advisory and build confirmation pending'])
    summary = dict(**counts, overlap=0, fit_rows=fit_rows, negative_cap=60000, seed=42,
                   model_rows_checked=len(metrics), candidate_rows=len(records),
                   mandatory=sum(r['review_tier']=='Mandatory' for r in records))
    (OUT / 'record_checks.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))


if __name__ == '__main__':
    verify()
