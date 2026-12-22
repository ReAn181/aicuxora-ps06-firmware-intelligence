import json

def make_report(result, comparison=None):
    return json.dumps({"assessment":result,"version_comparison":comparison,
                       "disclaimer":"Candidate findings and indicators only; not proof of exploitability or safety. Synthetic data is not evidence."},indent=2,ensure_ascii=False)
