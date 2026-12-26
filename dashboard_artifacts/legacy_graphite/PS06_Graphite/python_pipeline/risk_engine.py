"""Prototype evidence triage, not a vulnerability scanner or exploitability test."""
import json
from pathlib import Path

FILES = ("firmware_metadata.json", "components.json", "vulnerabilities.json", "static_findings.json")
ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unknown": 0}
CONFIDENCE = {"high": 3, "medium": 2, "low": 1, "unknown": 0}

def load_directory(path):
    return {name: json.loads((Path(path)/name).read_text(encoding="utf-8"))
            for name in FILES if (Path(path)/name).exists()}

def assess(bundle):
    meta = bundle.get(FILES[0])
    if not isinstance(meta, dict) or not all(isinstance(meta.get(k),str) and meta[k] for k in ("sample_id","version","architecture","source","data_type")):
        raise ValueError("firmware_metadata.json needs sample_id, version, architecture, source, data_type.")
    sid = meta["sample_id"]
    if meta["data_type"] not in ("synthetic", "authorized"):
        raise ValueError("data_type must be synthetic or authorized.")
    result = {"metadata": meta, "components": [], "findings": [], "status": {}, "warnings": []}
    for name, key in [(FILES[1],"components"), (FILES[2],"findings"), (FILES[3],"findings")]:
        doc = bundle.get(name)
        if doc is None:
            result["status"][name] = "not provided"
            result["warnings"].append(name + " missing; coverage incomplete.")
            continue
        if not isinstance(doc,dict) or doc.get("sample_id") != sid or not isinstance(doc.get(key),list):
            raise ValueError(name + " must contain matching sample_id and a " + key + " list.")
        state = doc.get("status")
        if state not in ("complete", "partial", "failed"):
            raise ValueError(name + " needs status: complete, partial or failed.")
        result["status"][name] = state
        if state != "complete":
            result["warnings"].append(name + " status: " + state)
        for item in doc[key]:
            if not isinstance(item,dict):
                raise ValueError(name + " entries must be objects.")
            if key == "components":
                if not all(isinstance(item.get(k),str) and item[k] for k in ("name","version")):
                    raise ValueError("Every component needs name and version strings.")
                result[key].append(item)
            else:
                for k in ("id","component","version","severity","confidence","evidence","source"):
                    if not isinstance(item.get(k),str) or not item[k].strip():
                        raise ValueError("Finding needs non-empty " + k + " in " + name)
                severity = item["severity"].title()
                confidence = item["confidence"].lower()
                if severity not in ORDER or confidence not in CONFIDENCE:
                    raise ValueError("Invalid severity or confidence.")
                row = dict(item,severity=severity,confidence=confidence,kind="CVE candidate" if name==FILES[2] else "Static indicator")
                row["triage"] = "Review first" if severity in ("Critical","High") else "Review"
                # Preserve source CVSS when present; never invent a numeric score.
                result[key].append(row)
    # Merge only identical source observations; retain different evidence and conflicting labels.
    seen=set(); unique=[]
    for f in result["findings"]:
        k=tuple(f[a] for a in ("id","kind","component","version","evidence","source","severity","confidence"))+(json.dumps(f.get("cvss"),sort_keys=True),)
        if k not in seen:
            seen.add(k);unique.append(f)
    result["findings"] = sorted(unique,key=lambda f:(ORDER[f["severity"]],CONFIDENCE[f["confidence"]]),reverse=True)
    result["counts"] = {k:sum(f["severity"]==k for f in unique) for k in ORDER}
    result["coverage_complete"] = all(result["status"].get(n)=="complete" for n in FILES[1:])
    return result

def compare(a,b):
    if not all(r["status"].get(FILES[1])=="complete" for r in (a,b)):
        raise ValueError("Complete component inventories required for comparison.")
    def index(r):
        out={}
        for c in r["components"]:
            key=c.get("name")
            out.setdefault(key,set()).add(c["version"])
        return out
    x,y=index(a),index(b)
    return [{"component":n,"before":", ".join(sorted(x.get(n,set()))) or "Not listed",
             "after":", ".join(sorted(y.get(n,set()))) or "Not listed",
             "change":"Added" if n not in x else "Removed" if n not in y else "Version changed"}
             for n in sorted(x.keys()|y.keys()) if x.get(n)!=y.get(n)]
