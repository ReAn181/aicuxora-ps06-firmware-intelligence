import os, tempfile, sys
import gzip, hashlib, io, json, logging, re, shutil, time, warnings, zipfile, datetime as dt
from pathlib import Path
import numpy as np
import pandas as pd
import requests
import matplotlib.pyplot as plt

# ---------- options ----------
REFRESH = False              # True = download all sources again (old files are kept in raw/<source>/previous/)
RUN_MODELS = True            # section 17
MAX_TRAIN_NEGATIVES = 60000  # training only; keeps all KEV rows. None = use every row (much slower)
TARGET = "is_kev"            # KEV catalogue target
SEED = 42
assert TARGET == "is_kev"

SNAPSHOT = None  # Optional local directory containing raw/NVD, raw/EPSS and raw/KEV
snap = Path(SNAPSHOT) if SNAPSHOT else None
DATASET_B_DIR = Path(tempfile.mkdtemp(prefix="Model_B_", dir=Path.cwd()))
if snap and (snap/'raw').is_dir():
    shutil.copytree(snap/'raw', DATASET_B_DIR/'raw')
print(DATASET_B_DIR)

BASE = Path(DATASET_B_DIR)
RAW, PROCESSED, OUTPUTS = BASE / "raw", BASE / "processed", BASE / "outputs"
NVD_DIR, EPSS_DIR, KEV_DIR = RAW / "NVD", RAW / "EPSS", RAW / "KEV"
PLOTS, REPORTS, MODELS, SPLITS = OUTPUTS / "plots", OUTPUTS / "reports", OUTPUTS / "models", PROCESSED / "splits"
for d in [NVD_DIR, EPSS_DIR, KEV_DIR, PROCESSED, OUTPUTS, PLOTS, REPORTS, MODELS, SPLITS]:
    d.mkdir(parents=True, exist_ok=True)
WORK = Path(tempfile.mkdtemp(prefix="ft_work_"))

log = logging.getLogger("dataset_b"); log.setLevel(logging.INFO); log.handlers.clear(); log.propagate = False
for h in [logging.StreamHandler(sys.stdout), logging.FileHandler(OUTPUTS / "processing.log")]:
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S")); log.addHandler(h)
now = lambda: dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

def save_csv(frame, path):
    """Write locally first, then copy to Drive."""
    tmp = WORK / path.name
    frame.to_csv(tmp, index=False)
    shutil.copy(tmp, path); tmp.unlink()
    log.info(f"Saved {path.name}: {len(frame):,} rows")

metadata_path = OUTPUTS / "source_metadata.json"
metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else {}
log.info(f"Folders ready under {BASE}")

session = requests.Session()
session.headers["User-Agent"] = "AICUXORA-PS06-student-project"

def download(urls, dest, validate, source, attempts=5):
    """Download to a temporary file, validate, then move into Drive. Skips if already present."""
    if dest.exists() and not REFRESH:
        try:
            validate(dest)
            metadata.setdefault(f"{source}/{dest.name}", {"source_url": urls[0], "retrieved_utc": "file already in Drive"})
            return dest
        except Exception as e:
            log.warning(f"{dest.name} in Drive is invalid ({e}); downloading again")
    last = None
    for attempt in range(1, attempts + 1):
        url = urls[(attempt - 1) % len(urls)]
        tmp = WORK / dest.name
        try:
            with session.get(url, stream=True, timeout=(30, 300)) as r:
                r.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in r.iter_content(1 << 20):
                        f.write(chunk)
            validate(tmp)
            if dest.exists():
                keep = dest.parent / "previous" / f"{dt.datetime.now():%Y%m%d_%H%M%S}_{dest.name}"
                keep.parent.mkdir(exist_ok=True); shutil.move(str(dest), str(keep))
            shutil.move(str(tmp), str(dest))
            metadata[f"{source}/{dest.name}"] = {"source_url": url, "retrieved_utc": now()}
            log.info(f"Downloaded {dest.name}")
            return dest
        except Exception as e:
            last = e
            wait = min(60, 6 * 2 ** (attempt - 1))
            log.warning(f"Attempt {attempt}/{attempts} for {dest.name} failed: {e}. Waiting {wait}s")
            tmp.unlink(missing_ok=True); time.sleep(wait)
    raise RuntimeError(f"Could not download {dest.name}: {last}")

def read_nvd(path):
    with gzip.open(path, "rb") as f:
        data = json.load(f)
    if not data.get("vulnerabilities"):
        raise ValueError("no 'vulnerabilities' list")
    return data

def check_gzip_json(path):
    with gzip.open(path, "rb") as f:
        head = f.read(2000)
        while f.read(1 << 22):   # reading to the end checks the gzip CRC
            pass
    if b'"vulnerabilities"' not in head and b'NVD_CVE' not in head:
        raise ValueError("not an NVD 2.0 feed")

FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}"
nvd_files = []
for year in range(2022, 2027):
    name = f"{year}.json.gz"
    dest = NVD_DIR / f"nvdcve-2.0-{name}"
    fresh = REFRESH or not dest.exists()

    def validate(path, year=year, fresh=fresh):
        check_gzip_json(path)
        if fresh:   # compare with NVD's .meta checksum when it can be read
            try:
                meta = session.get(FEED.format(f"{year}.meta"), timeout=60); meta.raise_for_status()
                want = re.search(r"sha256:([0-9A-Fa-f]{64})", meta.text).group(1).lower()
            except Exception as e:
                log.warning(f"No checksum for {year}: {e}"); return
            h = hashlib.sha256()
            with gzip.open(path, "rb") as f:
                for block in iter(lambda: f.read(1 << 22), b""):
                    h.update(block)
            if h.hexdigest() != want:
                raise ValueError("SHA-256 does not match NVD .meta")

    nvd_files.append(download([FEED.format(name)], dest, validate, "NVD"))
    if fresh:
        time.sleep(6)
log.info(f"NVD: {len(nvd_files)} yearly files ready")

def read_epss(path):
    with gzip.open(path, "rt", encoding="utf-8-sig") as f:
        header = f.readline()
        frame = pd.read_csv(f if header.startswith("#") else io.StringIO(header + f.read()))
    m = re.search(r"score_date:(\d{4}-\d\d-\d\d)", header)
    if not {"cve", "epss", "percentile"} <= set(frame.columns) or len(frame) < 1000 or not m:
        raise ValueError("unexpected EPSS format")
    return frame, m.group(1), header.strip().lstrip("#")

epss_path = download(["https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                      "https://epss.cyentia.com/epss_scores-current.csv.gz"],
                     EPSS_DIR / "epss_scores-current.csv.gz", read_epss, "EPSS")
epss, EPSS_DATE, epss_header = read_epss(epss_path)
log.info(f"EPSS: {len(epss):,} scores, date {EPSS_DATE}")

def read_kev(path):
    frame = pd.read_csv(path)
    need = {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
            "requiredAction", "dueDate", "knownRansomwareCampaignUse"}
    if need - set(frame.columns) or len(frame) < 100:
        raise ValueError(f"unexpected KEV structure, missing {need - set(frame.columns)}")
    return frame

kev_path = download(["https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"],
                    KEV_DIR / "known_exploited_vulnerabilities.csv", read_kev, "KEV")
kev = read_kev(kev_path)
log.info(f"KEV: {len(kev):,} entries, latest added {kev['dateAdded'].max()}")

VERSIONS = [("cvssMetricV31", "3.1", "cvss_v31_score"), ("cvssMetricV30", "3.0", "cvss_v30_score"),
            ("cvssMetricV40", "4.0", "cvss_v40_score"), ("cvssMetricV2", "2.0", "cvss_v2_score")]

def parse(c):
    row = {"cve_id": c.get("id"), "nvd_status": c.get("vulnStatus"), "published_date": c.get("published"),
           "last_modified_date": c.get("lastModified"),
           "description": next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), None)}
    primary = None
    for key, version, column in VERSIONS:
        metrics = sorted(c.get("metrics", {}).get(key, []),
                         key=lambda m: (m.get("source") != "nvd@nist.gov", m.get("type") != "Primary"))
        row[column] = metrics[0].get("cvssData", {}).get("baseScore") if metrics else None
        if metrics and primary is None:
            primary = (version, metrics[0])
    version, m = primary or (None, {})
    d = m.get("cvssData", {})
    ui = d.get("userInteraction")
    if ui is None and "userInteractionRequired" in m:
        ui = "REQUIRED" if m["userInteractionRequired"] else "NONE"
    row.update(cvss_version=version, cvss_base_score=d.get("baseScore"),
        cvss_severity=d.get("baseSeverity") or m.get("baseSeverity"),
        attack_vector=d.get("attackVector") or d.get("accessVector"),
        attack_complexity=d.get("attackComplexity") or d.get("accessComplexity"),
        privileges_required=d.get("privilegesRequired"),
        authentication_v2=d.get("authentication"),
        user_interaction=ui, scope=d.get("scope"),
        confidentiality_impact=d.get("confidentialityImpact") or d.get("vulnConfidentialityImpact"),
        integrity_impact=d.get("integrityImpact") or d.get("vulnIntegrityImpact"),
        availability_impact=d.get("availabilityImpact") or d.get("vulnAvailabilityImpact"))
    cwes = list(dict.fromkeys(x.get("value", "") for w in c.get("weaknesses", []) for x in w.get("description", [])))
    row["cwe_id"] = "|".join(x for x in cwes if x.startswith("CWE-")) or None
    cpes = list(dict.fromkeys(x.get("criteria") for conf in c.get("configurations", []) for node in conf.get("nodes", [])
                              for x in node.get("cpeMatch", []) if x.get("vulnerable") and x.get("criteria")))
    parts = [re.split(r"(?<!\\):", x) for x in cpes]
    parts = [p for p in parts if len(p) > 4]
    row.update(cpe="|".join(cpes[:30]) or None, cpe_count=len(cpes),
               vendor="|".join(list(dict.fromkeys(p[3] for p in parts))[:20]) or None,
               product="|".join(list(dict.fromkeys(p[4] for p in parts))[:20]) or None)
    return row

frames, per_file = [], []
for path in nvd_files:
    try:
        data = read_nvd(path)
    except Exception as e:
        raise RuntimeError(f"{path.name} is damaged: {e}. Delete it from Drive and run again.")
    items = data["vulnerabilities"]
    frames.append(pd.DataFrame([parse(v["cve"]) for v in items]))
    per_file.append({"file": path.name, "records": len(items), "feed_timestamp": data.get("timestamp")})
    log.info(f"Parsed {path.name}: {len(items):,}")
    del data, items
nvd = pd.concat(frames, ignore_index=True); del frames
save_csv(pd.DataFrame(per_file), REPORTS / "nvd_file_validation.csv")
assert len(nvd), "No NVD records"

CVE_RE = r"^CVE-\d{4}-\d{4,}$"
id_report = []
def standardise(frame, column, name, sort=None):
    frame = frame.rename(columns={column: "cve_id"}).copy()
    frame["cve_id"] = frame["cve_id"].astype("string").str.strip().str.upper()
    valid = frame["cve_id"].str.match(CVE_RE).fillna(False).astype(bool)
    frame = frame[valid]
    if sort:
        frame = frame.sort_values(sort)
    before = len(frame)
    frame = frame.drop_duplicates("cve_id", keep="last")
    id_report.append({"source": name, "invalid_ids": int((~valid).sum()), "duplicates_removed": before - len(frame), "unique_cves": len(frame)})
    return frame

nvd = standardise(nvd, "cve_id", "NVD", "last_modified_date")
epss = standardise(epss, "cve", "EPSS").rename(columns={"epss": "epss_score", "percentile": "epss_percentile"})
epss["epss_date"] = EPSS_DATE
kev = standardise(kev, "cveID", "KEV", "dateAdded").rename(columns={
    "vendorProject": "kev_vendor", "product": "kev_product", "vulnerabilityName": "kev_vulnerability_name",
    "dateAdded": "kev_date_added", "shortDescription": "kev_short_description", "requiredAction": "kev_required_action",
    "dueDate": "kev_due_date", "knownRansomwareCampaignUse": "kev_ransomware_campaign"})
kev = kev[["cve_id"] + [c for c in kev.columns if c.startswith("kev_")]]
save_csv(pd.DataFrame(id_report), REPORTS / "cve_id_report.csv")
print(pd.DataFrame(id_report).to_string(index=False))

unmatched = pd.concat([pd.DataFrame({"source": name, "cve_id": frame.loc[~frame["cve_id"].isin(nvd["cve_id"]), "cve_id"]})
                       for name, frame in [("EPSS", epss), ("KEV", kev)]])
save_csv(unmatched, REPORTS / "unmatched_records.csv")
df = nvd.merge(epss[["cve_id", "epss_score", "epss_percentile", "epss_date"]], on="cve_id", how="left", validate="1:1")
df = df.merge(kev, on="cve_id", how="left", validate="1:1")
df["is_kev"] = df["cve_id"].isin(kev["cve_id"]).astype("int8")
df["has_nvd"] = 1
df["has_epss"] = df["epss_score"].notna().astype("int8")
df["has_kev"] = df["is_kev"]
del nvd
assert df["cve_id"].is_unique
save_csv(df, PROCESSED / "dataset_b_consolidated.csv")

quality = []
rejected = df["nvd_status"].fillna("").str.lower().eq("rejected")
quality.append(("rejected_records_removed", int(rejected.sum())))
df = df[~rejected].reset_index(drop=True)
df.columns = [re.sub(r"\W+", "_", c.strip().lower()) for c in df.columns]

for c in ["description", "kev_short_description", "kev_vulnerability_name", "kev_required_action"]:
    df[c] = df[c].astype("string").str.replace(r"[\x00-\x1f\x7f\s]+", " ", regex=True).str.strip().replace("", pd.NA)
for c in ["published_date", "last_modified_date", "kev_date_added", "kev_due_date", "epss_date"]:
    df[c] = pd.to_datetime(df[c], errors="coerce", utc=True, format="ISO8601").dt.tz_localize(None)

def clear_invalid(column, bad):
    quality.append((f"invalid_{column}_cleared", int(bad.sum())))
    df.loc[bad, column] = np.nan

for c in ["cvss_base_score", "cvss_v2_score", "cvss_v30_score", "cvss_v31_score", "cvss_v40_score", "epss_score", "epss_percentile"]:
    df[c] = pd.to_numeric(df[c], errors="coerce")
    hi = 1 if c.startswith("epss") else 10
    clear_invalid(c, df[c].notna() & ~df[c].between(0, hi))

categorical = ["cvss_severity", "attack_vector", "attack_complexity", "privileges_required", "authentication_v2",
               "user_interaction", "scope", "confidentiality_impact", "integrity_impact", "availability_impact"]
for c in categorical:
    df[c] = df[c].astype("string").str.strip().str.upper()
df["attack_vector"] = df["attack_vector"].replace("ADJACENT_NETWORK", "ADJACENT")
# Allowed severity names depend on the CVSS version (v2 has no CRITICAL or NONE).
bad_sev = df["cvss_severity"].notna() & (
    (df["cvss_version"].eq("2.0") & ~df["cvss_severity"].isin(["LOW", "MEDIUM", "HIGH"])) |
    (~df["cvss_version"].eq("2.0") & ~df["cvss_severity"].isin(["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"])))
quality.append(("invalid_severity_cleared", int(bad_sev.sum())))
df.loc[bad_sev, "cvss_severity"] = pd.NA
quality.append(("records_without_description", int(df["description"].isna().sum())))
quality.append(("records_without_publish_date", int(df["published_date"].isna().sum())))

for c in ["cvss_base_score", "cwe_id", "cpe", "description"]:
    df[f"{c}_missing"] = df[c].isna().astype("int8")

missing = pd.DataFrame({"column": df.columns, "missing": df.isna().sum().values})
missing["missing_percent"] = (100 * missing["missing"] / len(df)).round(2)
save_csv(missing, REPORTS / "missing_value_analysis.csv")
save_csv(pd.DataFrame(quality, columns=["check", "count"]), REPORTS / "data_quality_report.csv")
save_csv(df, PROCESSED / "dataset_b_cleaned.csv")

F = df[["cve_id", "published_date", "cvss_version", "cvss_base_score", "epss_score", "epss_percentile",
        "attack_vector", "attack_complexity", "privileges_required", "user_interaction", "scope",
        "confidentiality_impact", "integrity_impact", "availability_impact", "cvss_severity", "cpe_count",
        "description", "cvss_base_score_missing", "cwe_id_missing", "cpe_missing", "has_epss", "is_kev"]].copy()
ref_date = pd.Timestamp(EPSS_DATE)
F["vulnerability_age_days"] = (ref_date - df["published_date"]).dt.days.clip(lower=0)
F["days_published_to_modified"] = (df["last_modified_date"] - df["published_date"]).dt.days
F["description_length"] = df["description"].str.len()
F["cwe_category"] = df["cwe_id"].str.split("|").str[0]
F["vendor_primary"] = df["vendor"].str.split("|").str[0]
F["product_primary"] = df["product"].str.split("|").str[0]

F["target"] = F["is_kev"]

NUMERIC = ["cvss_base_score", "vulnerability_age_days", "description_length", "cpe_count",
           "cvss_base_score_missing", "cwe_id_missing", "cpe_missing"]
if TARGET == "is_kev":
    NUMERIC += ["epss_score", "epss_percentile", "has_epss"]
CATEGORICAL = ["cvss_version", "cvss_severity", "cwe_category", "vendor_primary", "product_primary", "attack_vector",
               "attack_complexity", "privileges_required", "user_interaction", "scope", "confidentiality_impact",
               "integrity_impact", "availability_impact"]
TEXT = "description"
INPUTS = NUMERIC + CATEGORICAL + [TEXT]
assert not any("kev" in c for c in INPUTS), "KEV leakage"
if TARGET != "is_kev":
    assert not any("epss" in c for c in INPUTS), "EPSS leakage"

def role(c):
    if c == "cve_id": return "identifier"
    if c == "target": return "target"
    return "model input" if c in INPUTS else "reference only, not a model input"
save_csv(pd.DataFrame([{"column": c, "dtype": str(F[c].dtype), "role": role(c)} for c in F.columns]),
         REPORTS / "feature_descriptions.csv")
save_csv(F, PROCESSED / "dataset_b_features.csv")
log.info(f"Target '{TARGET}': {int(F['target'].sum()):,} positive of {len(F):,}")

stats = [("total_unique_cves", df["cve_id"].nunique()), ("cves_with_nvd", int(df["has_nvd"].sum())),
    ("cves_with_epss", int(df["has_epss"].sum())), ("cves_in_kev", int(df["is_kev"].sum())),
    ("cves_not_in_kev", int((df["is_kev"] == 0).sum())), ("kev_percent", round(100 * df["is_kev"].mean(), 4)),
    ("epss_without_nvd_record", int((unmatched["source"] == "EPSS").sum())),
    ("kev_without_nvd_record", int((unmatched["source"] == "KEV").sum())),
    ("missing_cvss_percent", round(100 * df["cvss_base_score"].isna().mean(), 2)),
    ("missing_cwe_percent", round(100 * df["cwe_id"].isna().mean(), 2)),
    ("missing_cpe_percent", round(100 * df["cpe"].isna().mean(), 2)),
    ("earliest_published", str(df["published_date"].min().date())),
    ("latest_published", str(df["published_date"].max().date())),
    ("epss_date", EPSS_DATE), ("generated_utc", now())]
summary = pd.DataFrame(stats, columns=["metric", "value"])
save_csv(summary, OUTPUTS / "dataset_b_summary.csv")
print(summary.to_string(index=False))

def finish(name, title, xlabel="", ylabel="Number of CVEs"):
    plt.title(title); plt.xlabel(xlabel); plt.ylabel(ylabel); plt.tight_layout()
    plt.savefig(PLOTS / f"{name}.png", dpi=150); plt.show(); plt.close()

df["cvss_severity"].fillna("MISSING").value_counts().reindex(["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "MISSING"]).dropna().plot.bar()
finish("cvss_severity", "CVSS severity (primary version)")
plt.hist(df["epss_score"].dropna(), bins=50); plt.yscale("log"); finish("epss_distribution", "EPSS scores", "EPSS score", "CVEs (log scale)")
ax = df["is_kev"].value_counts().rename({0: "Not in KEV", 1: "In KEV"}).plot.bar(logy=True); ax.bar_label(ax.containers[0])
finish("kev_distribution", "KEV vs non-KEV", "", "CVEs (log scale)")
df["published_date"].dt.year.value_counts().sort_index().plot.bar(figsize=(12, 4))
finish("publication_trend", "CVEs published per year (latest year is partial)", "Year")
df["cwe_id"].str.split("|").explode().value_counts().head(15).iloc[::-1].plot.barh()
finish("top_cwe", "Most common CWE categories", "Number of CVEs", "")
missing[missing["missing_percent"] > 0].set_index("column")["missing_percent"].sort_values().plot.barh(figsize=(8, 8))
finish("missing_values", "Missing values", "Percent missing", "")
pair = df.dropna(subset=["cvss_base_score", "epss_score"])
plt.hexbin(pair["cvss_base_score"], pair["epss_score"], gridsize=40, bins="log", mincnt=1); plt.colorbar(label="log10(CVE count)")
finish("cvss_vs_epss", "CVSS vs EPSS", "CVSS base score", "EPSS score")

from scipy import sparse
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
import joblib

X = F[INPUTS].copy()
y = F["target"].astype(int)
X[NUMERIC] = X[NUMERIC].astype("float64")
for c in CATEGORICAL:
    X[c] = X[c].astype("object").where(X[c].notna(), "MISSING").astype(str)
X[TEXT] = X[TEXT].astype("object").where(X[TEXT].notna(), "").astype(str)
assert y.nunique() == 2 and y.value_counts().min() >= 10, "Too few positive or negative examples to split"

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
save_csv(F.loc[X_train.index, ["cve_id", "target"]], SPLITS / "train_ids.csv")
save_csv(F.loc[X_test.index, ["cve_id", "target"]], SPLITS / "test_ids.csv")

fit_index = y_train.index
neg = y_train[y_train == 0]
if MAX_TRAIN_NEGATIVES and len(neg) > MAX_TRAIN_NEGATIVES:
    fit_index = y_train[y_train == 1].index.append(neg.sample(MAX_TRAIN_NEGATIVES, random_state=SEED).index)

preprocess = ColumnTransformer([
    ("num", Pipeline([("impute", SimpleImputer(strategy="median")), ("scale", StandardScaler())]), NUMERIC),
    ("cat", OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=20, max_categories=200), CATEGORICAL),
    ("text", TfidfVectorizer(max_features=2000, stop_words="english", min_df=3, sublinear_tf=True), TEXT),
], sparse_threshold=1.0)
M_train = sparse.csr_matrix(preprocess.fit_transform(X_train.loc[fit_index]))
M_test = sparse.csr_matrix(preprocess.transform(X_test))
y_fit = y_train.loc[fit_index]
joblib.dump(preprocess, MODELS / "preprocessor.joblib")
log.info(f"Train matrix {M_train.shape}, test matrix {M_test.shape}")

if RUN_MODELS:
    from sklearn.linear_model import LogisticRegression
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.base import clone
    from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score, roc_auc_score,
                                 average_precision_score, confusion_matrix, ConfusionMatrixDisplay)
    ratio = float((y_fit == 0).sum() / (y_fit == 1).sum())
    models = {"logistic_regression": LogisticRegression(solver="liblinear", class_weight="balanced", max_iter=1000),
              "random_forest": RandomForestClassifier(n_estimators=100, max_depth=30, min_samples_leaf=2,
                                                      class_weight="balanced_subsample", n_jobs=-1, random_state=SEED)}
    try:
        from xgboost import XGBClassifier
        models["xgboost"] = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.1, subsample=0.8,
            colsample_bytree=0.8, scale_pos_weight=ratio, tree_method="hist", eval_metric="aucpr", n_jobs=-1, random_state=SEED)
    except Exception as e:
        raise RuntimeError("Model B requires xgboost") from e

    def evaluate(name, truth, prob):
        pred = (prob >= 0.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(truth, pred, labels=[0, 1]).ravel()
        return {"model": name, "accuracy": accuracy_score(truth, pred), "precision": precision_score(truth, pred, zero_division=0),
                "recall": recall_score(truth, pred, zero_division=0), "f1": f1_score(truth, pred, zero_division=0),
                "roc_auc": roc_auc_score(truth, prob), "pr_auc": average_precision_score(truth, prob),
                "positive_rate": truth.mean(), "tn": tn, "fp": fp, "fn": fn, "tp": tp}

    results = []
    for name, model in models.items():
        try:
            log.info(f"Training {name}")
            model.fit(M_train, y_fit)
            prob = model.predict_proba(M_test)[:, 1]
            results.append(evaluate(name, y_test, prob))
            joblib.dump(model, MODELS / f"{name}.joblib", compress=3)
            ConfusionMatrixDisplay.from_predictions(y_test, (prob >= 0.5).astype(int))
            plt.title(name); plt.tight_layout(); plt.savefig(PLOTS / f"confusion_{name}.png", dpi=150); plt.show(); plt.close()
        except Exception as e:
            log.error(f"{name} failed: {e}")

    # Time-based check: train on older CVEs, test on the newest 20%.
    dates = F["published_date"].fillna(F["published_date"].min())
    old = dates < dates.quantile(0.8)
    if y[old].nunique() == 2 and y[~old].nunique() == 2:
        keep = y[old]
        if MAX_TRAIN_NEGATIVES and (keep == 0).sum() > MAX_TRAIN_NEGATIVES:
            keep = pd.concat([keep[keep == 1], keep[keep == 0].sample(MAX_TRAIN_NEGATIVES, random_state=SEED)])
        pipe = Pipeline([("prep", clone(preprocess)), ("model", clone(models["logistic_regression"]))])
        pipe.fit(X.loc[keep.index], keep)
        results.append(evaluate("logistic_regression_time_split", y[~old], pipe.predict_proba(X[~old])[:, 1]))

    report = pd.DataFrame(results)
    save_csv(report, REPORTS / "model_evaluation.csv")
    print(report.round(4).to_string(index=False))
else:
    log.info("Model training skipped (RUN_MODELS = False)")

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()

for source, path in [("NVD", p) for p in nvd_files] + [("EPSS", epss_path), ("KEV", kev_path)]:
    entry = metadata.setdefault(f"{source}/{path.name}", {})
    entry.update(size_bytes=path.stat().st_size, sha256=sha256(path), processed_utc=now())
metadata[f"EPSS/{epss_path.name}"].update(epss_header=epss_header, score_date=EPSS_DATE)
metadata_path.write_text(json.dumps(metadata, indent=2))

MAIN = [PROCESSED / "dataset_b_consolidated.csv", PROCESSED / "dataset_b_cleaned.csv",
        PROCESSED / "dataset_b_features.csv", OUTPUTS / "dataset_b_summary.csv"]
for p in MAIN:
    assert p.exists() and p.stat().st_size > 0, f"Missing output: {p}"
    log.info(f"{p.name}: {p.stat().st_size / 1e6:,.1f} MB")

tmp_zip = WORK / "dataset_b_final.zip"
with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for folder in [PROCESSED, OUTPUTS]:
        for p in sorted(folder.rglob("*")):
            if p.is_file() and p.name != "dataset_b_final.zip":
                z.write(p, p.relative_to(BASE))
with zipfile.ZipFile(tmp_zip) as z:
    assert z.testzip() is None, "ZIP is corrupt"
shutil.copy(tmp_zip, OUTPUTS / "dataset_b_final.zip")
log.info(f"ZIP saved: {(OUTPUTS / 'dataset_b_final.zip').stat().st_size / 1e6:,.1f} MB")

check = pd.read_csv(PROCESSED / "dataset_b_consolidated.csv", usecols=["cve_id", "is_kev"])
checks = {"one row per CVE ID": check["cve_id"].is_unique,
          "all KEV matches kept": int(check["is_kev"].sum()) == len(kev) - int((unmatched["source"] == "KEV").sum()),
          "no KEV field among model inputs": not any("kev" in c for c in INPUTS),
          "train and test do not overlap": not set(X_train.index) & set(X_test.index),
          "all main files and ZIP exist": all(p.exists() for p in MAIN + [OUTPUTS / "dataset_b_final.zip"])}
for name, ok in checks.items():
    log.info(f"{'PASS' if ok else 'FAIL'}: {name}")
assert all(checks.values()), "Some checks failed; see above"
log.info(f"Dataset B complete. All files are in {BASE}")