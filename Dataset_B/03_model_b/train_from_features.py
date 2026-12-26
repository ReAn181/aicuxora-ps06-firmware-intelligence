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


import tempfile
if len(sys.argv)!=2:
    raise SystemExit("Usage: python train_from_features.py dataset_b_features.csv")
path=Path(sys.argv[1])
if hashlib.sha256(path.read_bytes()).hexdigest()!="30d3ea3c39ae578a6f61fe41bf118f122fef93ac489385a7bb1b995639486fb0":
    raise ValueError("Use the original Drive B feature CSV")
DATASET_B_DIR = Path(tempfile.mkdtemp(prefix="Model_B_", dir=Path.cwd()))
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


F=pd.read_csv(path,low_memory=False,keep_default_na=False,na_values=[""])
F['published_date']=pd.to_datetime(F['published_date'], errors='coerce')
assert len(F)==254602 and F['cve_id'].is_unique and int(F['target'].sum())==941
assert F['target'].equals(F['is_kev']) or (F['target']==F['is_kev']).all()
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


print("Saved new run to", BASE)
