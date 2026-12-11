"""Train SentinelGuard's lexical URL model (malicious vs legitimate, from the address text only).

Run from the project root:   venv\\Scripts\\python backend\\url_model\\train_url_model.py

Data: backend/dataset/urldata.csv (420,464 URLs labelled good/bad; "bad" = phishing and malware sites).
Honest evaluation:
  * URLs are normalised (flask/url_analysis.normalise_url) so formatting quirks of the dataset
    (no 'www.' / scheme on good URLs) cannot be learned as a shortcut
  * train / validation / test are split BY WEBSITE (registrable domain), so test sites were never seen
  * the threshold is chosen on the validation sites for <= 1% false alarms
Outputs flask/models/url_model.joblib and url_model_metrics.json.
"""
import json
import os
import sys
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FLASK = os.path.join(ROOT, "flask")
sys.path.insert(0, FLASK)
import url_analysis as ua  # noqa: E402

TARGET_FPR = 0.01
SEED = 42


def make_model(C=4.0):
    return Pipeline([
        ("hash", HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2 ** 19,
                                   alternate_sign=False, norm=None, lowercase=False)),
        ("tfidf", TfidfTransformer(sublinear_tf=True)),
        ("clf", LogisticRegression(class_weight="balanced", C=C, max_iter=2000, solver="liblinear")),
    ])


def scores(y, prob, threshold):
    pred = (prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {"n": int(len(y)), "accuracy": round(accuracy_score(y, pred), 4),
            "precision": round(precision_score(y, pred, zero_division=0), 4),
            "recall": round(recall_score(y, pred, zero_division=0), 4),
            "f1": round(f1_score(y, pred, zero_division=0), 4),
            "false_positive_rate": round(fp / (fp + tn), 4),
            "roc_auc": round(roc_auc_score(y, prob), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def main():
    t0 = time.time()
    df = pd.read_csv(os.path.join(ROOT, "backend", "dataset", "urldata.csv")).dropna()
    raw = len(df)
    df["label"] = (df["label"].str.strip().str.lower() == "bad").astype(int)
    df["norm"] = df["url"].astype(str).map(ua.normalise_url)
    conflicting = df.groupby("norm")["label"].nunique()
    df = df[~df["norm"].isin(conflicting[conflicting > 1].index)].drop_duplicates("norm").reset_index(drop=True)
    df["site"] = df["url"].map(lambda u: ua.registrable_domain(ua.hostname(u)))
    print(f"{raw} URLs, {len(df)} after duplicates/conflicts, {df['site'].nunique()} distinct sites")

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    train_idx, test_idx = next(gss.split(df, groups=df["site"]))
    train_all, test = df.iloc[train_idx], df.iloc[test_idx]
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED)
    fit_idx, val_idx = next(gss2.split(train_all, groups=train_all["site"]))
    fit, val = train_all.iloc[fit_idx], train_all.iloc[val_idx]

    best = None
    for C in (1.0, 4.0, 16.0):
        m = make_model(C).fit(fit["norm"], fit["label"])
        pv = m.predict_proba(val["norm"])[:, 1]
        auc = roc_auc_score(val["label"], pv)
        print(f"  C={C}: validation ROC-AUC {auc:.4f}")
        if best is None or auc > best[1]:
            best = (C, auc, pv)
    C, val_auc, pv = best
    neg = np.sort(pv[val["label"].to_numpy() == 0])
    threshold = float(min(max(neg[int(len(neg) * (1 - TARGET_FPR))] + 1e-6, 0.05), 0.99))
    print(f"Chosen C={C}, threshold={threshold:.3f}")

    model = make_model(C).fit(train_all["norm"], train_all["label"])
    prob = model.predict_proba(test["norm"])[:, 1]
    y = test["label"].to_numpy()
    metrics = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "label_meaning": "1 = malicious (phishing/malware), 0 = legitimate",
        "model": f"char 3-5-gram hashing (2^19) + TF-IDF + LogisticRegression(C={C}, class_weight=balanced)",
        "split": "by registrable domain: test websites never appear in training",
        "rows_loaded": int(raw), "rows_after_dedup": int(len(df)),
        "train_rows": int(len(train_all)), "test_rows": int(len(test)),
        "threshold": round(threshold, 4),
        "threshold_rule": f"<= {TARGET_FPR:.0%} false positives on validation websites",
        "validation_roc_auc": round(float(val_auc), 4),
        "test_at_threshold": scores(y, prob, threshold),
        "test_at_0.5": scores(y, prob, 0.5),
        "limitations": "Dataset collected ~2012-2017; 'bad' mixes phishing and malware; address text only.",
    }
    joblib.dump(model, os.path.join(FLASK, "models", "url_model.joblib"), compress=3)
    with open(os.path.join(FLASK, "models", "url_model_metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)
    t = metrics["test_at_threshold"]
    print(f"Test (unseen websites) @threshold: acc {t['accuracy']} precision {t['precision']} recall {t['recall']} "
          f"F1 {t['f1']} FPR {t['false_positive_rate']} AUC {t['roc_auc']}")
    print(f"Saved in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
