"""Train SentinelGuard's email content model (spam + phishing vs legitimate).

Run from the project root:   venv\\Scripts\\python backend\\email_model\\train_email_model.py
(download the corpora first:  venv\\Scripts\\python backend\\download_datasets.py)

Label: 1 = spam/phishing, 0 = legitimate.

Training data (sources are mixed on purpose so no single corpus decides the result):
  enron_kaminski   backend/dataset/emails.csv              legitimate + spam (Enron, V. Kaminski mailbox)
  kaggle_phishing  backend/dataset/phishing_email/...csv   "Phishing Email Detection" (mostly Enron-era spam/ham)
  nazario          backend/dataset/nazario/phishing-YYYY   REAL phishing 2015-2025, J. Nazario corpus (CC BY 4.0)
  spamassassin     backend/dataset/spamassassin/*.tar.bz2  legitimate mail (easy + hard ham), SpamAssassin corpus

Text goes through flask/email_analysis.py (extract_message_text, normalise_text) - exactly what the live
app uses for Gmail messages - so training and use see the same kind of input.

Evaluation written to flask/models/email_model_metrics.json:
  * stratified held-out test split (20%), after removing duplicate emails
  * threshold picked on out-of-fold training predictions for <= 1% false alarms on legitimate mail
  * per-source results, leave-one-source-out tests and a time-based test on new phishing
"""
import glob
import json
import mailbox
import os
import sys
import tarfile
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA = os.path.join(ROOT, "backend", "dataset")
FLASK = os.path.join(ROOT, "flask")
sys.path.insert(0, FLASK)
import email_analysis as ea  # noqa: E402

TARGET_FPR = 0.01
SEED = 42


# ------------------------------------------------------------------ loading
def load_enron():
    df = pd.read_csv(os.path.join(DATA, "emails.csv"))
    text = df["text"].astype(str).str.replace(r"^Subject:\s*", "", regex=True)
    return pd.DataFrame({"text": text, "label": df["spam"].astype(int), "source": "enron_kaminski", "year": 2000})


def load_kaggle():
    path = os.path.join(DATA, "phishing_email", "Phishing_Email.csv")
    if not os.path.exists(path):
        return pd.DataFrame(columns=["text", "label", "source", "year"])
    df = pd.read_csv(path).dropna(subset=["Email Text", "Email Type"])
    df = df[df["Email Text"].astype(str).str.strip().str.lower() != "empty"]
    return pd.DataFrame({"text": df["Email Text"].astype(str), "label": (df["Email Type"] == "Phishing Email").astype(int),
                         "source": "kaggle_phishing", "year": 2005})


def load_nazario():
    rows = []
    for path in sorted(glob.glob(os.path.join(DATA, "nazario", "phishing-*"))):
        year = int(path.rsplit("-", 1)[-1])
        for msg in mailbox.mbox(path, factory=None, create=False):
            try:
                subject, body = ea.extract_message_text(msg.as_bytes())
            except Exception:
                continue
            rows.append({"text": ea.model_input(subject, body), "label": 1, "source": "nazario", "year": year})
    return pd.DataFrame(rows, columns=["text", "label", "source", "year"])


def load_spamassassin():
    rows = []
    for path in sorted(glob.glob(os.path.join(DATA, "spamassassin", "*.tar.bz2"))):
        with tarfile.open(path, "r:bz2") as tar:
            for member in tar:
                if not member.isfile() or member.name.endswith("cmds"):
                    continue
                raw = tar.extractfile(member).read()   # read in memory only - nothing is extracted to disk
                try:
                    subject, body = ea.extract_message_text(raw)
                except Exception:
                    continue
                rows.append({"text": ea.model_input(subject, body), "label": 0, "source": "spamassassin", "year": 2002})
    return pd.DataFrame(rows, columns=["text", "label", "source", "year"])


def load_all():
    df = pd.concat([load_enron(), load_kaggle(), load_nazario(), load_spamassassin()], ignore_index=True)
    df["norm"] = df["text"].map(ea.normalise_text)
    df = df[df["norm"].str.len() >= 20]
    before = len(df)
    # Duplicates: drop exact repeats, and drop texts that appear with BOTH labels (contradictory).
    conflicting = df.groupby("norm")["label"].nunique()
    df = df[~df["norm"].isin(conflicting[conflicting > 1].index)]
    df = df.drop_duplicates("norm").reset_index(drop=True)
    return df, before


# ------------------------------------------------------------------ model
def make_model(C=4.0):
    return Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.9, max_features=60000, sublinear_tf=True,
                                  strip_accents="unicode", stop_words=ea.CORPUS_STOP_WORDS,
                                  token_pattern=r"(?u)\b[a-z][a-z]+\b")),
        ("clf", LogisticRegression(class_weight="balanced", C=C, max_iter=3000)),
    ])


def scores(y, prob, threshold):
    pred = (prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    out = {"n": int(len(y)), "accuracy": round(accuracy_score(y, pred), 4),
           "precision": round(precision_score(y, pred, zero_division=0), 4),
           "recall": round(recall_score(y, pred, zero_division=0), 4),
           "f1": round(f1_score(y, pred, zero_division=0), 4),
           "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else None,
           "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}
    if len(set(y)) == 2:
        out["roc_auc"] = round(roc_auc_score(y, prob), 4)
    return out


def threshold_for_fpr(y, prob, target):
    neg = np.sort(prob[y == 0])
    k = int(np.floor(len(neg) * (1 - target)))
    return float(min(max(neg[min(k, len(neg) - 1)] + 1e-6, 0.05), 0.95))


def subset_scores(df, prob, threshold):
    out = {}
    for src, part in df.groupby("source"):
        idx = part.index.to_numpy()
        out[src] = scores(df.loc[idx, "label"].to_numpy(), prob[idx], threshold)
    return out


def main():
    t0 = time.time()
    df, raw_rows = load_all()
    print(f"Loaded {raw_rows} emails, {len(df)} after removing duplicates/conflicts")
    print(df.groupby(["source", "label"]).size().to_string())

    strata = df["source"] + "_" + df["label"].astype(str)
    train_df, test_df = train_test_split(df, test_size=0.2, random_state=SEED, stratify=strata)
    train_df, test_df = train_df.reset_index(drop=True), test_df.reset_index(drop=True)

    # pick C and threshold on out-of-fold predictions of the TRAINING part only
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    best = None
    for C in (1.0, 4.0, 16.0):
        oof = cross_val_predict(make_model(C), train_df["norm"], train_df["label"], cv=cv, method="predict_proba", n_jobs=-1)[:, 1]
        f1 = f1_score(train_df["label"], (oof >= 0.5).astype(int))
        print(f"  C={C}: out-of-fold F1 {f1:.4f}")
        if best is None or f1 > best[1]:
            best = (C, f1, oof)
    C, cv_f1, oof = best
    threshold = threshold_for_fpr(train_df["label"].to_numpy(), oof, TARGET_FPR)
    print(f"Chosen C={C}, threshold={threshold:.3f} (<= {TARGET_FPR:.0%} false alarms on out-of-fold legitimate mail)")

    model = make_model(C).fit(train_df["norm"], train_df["label"])
    prob = model.predict_proba(test_df["norm"])[:, 1]
    y = test_df["label"].to_numpy()

    metrics = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "label_meaning": "1 = spam/phishing, 0 = legitimate",
        "model": f"TF-IDF word 1-2 grams + LogisticRegression(C={C}, class_weight=balanced)",
        "threshold": round(threshold, 4),
        "threshold_rule": f"lowest threshold with <= {TARGET_FPR:.0%} false positives on out-of-fold training predictions",
        "rows_loaded": int(raw_rows), "rows_after_dedup": int(len(df)),
        "rows_by_source_label": {f"{s}/{l}": int(n) for (s, l), n in df.groupby(["source", "label"]).size().items()},
        "cv_f1_at_0.5": round(float(cv_f1), 4),
        "test_at_threshold": scores(y, prob, threshold),
        "test_at_0.5": scores(y, prob, 0.5),
        "test_by_source_at_threshold": subset_scores(test_df, prob, threshold),
    }

    # ---- generalisation tests: hold a whole source / period out of training
    def holdout(name, train_mask, test_mask, note):
        m = make_model(C).fit(df.loc[train_mask, "norm"], df.loc[train_mask, "label"])
        p = m.predict_proba(df.loc[test_mask, "norm"])[:, 1]
        res = scores(df.loc[test_mask, "label"].to_numpy(), p, threshold)
        res["note"] = note
        metrics.setdefault("generalisation", {})[name] = res
        print(f"  {name}: {json.dumps({k: res[k] for k in ('n', 'recall', 'false_positive_rate')})}")

    print("Generalisation tests:")
    nz, sa = df["source"] == "nazario", df["source"] == "spamassassin"
    holdout("unseen_nazario_phishing", ~nz, nz, "Trained WITHOUT any Nazario phishing; recall = share of real phishing caught")
    holdout("unseen_spamassassin_ham", ~sa, sa, "Trained WITHOUT SpamAssassin mail; false_positive_rate = legitimate mail wrongly flagged")
    future = nz & (df["year"] >= 2023)
    ham_sample = sa & (df.index % 5 == 0)   # legitimate mail kept out of training for this test
    holdout("future_phishing_2023_2025", ~(future | ham_sample), future | ham_sample,
            "Trained on phishing up to 2022 only; tested on 2023-2025 phishing plus some legitimate mail")

    os.makedirs(os.path.join(FLASK, "models"), exist_ok=True)
    joblib.dump(model, os.path.join(FLASK, "models", "email_model.joblib"), compress=3)
    with open(os.path.join(FLASK, "models", "email_model_metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)
    t = metrics["test_at_threshold"]
    print(f"Test @threshold: acc {t['accuracy']} precision {t['precision']} recall {t['recall']} F1 {t['f1']} "
          f"FPR {t['false_positive_rate']} AUC {t.get('roc_auc')}")
    print(f"Saved model + metrics in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
