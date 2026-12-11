"""Train SentinelGuard's email classifier (TF-IDF + Logistic Regression) - fully reproducible.

Replaces the old Keras LSTM (flask/text_model.h5), whose tokenizer did not match the model
(37,353-word tokenizer vs 25,157-word embedding, 200 vs 100 input length) and which scored
61% on its own training data.

Data:   backend/dataset/emails.csv  (columns: text, spam; spam=1 means spam)
Output: flask/models/email_model.joblib          (sklearn Pipeline: text -> P(spam))
        flask/models/email_model_metrics.json    (evaluation, reproducible with this script)

Run from the project root:
    venv\\Scripts\\python.exe backend\\email_model\\train_email_model.py

Evaluation protocol (avoids the leakage problems found in Phase 1):
  * exact-duplicate texts removed BEFORE splitting
  * stratified 80/20 train/test split, fixed random_state
  * 5-fold stratified cross-validation on the training part only
  * metrics reported for the positive (spam) class + confusion matrix
Limitation: this is a SPAM dataset (2000s-era Enron-style corpus), not a phishing corpus.
"""
import datetime
import json
import os

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DATA = os.path.join(ROOT, "backend", "dataset", "emails.csv")
OUT_DIR = os.path.join(ROOT, "flask", "models")
SEED = 42


def build_pipeline():
    return Pipeline([
        ("tfidf", TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=2,
                                  max_features=50000, sublinear_tf=True, strip_accents="unicode")),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", C=4.0, random_state=SEED)),
    ])


def main():
    df = pd.read_csv(DATA)
    n_raw = len(df)
    df["text"] = df["text"].astype(str).str.strip()
    df = df.drop_duplicates(subset="text").reset_index(drop=True)
    X, y = df["text"], df["spam"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=SEED)

    pipe = build_pipeline()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    cv_f1 = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1")

    pipe.fit(X_train, y_train)
    proba = pipe.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()

    metrics = {
        "model": "TF-IDF (1-2 grams) + LogisticRegression(class_weight=balanced)",
        "positive_class": "spam (label 1)",
        "decision_threshold": 0.5,
        "dataset": "backend/dataset/emails.csv",
        "rows_raw": int(n_raw),
        "rows_after_dedup": int(len(df)),
        "split": "stratified 80/20, random_state=%d" % SEED,
        "train_rows": int(len(X_train)), "test_rows": int(len(X_test)),
        "cv5_f1_mean": round(float(np.mean(cv_f1)), 4), "cv5_f1_std": round(float(np.std(cv_f1)), 4),
        "test": {
            "accuracy": round(float(accuracy_score(y_test, pred)), 4),
            "precision": round(float(precision_score(y_test, pred)), 4),
            "recall": round(float(recall_score(y_test, pred)), 4),
            "f1": round(float(f1_score(y_test, pred)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, proba)), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        },
        "limitations": "Spam corpus, not phishing-specific; trained on body text with a 'Subject:' prefix.",
        "sklearn_version": sklearn.__version__,
        "trained_at": datetime.datetime.now().isoformat(timespec="seconds"),
    }

    # Final model is the one evaluated above (trained on the 80% split), so the published
    # metrics describe exactly the shipped model.
    os.makedirs(OUT_DIR, exist_ok=True)
    joblib.dump(pipe, os.path.join(OUT_DIR, "email_model.joblib"), compress=3)
    with open(os.path.join(OUT_DIR, "email_model_metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
