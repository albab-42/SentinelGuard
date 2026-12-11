"""Train the browser extension's Random Forest (UCI "Phishing Websites" dataset, 17 page/URL features).

Run from the project root:   venv\\Scripts\\python backend\\classifier\\train_forest.py

Why this replaces training.py: the UCI data has 11,055 rows but only ~2,300 distinct feature patterns,
so a random split puts identical rows in training and test and inflates accuracy. Here the split is BY
FEATURE PATTERN (GroupShuffleSplit): no pattern in the test set was seen during training.

Encoding stays the dataset's own (1 = legitimate-like, -1 = phishing-like; label 1 = legitimate,
-1 = phishing); the extension's background.js converts its feature values to this encoding.
Outputs: frontend/model/classifier.json, frontend/model/testdata.json, frontend/model/forest_metrics.json
"""
import json
import os
import time

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupKFold, GroupShuffleSplit
from sklearn.tree import _tree

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ARFF = os.path.join(ROOT, "backend", "dataset", "dataset.arff")
OUT = os.path.join(ROOT, "frontend", "model")
COLUMNS = [0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 22]   # features the extension computes
SEED = 42


def load_arff(path):
    rows, in_data = [], False
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            if line.lower() == "@data":
                in_data = True
                continue
            if in_data:
                rows.append([int(v) for v in line.split(",")])
    data = np.array(rows)
    return data[:, COLUMNS], data[:, -1]


def tree_to_json(tree):
    t = tree.tree_

    def recurse(node):
        if t.feature[node] != _tree.TREE_UNDEFINED:
            return {"type": "split", "threshold": f"{t.feature[node]} <= {t.threshold[node]}",
                    "left": recurse(t.children_left[node]), "right": recurse(t.children_right[node])}
        value = t.value[node]
        value = (value / value.sum()).round(4)   # class shares at this leaf -> soft voting in randomforest.js
        return {"type": "leaf", "value": value.tolist()}
    return recurse(0)


def forest_to_json(forest):
    return {"n_features": int(forest.n_features_in_), "n_classes": int(forest.n_classes_),
            "classes": forest.classes_.tolist(), "n_outputs": int(forest.n_outputs_),
            "n_estimators": len(forest.estimators_),
            "estimators": [tree_to_json(e) for e in forest.estimators_]}


def scores(y, pred, prob):
    """Positive class = PHISHING (label -1)."""
    yp, pp = (y == -1).astype(int), (pred == -1).astype(int)
    tn, fp, fn, tp = confusion_matrix(yp, pp, labels=[0, 1]).ravel()
    return {"n": int(len(y)), "accuracy": round(accuracy_score(yp, pp), 4),
            "precision": round(precision_score(yp, pp), 4), "recall": round(recall_score(yp, pp), 4),
            "f1": round(f1_score(yp, pp), 4), "false_positive_rate": round(fp / (fp + tn), 4),
            "roc_auc": round(roc_auc_score(yp, prob), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}


def make_forest(leaf):
    return RandomForestClassifier(n_estimators=100, min_samples_leaf=leaf, random_state=SEED, n_jobs=-1)


def main():
    t0 = time.time()
    X, y = load_arff(ARFF)
    patterns = np.array([",".join(map(str, r)) for r in X])
    uniq = len(set(patterns))
    labels_per_pattern = {}
    for p, label in zip(patterns, y):
        labels_per_pattern.setdefault(p, set()).add(label)
    conflicting = sum(1 for s in labels_per_pattern.values() if len(s) > 1)
    print(f"{len(X)} rows, {uniq} distinct feature patterns, {conflicting} patterns appear with both labels")

    train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=SEED).split(X, y, patterns))
    Xtr, ytr, Xte, yte = X[train_idx], y[train_idx], X[test_idx], y[test_idx]

    best = None
    for leaf in (1, 2, 4):
        f1s = []
        for a, b in GroupKFold(n_splits=5).split(Xtr, ytr, patterns[train_idx]):
            m = make_forest(leaf).fit(Xtr[a], ytr[a])
            f1s.append(f1_score(ytr[b] == -1, m.predict(Xtr[b]) == -1))
        print(f"  min_samples_leaf={leaf}: grouped-CV F1 {np.mean(f1s):.4f}")
        if best is None or np.mean(f1s) > best[1] + 0.002:   # prefer the smaller forest unless clearly better
            best = (leaf, float(np.mean(f1s)))

    # Main honest estimate: 5-fold cross-validation over ALL rows, grouped by pattern.
    oof_pred, oof_prob = np.empty_like(y), np.zeros(len(y))
    for a, b in GroupKFold(n_splits=5).split(X, y, patterns):
        m = make_forest(best[0]).fit(X[a], y[a])
        oof_pred[b] = m.predict(X[b])
        oof_prob[b] = m.predict_proba(X[b])[:, list(m.classes_).index(-1)]
    cv_rows = scores(y, oof_pred, oof_prob)
    _, first = np.unique(patterns, return_index=True)
    cv_patterns = scores(y[first], oof_pred[first], oof_prob[first])

    forest = make_forest(best[0]).fit(Xtr, ytr)
    phish_col = list(forest.classes_).index(-1)
    prob = forest.predict_proba(Xte)[:, phish_col]
    honest = scores(yte, forest.predict(Xte), prob)

    # For comparison only: the original random row split (leaky - identical rows on both sides)
    from sklearn.model_selection import train_test_split
    a, b, c, d = train_test_split(X, y, test_size=0.3, random_state=0)
    leaky_model = RandomForestClassifier(n_estimators=100, random_state=SEED, n_jobs=-1).fit(a, c)
    leaky = scores(d, leaky_model.predict(b), leaky_model.predict_proba(b)[:, list(leaky_model.classes_).index(-1)])

    metrics = {
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "positive_class": "phishing (label -1)",
        "rows": int(len(X)), "distinct_patterns": uniq, "conflicting_patterns": conflicting,
        "model": f"RandomForest(n_estimators=100, min_samples_leaf={best[0]})",
        "grouped_cv_f1_model_selection": round(best[1], 4),
        "MAIN_grouped_5fold_cv_all_rows": cv_rows,
        "grouped_5fold_cv_each_pattern_once": cv_patterns,
        "single_test_split_unseen_patterns": honest,
        "for_comparison_old_random_split": leaky,
        "note": "Test patterns never occur in training. The old random split reuses identical rows and is optimistic.",
    }
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "classifier.json"), "w") as fh:
        json.dump(forest_to_json(forest), fh, separators=(",", ":"))
    with open(os.path.join(OUT, "testdata.json"), "w") as fh:
        json.dump({"X_test": Xte.tolist(), "y_test": yte.tolist()}, fh, separators=(",", ":"))
    with open(os.path.join(OUT, "forest_metrics.json"), "w") as fh:
        json.dump(metrics, fh, indent=2)
    print(f"MAIN grouped 5-fold CV (rows):  {json.dumps({k: cv_rows[k] for k in ('accuracy', 'precision', 'recall', 'f1', 'false_positive_rate')})}")
    print(f"Grouped CV, each pattern once:  {json.dumps({k: cv_patterns[k] for k in ('accuracy', 'precision', 'recall', 'f1', 'false_positive_rate')})}")
    print(f"Single test split (unseen): {json.dumps({k: honest[k] for k in ('accuracy', 'precision', 'recall', 'f1', 'false_positive_rate')})}")
    print(f"Old random split (leaky):      {json.dumps({k: leaky[k] for k in ('accuracy', 'precision', 'recall', 'f1')})}")
    print(f"Saved in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    main()
