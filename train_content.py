"""Latih model dari fitur halaman (keluaran collect_pages.py).

Pakai:
  python train_content.py data/page_features.csv -o model_content.pkl

Pemisahan data dikelompokkan per domain agar situs yang sama tidak muncul di latih dan uji.
Model ini BELUM dipakai server; ia dibuat untuk diuji dulu dengan data berlabel nyata.
"""
import argparse
import csv
import json
import os
import random
import sys
import warnings

warnings.filterwarnings('ignore')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import joblib                                                   # noqa: E402
import numpy as np                                              # noqa: E402
from sklearn.ensemble import RandomForestClassifier             # noqa: E402
from sklearn.linear_model import LogisticRegression             # noqa: E402
from sklearn.metrics import accuracy_score, recall_score, precision_score, roc_auc_score  # noqa: E402
from sklearn.pipeline import Pipeline                           # noqa: E402
from sklearn.preprocessing import StandardScaler                # noqa: E402
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold  # noqa: E402

from collect_pages import PAGE_FIELDS                           # noqa: E402
from url_features import FEATURE_NAMES, split_url, host_parts   # noqa: E402


def group_of(url):
    host, _ = split_url(url)
    _, tld, label, _ = host_parts(host)
    return f'{label}.{tld}' if label else (host or url)


def build(kind, seed):
    if kind == 'rf':
        clf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight='balanced',
                                     random_state=seed, n_jobs=-1)
        return Pipeline([('scale', StandardScaler()), ('clf', clf)])
    return Pipeline([('scale', StandardScaler()),
                     ('clf', LogisticRegression(C=1.0, class_weight='balanced', max_iter=3000))])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('data')
    ap.add_argument('-o', '--out', default='model_content.pkl')
    ap.add_argument('--model', choices=['lr', 'rf'], default='lr')
    ap.add_argument('--seed', type=int, default=42)
    args = ap.parse_args()

    rows = list(csv.DictReader(open(args.data, encoding='utf-8')))
    cols = PAGE_FIELDS + ['u_' + n for n in FEATURE_NAMES]
    X = np.array([[float(r[c]) for c in cols] for r in rows])
    y = np.array([int(r['label']) for r in rows])
    groups = np.array([group_of(r['url']) for r in rows])
    if len(rows) < 20 or len(set(y)) < 2:
        raise SystemExit('Butuh minimal 20 halaman dengan contoh judol DAN aman.')

    # Validasi silang per domain, untuk angka yang bisa dipercaya.
    n_splits = min(5, int(min(np.bincount(y))))
    n_groups = len(set(groups))
    if n_groups >= n_splits:
        folds = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=args.seed).split(X, y, groups)
        split_note = 'per domain'
    else:
        print(f'PERINGATAN: hanya {n_groups} domain; validasi memakai pemisahan biasa (bukan per domain).')
        folds = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=args.seed).split(X, y)
        split_note = 'stratified (not grouped)'
    accs, recs, precs, aucs = [], [], [], []
    for tr, te in folds:
        m = build(args.model, args.seed).fit(X[tr], y[tr])
        p = m.predict_proba(X[te])[:, 1]
        pred = (p >= 0.5).astype(int)
        accs.append(accuracy_score(y[te], pred)); recs.append(recall_score(y[te], pred))
        precs.append(precision_score(y[te], pred, zero_division=0)); aucs.append(roc_auc_score(y[te], p))
    report = {'rows': len(rows), 'judol': int(y.sum()), 'aman': int(len(y) - y.sum()), 'folds': n_splits,
              'cv_accuracy': round(float(np.mean(accs)), 4), 'cv_recall': round(float(np.mean(recs)), 4),
              'cv_precision': round(float(np.mean(precs)), 4), 'cv_auc': round(float(np.mean(aucs)), 4),
              'model': args.model, 'split': split_note, 'features': cols}
    final = build(args.model, args.seed).fit(X, y)
    joblib.dump({'pipeline': final, 'columns': cols, 'version': 'content-1', 'metrics': report}, args.out)
    with open(os.path.splitext(args.out)[0] + '.metrics.json', 'w', encoding='utf-8') as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print('PERINGATAN: angka ini hanya dapat dipercaya bila data berlabel nyata dan cukup banyak (ratusan per kelas).')


if __name__ == '__main__':
    main()
