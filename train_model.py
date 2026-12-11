"""Latih model Sentinel v2.0 (pipeline fitur numerik + TF-IDF char n-gram -> RandomForest terkalibrasi).

Pemakaian:
  python train_model.py data/dataset.csv              -> model_judol_v2.pkl (data nyata)
  python train_model.py --demo --out model_demo.pkl   -> DATA SINTETIS, hanya untuk menguji alur

Format CSV: kolom `url` dan `label` (1 = judol/penipuan, 0 = aman). Kolom lain diabaikan.
Pemisahan data dikelompokkan per domain agar domain yang sama tidak muncul di latih dan uji.
"""
import argparse
import csv
import json
import os
import random
import warnings

warnings.filterwarnings('ignore')

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import sklearn  # noqa: E402
from sklearn.calibration import CalibratedClassifierCV  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score,  # noqa: E402
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit  # noqa: E402
from sklearn.pipeline import FeatureUnion, Pipeline  # noqa: E402
from sklearn.preprocessing import FunctionTransformer, StandardScaler  # noqa: E402

from url_features import (FEATURE_NAMES, FEATURE_VERSION, host_parts, numeric_matrix,  # noqa: E402
                          split_url)

MIN_RELIABLE_ROWS = 2000


def build_pipeline(n_samples, seed=42, kind='ens'):
    """kind='ens': rata-rata regresi logistik + RandomForest terkalibrasi (default).
    kind='lr' atau 'rf': satu model saja (pembanding)."""
    if kind == 'ens':
        from sentinel_model import EnsembleModel, build_members
        return EnsembleModel(build_members(n_samples, seed))
    from sentinel_model import build_members
    members = build_members(n_samples, seed)
    return members[0][1] if kind == 'lr' else members[1][1]


def group_of(url):
    host, _ = split_url(url)
    _, tld, label, _ = host_parts(host)
    return f'{label}.{tld}' if label else (host or url)


def load_rows(path):
    rows, seen = [], set()
    with open(path, newline='', encoding='utf-8') as fh:
        for rec in csv.DictReader(fh):
            url = (rec.get('url') or '').strip()
            label = (rec.get('label') or '').strip()
            if not url or label not in ('0', '1') or url in seen:
                continue
            seen.add(url)
            rows.append((url, int(label)))
    return rows


def make_demo_rows(n, seed=7):
    """DATA SINTETIS: hanya untuk memastikan pipeline berjalan. Bukan ukuran akurasi nyata."""
    rnd = random.Random(seed)
    judi = ['slot', 'gacor', 'togel', 'maxwin', 'judi', 'casino', 'sbobet', 'poker', 'jackpot']
    tlds_bad = ['xyz', 'vip', 'top', 'site', 'online', 'click']
    tlds_ok = ['com', 'net', 'id', 'org', 'co.id', 'ac.id', 'go.id']
    words = ['toko', 'berita', 'kopi', 'sekolah', 'resep', 'rumah', 'belajar', 'wisata', 'olahraga', 'musik',
             'buku', 'kesehatan', 'pasar', 'teknik', 'kampus', 'pemerintah', 'layanan', 'jurnal']
    rows = []
    half = n // 2
    for _ in range(half):
        rnd_name = ''.join(rnd.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(rnd.randint(4, 9)))
        name = rnd.choice([rnd_name + rnd.choice(judi), rnd.choice(judi) + str(rnd.randint(1, 999)),
                           rnd.choice(judi) + '-' + rnd.choice(judi) + rnd.choice(['88', '99', '777', ''])])
        url = f'https://{name}.{rnd.choice(tlds_bad + tlds_ok[:2])}/{rnd.choice(["daftar", "login", "promo", "slot"])}'
        rows.append((url, 1))
    for _ in range(n - half):
        name = rnd.choice(words) + rnd.choice(['', '-' + rnd.choice(words), str(rnd.randint(1, 99))])
        tld = rnd.choice(tlds_ok)
        path = rnd.choice(['', '/berita/' + rnd.choice(words), '/artikel/' + rnd.choice(words) + '-' + rnd.choice(words)])
        rows.append((f'https://{name}.{tld}{path}', 0))
    rnd.shuffle(rows)
    return rows


def evaluate(pipe, X, y):
    proba = pipe.predict_proba(X)[:, 1]
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    metrics = {
        'n_test': len(y),
        'accuracy': round(accuracy_score(y, pred), 4),
        'precision_judol': round(precision_score(y, pred, zero_division=0), 4),
        'recall_judol': round(recall_score(y, pred, zero_division=0), 4),
        'f1_judol': round(f1_score(y, pred, zero_division=0), 4),
        'false_positive_rate': round(fp / max(fp + tn, 1), 4),
        'roc_auc': round(roc_auc_score(y, proba), 4) if len(set(y)) > 1 else None,
        'brier_score': round(brier_score_loss(y, proba), 4),
        'confusion_matrix': {'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)},
    }
    return metrics


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('data', nargs='?', help='CSV dengan kolom url,label')
    ap.add_argument('--demo', action='store_true', help='pakai data sintetis (uji alur saja)')
    ap.add_argument('--rows', type=int, default=4000, help='jumlah baris sintetis untuk --demo')
    ap.add_argument('--out', default='model_judol_v2.pkl')
    ap.add_argument('--test-size', type=float, default=0.2)
    ap.add_argument('--seed', type=int, default=42)
    ap.add_argument('--model', choices=['ens', 'lr', 'rf'], default='ens')
    args = ap.parse_args()

    if args.demo:
        rows = make_demo_rows(args.rows)
        if args.out == 'model_judol_v2.pkl':
            args.out = 'model_demo.pkl'
    elif args.data:
        rows = load_rows(args.data)
    else:
        ap.error('berikan path CSV atau gunakan --demo')

    labels = [y for _, y in rows]
    if len(rows) < 50 or len(set(labels)) < 2:
        raise SystemExit('Data terlalu sedikit atau hanya satu kelas. Butuh contoh judol DAN aman.')
    counts = {0: labels.count(0), 1: labels.count(1)}
    print(f'Data: {len(rows)} baris | aman={counts[0]} judol={counts[1]}')
    if len(rows) < MIN_RELIABLE_ROWS and not args.demo:
        print(f'PERINGATAN: data < {MIN_RELIABLE_ROWS} baris; metrik tidak andal.')
    if counts[0] < 3 or counts[1] < 3:
        raise SystemExit('Setiap kelas minimal 3 contoh (dibutuhkan kalibrasi).')

    X = [u for u, _ in rows]
    y = labels
    groups = [group_of(u) for u in X]
    splitter = GroupShuffleSplit(n_splits=1, test_size=args.test_size, random_state=args.seed)
    tr, te = next(splitter.split(X, y, groups))
    X_tr = [X[i] for i in tr]
    y_tr = [y[i] for i in tr]
    X_te = [X[i] for i in te]
    y_te = [y[i] for i in te]

    pipe = build_pipeline(len(X_tr), seed=args.seed, kind=args.model)
    pipe.fit(X_tr, y_tr)
    metrics = evaluate(pipe, X_te, y_te)

    importances = {}
    try:
        if args.model == 'ens':
            clf = pipe.lr_member.named_steps['clf']
            imp = np.abs(clf.coef_[0][:len(FEATURE_NAMES)])
        elif args.model == 'lr':
            imp = np.abs(pipe.named_steps['clf'].coef_[0][:len(FEATURE_NAMES)])
        else:
            imp = pipe.named_steps['clf'].calibrated_classifiers_[0].estimator.feature_importances_[:len(FEATURE_NAMES)]
        importances = {name: round(float(v), 4) for name, v in sorted(zip(FEATURE_NAMES, imp), key=lambda x: -x[1])}
    except (AttributeError, IndexError):
        pass
    metrics['numeric_feature_importance'] = importances

    bundle = {
        'pipeline': pipe,
        'version': '2.1',
        'model_kind': args.model,
        'feature_version': FEATURE_VERSION,
        'feature_names': FEATURE_NAMES,
        'sklearn_version': sklearn.__version__,
        'trained_rows': len(X_tr),
        'synthetic': bool(args.demo),
        'metrics': metrics,
    }
    joblib.dump(bundle, args.out)
    meta_path = os.path.splitext(args.out)[0] + '.metrics.json'
    with open(meta_path, 'w', encoding='utf-8') as fh:
        json.dump({'out': args.out, 'synthetic': bundle['synthetic'], 'sklearn': sklearn.__version__,
                   'rows_total': len(rows), 'rows_train': len(X_tr), 'rows_test': len(X_te), 'metrics': metrics},
                  fh, indent=2, ensure_ascii=False)

    print(json.dumps(metrics, indent=2, ensure_ascii=False))
    print(f'Model disimpan: {args.out}')
    print(f'Metrik disimpan: {meta_path}')
    if bundle['synthetic']:
        print('CATATAN: model ini dilatih dengan DATA SINTETIS. Jangan dipakai untuk memblokir situs nyata.')


if __name__ == '__main__':
    main()
