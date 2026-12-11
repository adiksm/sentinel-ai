"""
Mengukur akurasi Sentinel pada data berlabel, dengan pemisahan data uji.

Pakai:
  python uji_akurasi/uji_akurasi.py data.csv --url-only            # tanpa internet, hanya skor URL
  python uji_akurasi/uji_akurasi.py data.csv --live --deep         # ambil situs langsung (URL + isi)
  python uji_akurasi/uji_akurasi.py data.csv --live --hard hard.csv  # tambahkan kasus sulit

CSV berkolom:  url,label[,html_file]   (label: 1 = judol, 0 = aman)

Aturan:
 - Data dibagi bertingkat (stratified) menjadi bagian TUNING (ambang dipilih di sini)
   dan bagian UJI (angka akhir dilaporkan di sini). Pemisahan memakai --seed yang tetap.
 - Ambang batas HANYA dipilih dari bagian tuning, lalu diterapkan ke bagian uji.
 - Berkas --hard berisi kasus sulit (situs kecil, berita tentang judi, situs pemerintah
   yang diretas, halaman yang hanya tampil judi setelah login). Berkas ini selalu masuk
   bagian uji dan tidak dipakai untuk memilih ambang.
"""
import csv, os, random, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from app import score_url                     # noqa: E402
import content_analyzer as C                  # noqa: E402

THRESHOLDS = list(range(20, 81, 5))

def metrics(y, pred):
    tp = sum(1 for a, b in zip(y, pred) if a and b); fp = sum(1 for a, b in zip(y, pred) if not a and b)
    tn = sum(1 for a, b in zip(y, pred) if not a and not b); fn = sum(1 for a, b in zip(y, pred) if a and not b)
    n = max(len(y), 1)
    acc = (tp + tn) / n; pr = tp / max(tp + fp, 1); rc = tp / max(tp + fn, 1)
    f1 = 2 * pr * rc / max(pr + rc, 1e-9)
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, acc=acc, prec=pr, rec=rc, f1=f1, n=len(y))

def load(path, base, live, deep, url_only):
    rows = []
    for r in csv.DictReader(open(path, encoding='utf-8-sig')):
        url = (r.get('url') or '').strip()
        if not url or not (r.get('label') or '').strip():
            continue
        label = int(r['label'])
        up, ur, wl = score_url(url)
        row = dict(url=url, y=label, url_s=up, content_s=None, final=None, conf=None)
        if not url_only:
            hf = (r.get('html_file') or '').strip()
            if hf:
                page = C.parse_html(open(os.path.join(base, hf), encoding='utf-8').read(), url)
                res = C.analyze(url, up, ur, wl, page, url_scorer=lambda u: score_url(u)[0], deep=False)
            elif live:
                res = C.analyze(url, up, ur, wl, None, url_scorer=lambda u: score_url(u)[0], deep=deep)
            else:
                res = None
            if res:
                row.update(content_s=res['content_score'], final=res['percentage'], conf=res['confidence'])
        rows.append(row)
    return rows

def stratified_split(rows, test_frac, seed):
    rng = random.Random(seed)
    tune, test = [], []
    for label in (0, 1):
        group = [r for r in rows if r['y'] == label]
        rng.shuffle(group)
        k = round(len(group) * test_frac)
        test += group[:k]; tune += group[k:]
    return tune, test

def methods(url_only, has_content):
    m = [('URL saja', 'url_s')]
    if not url_only and has_content:
        m += [('Isi situs saja', 'content_s'), ('Gabungan (final)', 'final')]
    return m

def best_threshold(tune, key):
    best = None
    for t in THRESHOLDS:
        rows = [r for r in tune if r.get(key) is not None]
        if not rows: return None
        m = metrics([r['y'] for r in rows], [(r[key] > t) for r in rows])
        if best is None or m['f1'] > best[1]: best = (t, m['f1'])
    return best[0]

def report(title, rows, key, t):
    rows = [r for r in rows if r.get(key) is not None]
    if not rows: return
    m = metrics([r['y'] for r in rows], [r[key] > t for r in rows])
    print(f'  {title:<22} ambang {t:>3}%  n={m["n"]:<4} akurasi {m["acc"]:>6.1%}  presisi {m["prec"]:>6.1%}  '
          f'recall {m["rec"]:>6.1%}  F1 {m["f1"]:.2f}   TP {m["tp"]} FP {m["fp"]} TN {m["tn"]} FN {m["fn"]}')

def main():
    args = sys.argv[1:]
    def opt(name, default):
        if name in args:
            return args[args.index(name) + 1]
        return default
    url_only = '--url-only' in args
    live, deep = '--live' in args, '--deep' in args
    test_frac = float(opt('--split', '0.3'))
    seed = int(opt('--seed', '42'))
    hard_path = opt('--hard', None)
    skip = {opt('--split', None), opt('--seed', None), opt('--hard', None)}
    paths = [a for a in args if not a.startswith('--') and a not in skip]
    path = paths[0] if paths else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset_contoh.csv')
    base = os.path.dirname(os.path.abspath(path))

    rows = load(path, base, live, deep, url_only)
    hard = load(hard_path, os.path.dirname(os.path.abspath(hard_path)), live, deep, url_only) if hard_path else []
    tune, test = stratified_split(rows, test_frac, seed)
    has_content = any(r['content_s'] is not None for r in rows)

    print(f'\nData: {len(rows)} contoh ({sum(r["y"] for r in rows)} judol, {len(rows) - sum(r["y"] for r in rows)} aman)')
    print(f'Pemisahan: tuning {len(tune)}, uji {len(test)} (stratified, seed {seed}, uji {test_frac:.0%})')
    if hard:
        print(f'Kasus sulit: {len(hard)} (hanya di bagian uji)')
    if url_only:
        print('Mode: URL saja (tanpa mengambil halaman)')
    elif not has_content:
        print('PERINGATAN: isi halaman tidak diukur. Jalankan dengan --live atau sertakan html_file.')

    test_all = test + hard
    for name, key in methods(url_only, has_content):
        t = best_threshold(tune, key)
        if t is None: continue
        print(f'\n[{name}] ambang dipilih dari data tuning: {t}%')
        report('bagian uji', test, key, t)
        if hard:
            report('kasus sulit', hard, key, t)
        report('uji + sulit (gabung)', test_all, key, t)
        report('pada ambang 50% (acuan)', test_all, key, 50)

    key = 'final' if has_content else 'url_s'
    errs = [r for r in test_all if r.get(key) is not None and (r[key] > 50) != bool(r['y'])]
    print(f'\nSalah klasifikasi pada bagian uji, ambang 50%: {len(errs)}')
    for r in errs[:40]:
        kind = 'FALSE NEGATIVE' if r['y'] else 'FALSE POSITIVE'
        print(f'  {kind:<15} skor={r[key]:.0f}  {r["url"]}')

if __name__ == '__main__':
    main()
