"""Kumpulkan fitur halaman dari URL berlabel (isi situs, bukan hanya URL).

Pakai:
  python collect_pages.py data/labeled.csv -o data/page_features.csv

CSV masukan: kolom url,label (1 = judol, 0 = aman). Baris tanpa label atau URL dilewati.
Setiap URL diambil satu kali (halaman utama). Kegagalan dicatat, tidak dihentikan.
Fitur hanya berasal dari halaman publik yang bisa diakses.
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import content_analyzer as C                  # noqa: E402
from url_features import FEATURE_NAMES, numeric_row  # noqa: E402

PAGE_FIELDS = ['page_score', 'core_terms', 'ops_groups', 'scam_hits', 'critical', 'sensitive_fields',
               'forms', 'form_external', 'iframes', 'links', 'external_links', 'external_imgs',
               'visible_chars', 'hidden_text_chars', 'script_atob', 'script_document_write',
               'script_delayed_redirect', 'redirected', 'edu_context', 'text_length']


def page_features(url):
    html, info = C.fetch_page(url)
    page = C.parse_html(html, info['final_url'])
    content = C.score_content(url, page, info)
    host = C._host(url)
    base = C._base_domain(host)
    actions = page['forms']['actions']
    flags = page['script_flags']
    f = {
        'page_score': content['score'] or 0,
        'core_terms': len(content['core_terms']),
        'ops_groups': len(content['ops_groups']),
        'scam_hits': len(content['scam_hits']),
        'critical': len(content['critical']),
        'sensitive_fields': len(content['sensitive_fields']),
        'forms': page['forms']['count'],
        'form_external': sum(1 for a in actions if C._host(a) and C._base_domain(C._host(a)) != base),
        'iframes': len(page['iframes']),
        'links': len(page['links']),
        'external_links': sum(1 for l in page['links'] if C._host(l) and C._base_domain(C._host(l)) != base),
        'external_imgs': page.get('external_img_count', 0),
        'visible_chars': page['visible_chars'],
        'hidden_text_chars': len(page['hidden_text']),
        'script_atob': int(bool(flags.get('atob'))),
        'script_document_write': int(bool(flags.get('document_write'))),
        'script_delayed_redirect': int(bool(flags.get('delayed_redirect'))),
        'redirected': int(bool(content.get('redirect_target')) or bool(info.get('redirects'))),
        'edu_context': int(bool(content.get('edu_context'))),
        'text_length': content['text_length'],
    }
    return f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('data')
    ap.add_argument('-o', '--out', default='page_features.csv')
    args = ap.parse_args()
    os.environ.setdefault('SENTINEL_ALLOW_PRIVATE', '0')
    rows, skipped = [], []
    with open(args.data, newline='', encoding='utf-8-sig') as fh:
        for rec in csv.DictReader(fh):
            url = (rec.get('url') or '').strip()
            label = (rec.get('label') or '').strip()
            if not url or label not in ('0', '1'):
                continue
            try:
                feats = page_features(url)
            except ValueError as e:
                skipped.append((url, str(e)))
                continue
            # Fitur URL juga disertakan agar model memakai keduanya.
            url_vec = dict(zip(['u_' + n for n in FEATURE_NAMES], numeric_row(url)))
            rows.append({'url': url, 'label': int(label), **feats, **url_vec})
    if not rows:
        raise SystemExit('Tidak ada halaman yang berhasil diambil.')
    with open(args.out, 'w', newline='', encoding='utf-8') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f'{len(rows)} halaman dicatat ke {args.out}; dilewati {len(skipped)}')
    for u, why in skipped[:20]:
        print(f'  dilewati: {u}  ({why})')


if __name__ == '__main__':
    main()
