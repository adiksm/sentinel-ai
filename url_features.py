"""Fitur URL Sentinel v2.0, dipakai bersama oleh train_model.py dan app.py.

Satu sumber kebenaran: fitur saat pelatihan dan saat inferensi selalu identik
(mencegah training/serving skew). Hanya memakai pustaka standar + numpy.
"""
import ipaddress
import math
import re
import unicodedata
import urllib.parse

import numpy as np

FEATURE_VERSION = '2.0'
FEATURE_NAMES = [
    'url_length', 'hostname_length', 'path_length', 'digit_count', 'digit_ratio', 'symbol_count',
    'subdomain_depth', 'domain_hyphens', 'domain_entropy', 'is_ip', 'risky_tld', 'keyword_hits',
]

# Kata judi yang khas: dicocokkan sebagai bagian dari teks.
STRONG_TERMS = ('slot', 'gacor', 'judol', 'togel', 'maxwin', 'sbobet', 'casino', 'kasino')
# Kata pendek/umum: wajib batas kata (\b) agar tidak salah deteksi.
WEAK_TERMS = ('judi', 'bet', 'poker', 'jackpot', 'zeus', 'scatter', 'depo', 'wd', '88', 'otp', 'pin')
# Frasa penipuan Indonesia: wajib batas kata.
SCAM_TERMS = ('dana kaget', 'klaim saldo', 'tarif transaksi', 'blokir rekening', 'blokir sementara',
              'undian', 'cek resi', 'e tilang', 'aktivasi m banking')
RISKY_TLDS = frozenset(('xyz', 'top', 'site', 'online', 'club', 'win', 'vip', 'icu', 'click', 'fun', 'live'))
# Domain resmi (dicocokkan sebagai akhiran hostname, bukan substring URL).
SAFE_DOMAINS = ('go.id', 'ac.id', 'sch.id', 'google.com')
_CC_SECOND_LEVEL = frozenset(('co', 'go', 'ac', 'or', 'sch', 'web', 'my', 'net', 'com'))

_WORD_RX = {t: re.compile(r'\b' + re.escape(t) + r'\b') for t in WEAK_TERMS + SCAM_TERMS}
_SCHEME_RX = re.compile(r'^[a-z][a-z0-9+.-]*://', re.I)
_IPV4_RX = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')


def normalize(text):
    """Buka persen-encoding (maks 2 lapis), NFKC, huruf kecil."""
    s = str(text or '').strip()
    for _ in range(2):
        try:
            decoded = urllib.parse.unquote(s)
        except ValueError:
            break
        if decoded == s:
            break
        s = decoded
    return unicodedata.normalize('NFKC', s).lower()


def _with_scheme(url):
    s = str(url or '').strip()
    return s if _SCHEME_RX.match(s) else 'http://' + s


def split_url(url):
    """Kembalikan (hostname, path) dalam huruf kecil. Tidak pernah melempar exception."""
    try:
        p = urllib.parse.urlsplit(_with_scheme(url))
        return (p.hostname or '').lower(), p.path or ''
    except ValueError:
        return '', ''


def host_parts(host):
    """Pecah hostname: (labels, tld, label_domain, subdomain_depth)."""
    h = str(host or '').lower()
    if h.startswith('www.'):
        h = h[4:]
    labels = [x for x in h.split('.') if x]
    n = len(labels)
    tld = labels[-1] if n else ''
    two_part = n >= 3 and len(tld) == 2 and labels[-2] in _CC_SECOND_LEVEL
    reg = 3 if two_part else 2
    label = labels[n - reg] if n >= reg else (labels[0] if labels else '')
    return labels, tld, label, max(0, n - reg)


def shannon_entropy(s):
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_ip_host(host):
    if not host:
        return False
    if _IPV4_RX.match(host) or ':' in host:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False
    return False


def is_safe_host(host):
    """True bila hostname sama dengan domain resmi atau berakhiran '.<domain resmi>'."""
    host = (host or '').lower()
    return any(host == d or host.endswith('.' + d) for d in SAFE_DOMAINS)


def keyword_stats(url):
    """Kata kunci yang ditemukan pada URL. 'count' adalah jumlah kemunculan (untuk fitur)."""
    norm = normalize(url)
    spaced = re.sub(r'[^a-z0-9]+', ' ', norm)
    strong = [t for t in STRONG_TERMS if t in norm]
    weak = [t for t in WEAK_TERMS if _WORD_RX[t].search(spaced)]
    scam = [t for t in SCAM_TERMS if _WORD_RX[t].search(spaced)]
    count = sum(norm.count(t) for t in STRONG_TERMS)
    count += sum(len(_WORD_RX[t].findall(spaced)) for t in WEAK_TERMS + SCAM_TERMS)
    return {'strong': strong, 'weak': weak, 'scam': scam, 'count': count}


def numeric_row(url):
    """12 fitur struktural (urutan sesuai FEATURE_NAMES)."""
    raw = str(url or '').strip()
    host, path = split_url(raw)
    _, tld, label, depth = host_parts(host)
    length = len(raw)
    digits = sum(c.isdigit() for c in raw)
    body = _SCHEME_RX.sub('', raw)
    symbols = len(re.findall(r'[^a-zA-Z0-9./\-?=&]', body))
    return [
        float(length),
        float(len(host)),
        float(len(path)),
        float(digits),
        digits / max(length, 1),
        float(symbols),
        float(depth),
        float(label.count('-')),
        shannon_entropy(label.replace('-', '')),
        1.0 if is_ip_host(host) else 0.0,
        1.0 if tld in RISKY_TLDS else 0.0,
        float(keyword_stats(raw)['count']),
    ]


def numeric_matrix(urls):
    """Dipakai oleh FunctionTransformer di pipeline (harus fungsi level modul agar bisa di-pickle)."""
    return np.array([numeric_row(u) for u in urls], dtype=float)


def explain(url):
    """Penjelasan per fitur untuk ditampilkan ke pengguna. Hanya fitur yang 'flag' yang berarti bermasalah."""
    row = numeric_row(url)
    host, _ = split_url(url)
    _, tld, label, _ = host_parts(host)
    bare_len = len(label.replace('-', ''))
    items = []

    def add(name, flag, note):
        items.append({'feature': name, 'value': round(row[FEATURE_NAMES.index(name)], 3), 'flag': bool(flag), 'note': note})

    add('url_length', row[0] >= 75, 'URL sangat panjang.' if row[0] >= 75 else 'Panjang URL normal.')
    add('digit_ratio', row[4] >= 0.3, 'Banyak angka pada URL.' if row[4] >= 0.3 else 'Rasio angka normal.')
    add('symbol_count', row[5] >= 6, 'Banyak simbol tidak biasa.' if row[5] >= 6 else 'Simbol normal.')
    add('subdomain_depth', row[6] >= 3, 'Subdomain terlalu dalam.' if row[6] >= 3 else 'Kedalaman subdomain normal.')
    add('domain_hyphens', row[7] >= 3, 'Banyak tanda hubung pada nama domain.' if row[7] >= 3 else 'Tanda hubung normal.')
    add('domain_entropy', row[8] >= 3.3 and bare_len >= 10,
        'Nama domain tampak acak (kemungkinan domain sekali pakai).' if row[8] >= 3.3 and bare_len >= 10
        else 'Nama domain tidak tampak acak.')
    add('is_ip', row[9] == 1, 'Memakai alamat IP, bukan nama domain.' if row[9] == 1 else 'Memakai nama domain.')
    add('risky_tld', row[10] == 1, f'Ekstensi .{tld} sering dipakai situs judi/penipuan.' if row[10] == 1
        else 'Ekstensi domain umum.')
    add('keyword_hits', row[11] > 0, 'Mengandung kata kunci judi/penipuan.' if row[11] > 0 else 'Tanpa kata kunci judi.')
    return items
