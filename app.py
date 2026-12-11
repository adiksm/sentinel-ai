"""Sentinel v2.0 - server AI (Flask).

Endpoint:
  GET  /health    status & versi model
  POST /predict   skor dari struktur URL (kompatibel dengan v1)
  POST /analyze   skor URL + isi situs (+ pemindaian mendalam, cloaking, pola kritis)

Konfigurasi (variabel lingkungan, opsional):
  SENTINEL_MODEL=path/ke/model.pkl       default: model_judol_v2.pkl
  SENTINEL_ALLOW_SYNTHETIC=1             izinkan model hasil --demo (hanya untuk uji alur)
  SENTINEL_ALLOW_PRIVATE=1               izinkan alamat lokal sebagai target (uji lokal saja)
  SENTINEL_ORIGINS=http://x:port,...     origin web tambahan yang boleh memanggil API
  SENTINEL_DEBUG=1                       mode debug Flask (jangan dipakai di produksi)
"""
import os
import re
import warnings

warnings.filterwarnings('ignore')

import joblib  # noqa: E402
from flask import Flask, jsonify, make_response, request  # noqa: E402

from content_analyzer import analyze  # noqa: E402
from url_features import (FEATURE_NAMES, FEATURE_VERSION, explain, is_safe_host,  # noqa: E402
                          keyword_stats, split_url)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_V2 = os.environ.get('SENTINEL_MODEL', os.path.join(BASE_DIR, 'model_judol_v2.pkl'))
MODEL_V1 = os.path.join(BASE_DIR, 'model_judol.pkl')
MAX_URL = 2048

DEFAULT_ORIGINS = {'http://127.0.0.1:5000', 'http://localhost:5000',
                   'http://127.0.0.1:5500', 'http://localhost:5500'}
ALLOWED_ORIGINS = DEFAULT_ORIGINS | {o.strip() for o in os.environ.get('SENTINEL_ORIGINS', '').split(',') if o.strip()}

app = Flask(__name__)

# ----------------------------------------------------------------------------
# Model
# ----------------------------------------------------------------------------
V1_KEYWORDS = ['slot', 'gacor', 'judol', 'bet', 'judi', 'depo', 'wd', 'jackpot', 'maxwin', 'togel', 'poker', '88', 'zeus', 'scatter']
ENGINE, BUNDLE, MODEL_VERSION = None, None, None


def legacy_features(url):
    """Fitur 5 dimensi model v1 (hanya untuk model_judol.pkl lama)."""
    url_str = str(url).lower()
    length = len(url_str)
    num_digits = sum(c.isdigit() for c in url_str)
    num_symbols = sum(not c.isalnum() for c in url_str)
    keyword_count = sum(1 for word in V1_KEYWORDS if word in url_str)
    has_ip = 1 if any(part.isdigit() for part in url_str.split('.')) and len(url_str.split('.')) == 4 else 0
    return [length, num_digits, num_symbols, keyword_count, has_ip]


def load_engine():
    global ENGINE, BUNDLE, MODEL_VERSION
    if os.path.exists(MODEL_V2):
        bundle = joblib.load(MODEL_V2)
        if bundle.get('feature_version') != FEATURE_VERSION:
            raise RuntimeError(f"Versi fitur model ({bundle.get('feature_version')}) tidak cocok dengan server ({FEATURE_VERSION}). "
                               'Latih ulang dengan train_model.py.')
        if bundle.get('synthetic') and os.environ.get('SENTINEL_ALLOW_SYNTHETIC') != '1':
            raise RuntimeError('Model ini dilatih dengan data SINTETIS (--demo). Latih dengan data nyata, '
                               'atau set SENTINEL_ALLOW_SYNTHETIC=1 hanya untuk uji alur.')
        BUNDLE, ENGINE, MODEL_VERSION = bundle, 'v2', bundle.get('version', '2.0')
    elif os.path.exists(MODEL_V1):
        BUNDLE, ENGINE, MODEL_VERSION = joblib.load(MODEL_V1), 'v1-legacy', '1.x'
        print('[Sentinel] model_judol_v2.pkl tidak ditemukan; memakai model v1 lama (fitur terbatas).')
    else:
        raise RuntimeError('Tidak ada model. Jalankan train_model.py terlebih dahulu.')


load_engine()


def model_probability(url):
    if ENGINE == 'v2':
        return float(BUNDLE['pipeline'].predict_proba([url])[0][1] * 100)
    return float(BUNDLE.predict_proba([legacy_features(url)])[0][1] * 100)


def score_probability(url):
    """Skor persen akhir (model + penalti kata kunci + domain resmi). Dipakai juga oleh analisis tautan turunan."""
    host, _ = split_url(url)
    prob = model_probability(url)
    kw = keyword_stats(url)
    if kw['strong'] or kw['weak'] or kw['scam']:
        prob += 35.0
    whitelisted = is_safe_host(host)
    # Domain resmi hanya diringankan bila tidak ada kata judi/penipuan pada URL (mencegah 'google.com.slot-...').
    if whitelisted and not (kw['strong'] or kw['scam']):
        prob *= 0.1
    return max(0.0, min(prob, 99.1)), whitelisted


def score_url(url):
    """Kembalikan (persen, alasan, whitelisted, penjelasan_fitur)."""
    prob, whitelisted = score_probability(url)
    kw = keyword_stats(url)
    reasons = []
    if kw['strong'] or kw['weak'] or kw['scam']:
        found = (kw['strong'] + kw['weak'] + kw['scam'])[:5]
        reasons.append('Mengandung kata kunci terlarang/mencurigakan (' + ', '.join(found) + ').')
    expl = explain(url) if ENGINE == 'v2' else []
    for item in expl:
        if item['flag'] and item['feature'] != 'keyword_hits':
            reasons.append(item['note'])
    if whitelisted and not reasons:
        reasons = ['Tautan menggunakan domain resmi lembaga negara/pendidikan terverifikasi.']
    if not reasons:
        reasons.append('Struktur URL bersih dan menggunakan format yang wajar.' if prob <= 50
                       else 'Pola struktur URL terindikasi mirip dengan riwayat situs ilegal yang dipelajari AI.')
    return prob, reasons, whitelisted, expl


# ----------------------------------------------------------------------------
# CORS (tanpa paket tambahan): hanya origin yang diizinkan
# ----------------------------------------------------------------------------
def _origin_allowed(origin):
    return bool(origin) and (origin.startswith('chrome-extension://') or origin in ALLOWED_ORIGINS)


@app.before_request
def _preflight():
    if request.method == 'OPTIONS':
        return make_response('', 204)


@app.after_request
def _cors(resp):
    origin = request.headers.get('Origin', '')
    if _origin_allowed(origin):
        resp.headers['Access-Control-Allow-Origin'] = origin
        resp.headers['Vary'] = 'Origin'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        resp.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        resp.headers['Access-Control-Max-Age'] = '600'
    return resp


# ----------------------------------------------------------------------------
# Endpoint
# ----------------------------------------------------------------------------
def _clean_url(raw):
    s = str(raw or '').strip()
    if not s:
        return None, 'URL kosong'
    if len(s) > MAX_URL:
        return None, 'URL terlalu panjang'
    if not re.match(r'^[a-z][a-z0-9+.-]*://', s, re.I):
        s = 'http://' + s
    return s, None


@app.get('/health')
def health():
    return jsonify({'status': 'ok', 'engine': ENGINE, 'model_version': MODEL_VERSION, 'feature_version': FEATURE_VERSION})


@app.post('/predict')
def predict():
    """Pemindaian cepat: hanya struktur URL."""
    data = request.get_json(silent=True) or {}
    url, err = _clean_url(data.get('url'))
    if err:
        return jsonify({'error': err}), 400
    prob, reasons, _, _ = score_url(url)
    return jsonify({'percentage': round(prob, 1), 'reasons': reasons, 'engine': ENGINE})


@app.post('/analyze')
def analyze_route():
    """Pemindaian mendalam: URL + isi situs.
    Body: {"url": "...", "page": {...} (opsional, dari ekstensi), "deep": true|false}"""
    data = request.get_json(silent=True) or {}
    url, err = _clean_url(data.get('url'))
    if err:
        return jsonify({'error': err}), 400
    page = data.get('page') if isinstance(data.get('page'), dict) else None
    deep = bool(data.get('deep', True))
    url_prob, url_reasons, whitelisted, expl = score_url(url)
    res = analyze(url, url_prob, url_reasons, whitelisted, page,
                  url_scorer=lambda u: score_probability(u)[0], deep=deep)
    res['feature_explanations'] = expl
    res['engine'] = ENGINE
    return jsonify(res)


@app.errorhandler(Exception)
def _internal(e):
    app.logger.exception('Kesalahan internal')
    return jsonify({'error': 'Kesalahan internal server'}), 500


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=os.environ.get('SENTINEL_DEBUG') == '1')
