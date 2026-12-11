"""Sentinel v2.0 - analisis ISI halaman web (hanya pustaka standar Python + url_features).

Alur:
  1. Ambil halaman (server-side, aman dari SSRF, IP di-pin) ATAU terima data halaman
     hasil ekstraksi ekstensi Chrome.
  2. Bila server yang mengambil: bandingkan UA desktop vs iPhone vs Android (deteksi cloaking).
  3. Ekstrak sinyal: judul, meta, teks, teks tersembunyi, tautan, iframe, form & input,
     alt gambar, handler inline, skrip, redirect.
  4. Beri skor isi (0-100) + temuan. Pola kritis (form sensitif ke domain asing atau
     Telegram) langsung membuat hasil BAHAYA >= 85%.
  5. Gabungkan dengan skor URL -> skor akhir + tingkat keyakinan.

Catatan: hanya halaman PUBLIK yang diakses. Tidak ada upaya masuk ke server/basis data situs.
"""
import concurrent.futures
import http.client
import ipaddress
import os
import re
import socket
import ssl
import unicodedata
import urllib.parse
from html.parser import HTMLParser

from url_features import SAFE_DOMAINS, is_safe_host, normalize as _url_normalize  # noqa: F401 (SAFE_DOMAINS: kompatibilitas)

MAX_BYTES = 1_500_000
TIMEOUT = 8
MAX_REDIRECTS = 5
MAX_TEXT = 60_000
MAX_INLINE_JS = 40_000
MAX_SUBPAGES = 4
CRAWL_DEADLINE = 16
CRITICAL_SCORE = 85
ALLOW_PRIVATE = os.environ.get('SENTINEL_ALLOW_PRIVATE') == '1'   # hanya untuk pengujian lokal
REDIRECT_CODES = (301, 302, 303, 307, 308)

# User-Agent: primer desktop browser biasa (bukan bot, agar tidak langsung disajikan halaman bersih).
UA_DESKTOP = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/124.0 Safari/537.36')
UA_IPHONE = ('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 '
             '(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1')
UA_ANDROID = ('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 '
              '(KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36')

# ----------------------------------------------------------------------------
# Kamus istilah
# ----------------------------------------------------------------------------
CORE_TERMS = ['slot', 'gacor', 'togel', 'judi', 'judol', 'sbobet', 'casino', 'kasino', 'poker', 'jackpot',
              'maxwin', 'scatter', 'taruhan', 'bandar', 'sportsbook', 'parlay', 'rtp', 'toto', '4d', 'bet']

OPS_GROUPS = {
    'deposit & withdraw': ['deposit', 'depo', 'withdraw', 'penarikan dana', 'wd', 'minimal deposit', 'min deposit', 'min depo'],
    'bonus & promo': ['bonus new member', 'bonus member baru', 'bonus deposit', 'bonus harian', 'cashback', 'rollingan',
                      'bonus referral', 'freebet', 'free spin', 'freespin', 'bonus 100', 'bonus 50', 'bonus 20'],
    'metode pembayaran': ['dana', 'ovo', 'gopay', 'linkaja', 'shopeepay', 'pulsa', 'qris', 'bca', 'bni', 'bri', 'mandiri',
                          'cimb', 'permata', 'danamon', 'rekening'],
    'penyedia game': ['pragmatic play', 'pg soft', 'pgsoft', 'habanero', 'spadegaming', 'microgaming', 'joker123', 'joker gaming',
                      'playtech', 'cq9', 'evoplay', 'nolimit city', 'gates of olympus', 'sweet bonanza', 'starlight princess',
                      'mahjong ways', 'kakek zeus', 'ibcbet', 'cmd368', 'sabung ayam', 'live casino', 'baccarat', 'roulette',
                      'sicbo', 'dragon tiger'],
    'klaim & rayuan': ['link alternatif', 'situs resmi', 'terpercaya', 'gampang menang', 'mudah menang', 'anti rungkad', 'winrate',
                       'rtp live', 'pola gacor', 'jam gacor', 'bocoran', 'server thailand', 'server luar', 'akun pro', 'akun demo',
                       'daftar sekarang', 'login alternatif', 'livechat 24 jam', 'customer service 24 jam', 'tanpa potongan'],
}
EDU_TERMS = ['bahaya', 'waspada', 'edukasi', 'pencegahan', 'cegah', 'berantas', 'pemberantasan', 'blokir', 'kominfo', 'komdigi',
             'ojk', 'aduankonten', 'laporkan', 'dampak', 'korban', 'kecanduan', 'berita', 'artikel', 'penelitian', 'sosialisasi',
             'kampanye', 'pidana', 'polisi', 'kejahatan', 'penipuan', 'hoaks', 'mitos']
CONTACT_HOSTS = ['wa.me', 'api.whatsapp.com', 't.me', 'telegram.me', 'line.me', 'tawk.to', 'livechatinc.com', 'zopim.com', 'jivosite.com']
RISKY_TLDS = ['.xyz', '.top', '.site', '.online', '.club', '.win', '.vip', '.icu', '.click', '.fun', '.live']
SUB_RX = re.compile(r'(daftar|register|signup|sign-up|login|masuk|promo|bonus|deposit|depo|withdraw|slot|togel|casino|live|rtp|pola|bocoran|alternatif|jackpot|poker|sbobet|game|sports|toto)')
ASSET_RX = re.compile(r'\.(jpg|jpeg|png|gif|webp|svg|ico|css|js|pdf|zip|rar|mp4|mp3|woff2?|xml|json)(\?|$)', re.I)
CORE_URL_RX = re.compile(r'(slot|gacor|togel|judi|judol|casino|maxwin|sbobet|poker|jackpot|scatter|toto)')

# Lexicon penipuan Indonesia (dicocokkan pada teks yang sudah dinormalisasi, '-' dianggap spasi).
SCAM_LEXICON = ['dana kaget', 'klaim saldo', 'tarif transaksi baru', 'tarif transaksi', 'blokir sementara',
                'blokir rekening', 'undian berhadiah', 'undian', 'e tilang', 'cek resi',
                'aktivasi m banking', 'saldo dana', 'hadiah uang', 'verifikasi rekening']
_SCAM_RX = {p: re.compile(r'\b' + re.escape(p) + r'\b') for p in SCAM_LEXICON}
# Input sensitif (dicocokkan pada atribut input yang dinormalisasi).
SENSITIVE_RX = re.compile(r'\b(password|passwd|kata sandi|sandi|pin|otp|cvv|cvc|nik|ibu kandung|kode verifikasi)\b')
EXFIL_HOSTS = ('api.telegram.org',)

CORE_RX = {t: re.compile(r'(?<![a-z0-9])' + re.escape(t) + r'(?![a-z0-9])') for t in CORE_TERMS}
OPS_RX = {g: {p: re.compile(r'(?<![a-z0-9])' + re.escape(p) + r'(?![a-z0-9])') for p in ps} for g, ps in OPS_GROUPS.items()}
EDU_RX = {t: re.compile(r'(?<![a-z0-9])' + re.escape(t) + r'(?![a-z0-9])') for t in EDU_TERMS}
JS_REDIRECT_RX = [re.compile(r'(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["\'](https?://[^"\']+)'),
                  re.compile(r'location\.(?:replace|assign)\(\s*["\'](https?://[^"\']+)')]
OPEN_TARGET_RX = re.compile(r'(?:window\.open\s*\(|location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\()\s*["\'](https?://[^"\'\s]{3,500})', re.I)
DELAYED_RX = re.compile(r'set(?:Timeout|Interval)\s*\([\s\S]{0,300}?location', re.I)
SCRIPT_HOST_RX = re.compile(r'https?://([a-z0-9.-]{3,253})', re.I)


def normalize(text):
    """NFKC mengubah huruf unicode 'hias' (mis. 𝐒𝐋𝐎𝐓) kembali menjadi huruf biasa."""
    return re.sub(r'\s+', ' ', unicodedata.normalize('NFKC', text or '')).lower()


def _spaced(text):
    return re.sub(r'[^a-z0-9]+', ' ', normalize(text))


def count_fancy(text):
    return sum(1 for c in (text or '') if 0x1D400 <= ord(c) <= 0x1D7FF or 0xFF21 <= ord(c) <= 0xFF5A)


def _hits(rx_map, text):
    found = {}
    for k, rx in rx_map.items():
        n = len(rx.findall(text))
        if n:
            found[k] = n
    return found


def _host(u):
    try:
        return (urllib.parse.urlparse(u).hostname or '').lower().removeprefix('www.')
    except ValueError:
        return ''


def _base_domain(host):
    parts = (host or '').split('.')
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ('co', 'go', 'ac', 'or', 'sch', 'web', 'my', 'net', 'com'):
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


# ----------------------------------------------------------------------------
# Pengambilan halaman (aman dari SSRF, IP di-pin ke koneksi)
# ----------------------------------------------------------------------------
def _resolve_public(host, port):
    """Selesaikan hostname sekali, tolak alamat privat/lokal, dan kembalikan IP yang akan dipakai."""
    if not host:
        raise ValueError('URL tidak valid.')
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError('Domain tidak ditemukan (DNS gagal).')
    chosen = None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split('%')[0])
        if not ip.is_global and not ALLOW_PRIVATE:
            raise ValueError('Alamat jaringan privat/lokal diblokir demi keamanan.')
        chosen = chosen or str(ip)
    if not chosen:
        raise ValueError('Domain tidak ditemukan (DNS gagal).')
    return chosen


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pin = ip

    def connect(self):
        self.sock = socket.create_connection((self._pin, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pin = ip

    def connect(self):
        raw = socket.create_connection((self._pin, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _get(url, ua, timeout, insecure=False):
    """Satu GET tanpa mengikuti redirect. Kembalikan (status, headers, body, lokasi_redirect)."""
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ('http', 'https'):
        raise ValueError('Hanya URL http/https yang dapat dianalisis.')
    host = p.hostname
    port = p.port or (443 if p.scheme == 'https' else 80)
    ip = _resolve_public(host, port)
    path = (p.path or '/') + ('?' + p.query if p.query else '')
    headers = {'User-Agent': ua, 'Accept': 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
               'Accept-Language': 'id,en;q=0.8', 'Accept-Encoding': 'identity', 'Connection': 'close'}
    if p.scheme == 'https':
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = _PinnedHTTPS(host, port, ip, timeout, ctx)
    else:
        conn = _PinnedHTTP(host, port, ip, timeout)
    try:
        conn.request('GET', path, headers=headers)
        resp = conn.getresponse()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        if resp.status in REDIRECT_CODES:
            loc = hdrs.get('location', '')
            return resp.status, hdrs, b'', (urllib.parse.urljoin(url, loc) if loc else '')
        if resp.status >= 400:
            return resp.status, hdrs, b'', ''
        return resp.status, hdrs, resp.read(MAX_BYTES), ''
    finally:
        conn.close()


def fetch_page(url, timeout=None, ua=UA_DESKTOP):
    """Kembalikan (html, info). Melempar ValueError dengan pesan Indonesia bila gagal."""
    info = {'final_url': url, 'redirects': [], 'redirect_history': [], 'ssl_invalid': False, 'status': None, 'ua': ua}
    current = url
    insecure = False
    t = timeout or TIMEOUT
    for _ in range(MAX_REDIRECTS + 1):
        try:
            status, hdrs, body, nxt = _get(current, ua, t, insecure)
        except ssl.SSLError:
            if insecure:
                raise ValueError('Sertifikat SSL situs tidak valid.')
            insecure = True                      # sertifikat bermasalah: tetap baca isi, hanya untuk analisis
            info['ssl_invalid'] = True
            continue
        except (socket.timeout, TimeoutError):
            raise ValueError('Situs terlalu lama merespons (timeout).')
        except OSError:
            raise ValueError('Tidak dapat terhubung ke situs (timeout/ditolak).')
        if status in REDIRECT_CODES and nxt:
            info['redirects'].append(nxt)
            info['redirect_history'].append({'from': current, 'to': nxt, 'status': status})
            current = nxt
            continue
        if status in (403, 429, 503):
            raise ValueError(f'Situs menolak pemindai otomatis (HTTP {status}).')
        if status >= 400:
            raise ValueError(f'Situs mengembalikan HTTP {status}.')
        ctype = (hdrs.get('content-type') or '').lower()
        if ctype and 'html' not in ctype and 'text' not in ctype:
            raise ValueError('Tautan bukan halaman HTML (mungkin file/unduhan).')
        m = re.search(r'charset=([\w.-]+)', ctype)
        try:
            html = body.decode(m.group(1) if m else 'utf-8', errors='replace')
        except LookupError:
            html = body.decode('utf-8', errors='replace')
        info['final_url'] = current
        info['status'] = status
        return html, info
    raise ValueError('Terlalu banyak pengalihan (redirect) berantai.')


# ----------------------------------------------------------------------------
# Parser HTML -> sinyal halaman (bentuk data sama dengan payload ekstensi)
# ----------------------------------------------------------------------------
VOID = {'meta', 'link', 'img', 'br', 'hr', 'input', 'source', 'area', 'base', 'col', 'embed', 'param', 'track', 'wbr'}
SKIP = {'script', 'style', 'noscript', 'template', 'svg'}


class PageParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base = base_url
        self.stack = []
        self.in_title = False
        self.title = ''
        self.meta = {}
        self.visible, self.hidden, self.scripts = [], [], []
        self.links, self.iframes, self.img_srcs = [], [], []
        self.forms = 0
        self.form_actions, self.form_methods, self.inputs = [], [], []
        self.has_password = False
        self.meta_refresh = ''
        self.img_text = []
        self.handlers = []
        self._script_len = 0

    def _hidden_now(self):
        return any(h for _, h in self.stack)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or '') for k, v in attrs}
        for k, v in a.items():
            if k.startswith('on') and v and len(self.handlers) < 200:
                self.handlers.append(v[:1000])
        if tag == 'title':
            self.in_title = True
        elif tag == 'meta':
            name = (a.get('name') or a.get('property') or '').lower()
            if name in ('description', 'keywords', 'og:title', 'og:description'):
                self.meta[name] = a.get('content', '')
            if a.get('http-equiv', '').lower() == 'refresh':
                self.meta_refresh = a.get('content', '')
        elif tag == 'a' and a.get('href'):
            self.links.append(urllib.parse.urljoin(self.base, a['href']))
        elif tag == 'img':
            if a.get('src'):
                self.img_srcs.append(urllib.parse.urljoin(self.base, a['src']))
            name = re.sub(r'[-_./]+', ' ', urllib.parse.urlparse(a.get('src', '')).path.rsplit('/', 1)[-1])
            self.img_text.append(' '.join(x for x in (a.get('alt', ''), a.get('title', ''), name) if x))
        elif tag == 'iframe' and a.get('src'):
            self.iframes.append(urllib.parse.urljoin(self.base, a['src']))
        elif tag == 'form':
            self.forms += 1
            self.form_actions.append(urllib.parse.urljoin(self.base, a.get('action', '') or self.base))
            self.form_methods.append((a.get('method', '') or 'get').lower()[:10])
        elif tag in ('input', 'textarea', 'select'):
            t = (a.get('type', '') or ('text' if tag == 'input' else tag)).lower()
            if tag == 'input' and t == 'password':
                self.has_password = True
            if len(self.inputs) < 200:
                self.inputs.append({'tag': tag, 'type': t[:30], 'name': a.get('name', '')[:120], 'id': a.get('id', '')[:120],
                                    'placeholder': a.get('placeholder', '')[:200], 'aria_label': a.get('aria-label', '')[:200]})
        if tag not in VOID:
            style = re.sub(r'\s+', '', a.get('style', '').lower())
            hid = 'hidden' in a or 'display:none' in style or 'visibility:hidden' in style
            self.stack.append((tag, hid))

    def handle_endtag(self, tag):
        if tag == 'title':
            self.in_title = False
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.in_title:
            self.title += data
            return
        top = self.stack[-1][0] if self.stack else ''
        if any(t in SKIP for t, _ in self.stack):
            if top == 'script' and self._script_len < MAX_INLINE_JS:
                self.scripts.append(data)
                self._script_len += len(data)
            return
        if data.strip():
            (self.hidden if self._hidden_now() else self.visible).append(data.strip())

    def result(self):
        inline_js = '\n'.join(self.scripts)[:MAX_INLINE_JS]
        js = ''
        for rx in JS_REDIRECT_RX:
            m = rx.search(inline_js)
            if m:
                js = m.group(1)
                break
        base_host = _base_domain(_host(self.base))
        ext_imgs = sum(1 for s in self.img_srcs if _base_domain(_host(s)) != base_host)
        targets = []
        for txt in self.handlers + [inline_js]:
            for m in OPEN_TARGET_RX.finditer(txt):
                if len(targets) < 30:
                    targets.append(m.group(1)[:500])
        script_hosts = sorted({m.group(1).lower() for m in SCRIPT_HOST_RX.finditer(inline_js)})[:20]
        text = ' '.join(self.visible)
        return {
            'title': self.title.strip(),
            'description': self.meta.get('description', '') or self.meta.get('og:description', ''),
            'keywords': self.meta.get('keywords', ''),
            'text': text,
            'visible_chars': len(re.sub(r'\s', '', text)),
            'hidden_text': ' '.join(self.hidden),
            'links': self.links,
            'iframes': self.iframes,
            'forms': {'count': self.forms, 'has_password': self.has_password,
                      'actions': self.form_actions[:50], 'methods': self.form_methods[:50], 'inputs': self.inputs},
            'meta_refresh': self.meta_refresh,
            'js_redirect': js,
            'img_text': ' '.join(self.img_text)[:6000],
            'img_alts': ' '.join(self.img_text)[:6000],
            'external_img_count': ext_imgs,
            'handler_urls': targets,
            'script_flags': {'atob': bool(re.search(r'\batob\s*\(', inline_js)),
                             'document_write': bool(re.search(r'document\.write(?:ln)?\s*\(', inline_js)),
                             'delayed_redirect': bool(DELAYED_RX.search(inline_js))},
            'script_hosts': script_hosts,
        }


def parse_html(html, base_url):
    p = PageParser(base_url)
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass
    return p.result()


def clean_page(page):
    """Validasi & batasi data halaman dari klien (ekstensi) - jangan percaya input mentah."""
    page = page if isinstance(page, dict) else {}

    def s(k, n):
        return str(page.get(k, '') or '')[:n]

    def lst(k, n, m=500):
        v = page.get(k)
        return [str(x)[:m] for x in v[:n]] if isinstance(v, list) else []

    forms = page.get('forms') if isinstance(page.get('forms'), dict) else {}
    raw_inputs = forms.get('inputs') if isinstance(forms.get('inputs'), list) else []
    inputs = [{k: str(x.get(k, '') or '')[:200] for k in ('tag', 'type', 'name', 'id', 'placeholder', 'aria_label')}
              for x in raw_inputs[:200] if isinstance(x, dict)]
    flags = page.get('script_flags') if isinstance(page.get('script_flags'), dict) else {}
    text = s('text', MAX_TEXT)
    vis = page.get('visible_chars')
    try:
        visible_chars = int(vis) if vis is not None else len(re.sub(r'\s', '', text))
    except (TypeError, ValueError):
        visible_chars = len(re.sub(r'\s', '', text))
    try:
        ext_imgs = max(0, int(page.get('external_img_count') or 0))
    except (TypeError, ValueError):
        ext_imgs = 0
    return {
        'title': s('title', 300), 'description': s('description', 600), 'keywords': s('keywords', 600),
        'text': text, 'visible_chars': visible_chars,
        'hidden_text': s('hidden_text', 8000), 'links': lst('links', 300), 'iframes': lst('iframes', 20),
        'forms': {'count': int(forms.get('count', 0) or 0), 'has_password': bool(forms.get('has_password')),
                  'actions': lst_from(forms.get('actions'), 50), 'methods': lst_from(forms.get('methods'), 50, 10),
                  'inputs': inputs},
        'meta_refresh': s('meta_refresh', 500), 'js_redirect': s('js_redirect', 500),
        'img_text': s('img_alts', 6000) or s('img_text', 6000),
        'external_img_count': ext_imgs,
        'handler_urls': lst_from(page.get('handler_urls'), 30, 500),
        'script_flags': {k: bool(flags.get(k)) for k in ('atob', 'document_write', 'delayed_redirect')},
        'script_hosts': lst_from(page.get('script_hosts'), 20, 253),
    }


def lst_from(v, n, m=500):
    return [str(x)[:m] for x in v[:n]] if isinstance(v, list) else []


# ----------------------------------------------------------------------------
# Penilaian keamanan (kredensial, penipuan, banner trap, skrip)
# ----------------------------------------------------------------------------
def _security(host, base, page, text, has_core, has_ops):
    findings, critical = [], []
    score = 0
    safe = is_safe_host(host)

    # a. Lexicon penipuan Indonesia
    scam_hits = [p for p in SCAM_LEXICON if _SCAM_RX[p].search(_spaced(text))]
    if scam_hits:
        score += min(25, 10 * len(scam_hits))
        findings.append('Pola penipuan/klaim palsu Indonesia (' + ', '.join(scam_hits[:4]) + ').')

    # b. Input sensitif pada form
    forms = page['forms']
    attr_text = ' '.join(' '.join(x for x in (i.get('type', ''), i.get('name', ''), i.get('id', ''),
                                              i.get('placeholder', ''), i.get('aria_label', '')) if x)
                         for i in forms['inputs'])
    sensitive = sorted({m.group(1) for m in SENSITIVE_RX.finditer(_spaced(attr_text))})
    if forms['has_password'] and 'password' not in sensitive:
        sensitive.append('password')

    # c. Tujuan pengiriman form
    actions = forms['actions']
    ext_actions = [a for a in actions if _base_domain(_host(a)) != base and _host(a)]
    telegram_action = any(_host(a) in EXFIL_HOSTS for a in actions)
    telegram_ref = any(any(h in u for h in EXFIL_HOSTS) for u in page.get('handler_urls', [])) or \
        any(h in EXFIL_HOSTS for h in page.get('script_hosts', []))

    if not safe:
        if telegram_action:
            critical.append('Form mengirim data langsung ke api.telegram.org (saluran pencurian data).')
        elif sensitive and ext_actions:
            critical.append('Form meminta data sensitif (' + ', '.join(sensitive[:4]) +
                            ') dan mengirimkannya ke domain lain (' + _host(ext_actions[0]) + ').')
        elif telegram_ref and sensitive:
            critical.append('Form meminta data sensitif dan skripnya mengarah ke api.telegram.org.')
        elif sensitive and scam_hits:
            critical.append('Form meminta data sensitif (' + ', '.join(sensitive[:4]) +
                            ') bersama pola penipuan Indonesia.')
        if sensitive and not critical:
            score += 4
            findings.append('Halaman meminta data sensitif (' + ', '.join(sensitive[:4]) + ').')
        elif ext_actions and not sensitive:
            score += 3
            findings.append('Form mengirim data ke domain lain (' + _host(ext_actions[0]) + ').')
    for c in critical:
        findings.append('KRITIS: ' + c)

    # d. Banner trap: sedikit teks, banyak gambar eksternal, banyak tautan keluar
    ext_links = sum(1 for l in page['links'] if _base_domain(_host(l)) != base and _host(l))
    if page.get('visible_chars', 0) < 150 and page.get('external_img_count', 0) >= 3 and ext_links >= 3 \
            and (has_core or has_ops or scam_hits):
        score += 10
        findings.append('Halaman hampir tanpa teks dan bergantung pada banner gambar serta tautan keluar (banner trap).')

    # e. Skrip mencurigakan (hanya dinilai bila ada sinyal judi/penipuan)
    flags = page.get('script_flags', {})
    names = [k for k in ('atob', 'document_write', 'delayed_redirect') if flags.get(k)]
    if names and (has_core or has_ops or scam_hits):
        score += min(12, 4 * len(names))
        findings.append('Skrip mencurigakan (' + ', '.join(names) + ') pada halaman bernuansa judi/penipuan.')

    return {'score': min(score, 40), 'critical': critical, 'findings': findings, 'scam_hits': scam_hits,
            'sensitive': sensitive, 'ext_actions': [_host(a) for a in ext_actions][:5]}


def score_content(url, page, fetch_info=None):
    fetch_info = fetch_info or {}
    raw_text = page['title'] + ' ' + page['description'] + ' ' + page['text'] + ' ' + page.get('img_text', '')
    text = normalize(raw_text)
    hidden = normalize(page['hidden_text'])
    head = normalize(page['title'] + ' ' + page['description'] + ' ' + page['keywords'])
    text_len = len(page['text'])
    host = _host(url)
    base = _base_domain(host)
    out = {'score': None, 'ops_groups': [], 'core_terms': [], 'findings': [], 'text_length': text_len,
           'title': page['title'][:160], 'informative': text_len >= 80 or bool(page['title']),
           'critical': [], 'scam_hits': [], 'sensitive_fields': [], 'redirect_target': '', 'edu_context': False}

    core = _hits(CORE_RX, text)
    core_freq = sum(core.values())
    core_score = min(30, 5 * len(core) + 0.5 * min(core_freq, 30))
    ops = {}
    for g, rx_map in OPS_RX.items():
        h = _hits(rx_map, text)
        need = 3 if g == 'metode pembayaran' else 1
        if len(h) >= need:
            ops[g] = list(h)[:6]
    if re.search(r'(?<![a-z0-9])daftar(?![a-z0-9])', text) and re.search(r'(?<![a-z0-9])(login|masuk)(?![a-z0-9])', text):
        ops['ajakan daftar/login'] = ['daftar', 'login']
    if any(_host(l) in CONTACT_HOSTS or _host(l).endswith('.' + h) for l in page['links'] for h in CONTACT_HOSTS) \
            or re.search(r'live ?chat', text):
        ops['kontak CS (WhatsApp/Telegram/livechat)'] = ['kontak CS']
    ops_score = min(54, 9 * len(ops))
    ops_scale = 0 if not core else (0.5 if len(core) == 1 else 1)
    ops_score *= ops_scale

    tm_score = 0
    head_core = _hits(CORE_RX, head)
    if head_core:
        tm_score = 12 + (4 if len(head_core) >= 3 else 0)

    st_score = 0
    struct = []
    core_links = sum(1 for l in page['links'] if CORE_URL_RX.search(l.lower()))
    if core_links >= 10:
        st_score += 10
        struct.append(f'{core_links} tautan keluar mengarah ke alamat bernuansa judi.')
    elif core_links >= 3:
        st_score += 6
        struct.append(f'{core_links} tautan keluar mengarah ke alamat bernuansa judi.')
    target = ''
    if page['meta_refresh']:
        m = re.search(r'url\s*=\s*[\'"]?([^\'"\s;]+)', page['meta_refresh'], re.I)
        target = urllib.parse.urljoin(url, m.group(1)) if m else ''
    target = target or page['js_redirect']
    redirect_target = ''
    if target and _host(target) and _host(target) != host:
        st_score += 8
        redirect_target = target
        struct.append(f'Halaman mengalihkan otomatis ke domain lain ({_host(target)}).')
    elif fetch_info.get('redirects'):
        last = _host(fetch_info['final_url'])
        if last and last != host:
            redirect_target = fetch_info['final_url']
            if core:
                st_score += 4
                struct.append(f'URL diarahkan ke domain lain ({last}).')
    if page['iframes'] and core and any(_host(i) and _host(i) != host for i in page['iframes']):
        st_score += 4
        struct.append('Halaman menyematkan iframe dari domain lain.')
    hid_core = _hits(CORE_RX, hidden)
    if len(hid_core) >= 2:
        st_score += 10
        struct.append('Ada teks tersembunyi berisi kata kunci judi (indikasi cloaking/SEO spam).')
    fancy = count_fancy(raw_text)
    if fancy >= 20 and core:
        st_score += 6
        struct.append('Kata kunci disamarkan dengan huruf unicode khusus untuk menghindari filter.')
    if fetch_info.get('ssl_invalid'):
        st_score += 3
        struct.append('Sertifikat SSL situs tidak valid.')
    st_score = min(30, st_score)

    sec = _security(host, base, page, text, bool(core), bool(ops))
    raw = min(100, core_score + ops_score + tm_score + st_score + sec['score'])
    edu = _hits(EDU_RX, text)
    edu_factor = 1.0
    if len(edu) >= 3 and len(ops) < 2:
        edu_factor = max(0.25, 1 - 0.12 * len(edu))

    out.update(core_terms=list(core)[:12], ops_groups=ops, edu_hits=len(edu), edu_context=edu_factor < 1,
               redirect_target=redirect_target, score=round(raw * edu_factor, 1),
               critical=sec['critical'], scam_hits=sec['scam_hits'], sensitive_fields=sec['sensitive'])
    f = out['findings']
    if core:
        f.append(f'Isi halaman memuat {len(core)} jenis kata kunci judi ({", ".join(list(core)[:6])}) sebanyak {core_freq} kali.')
    if ops:
        f.append('Pola operasional situs judi terdeteksi: ' + '; '.join(f'{g} ({", ".join(v[:3])})' for g, v in ops.items()) + '.')
    if head_core:
        f.append(f'Judul/meta halaman memakai istilah judi ({", ".join(list(head_core)[:4])}).')
    f.extend(struct)
    f.extend(sec['findings'])
    if edu_factor < 1:
        f.append('Halaman bernuansa edukasi/berita (banyak istilah pencegahan & pelaporan), skor diturunkan.')
    if not f:
        f.append('Tidak ditemukan kata kunci atau pola judi pada isi halaman.')
    return out


def _scan_sub(u):
    try:
        html, info = fetch_page(u, timeout=6)
        c = score_content(u, parse_html(html, info['final_url']), info)
        return {'url': info['final_url'], 'score': c['score'], 'informative': c['informative'],
                'terms': c['core_terms'][:5], 'ops': list(c['ops_groups'])[:3], 'critical': c['critical']}
    except ValueError as e:
        return {'url': u, 'error': str(e), 'critical': []}


def pick_subpages(url, links, limit=MAX_SUBPAGES):
    """Pilih halaman dalam situs yang sama; utamakan yang tampak seperti daftar/login/promo/slot."""
    base = _base_domain(_host(url))
    p0 = urllib.parse.urlparse(url)
    seen = {(p0.hostname, p0.path.rstrip('/') or '/')}
    pref, other = [], []
    for l in links:
        p = urllib.parse.urlparse(l)
        if p.scheme not in ('http', 'https') or _base_domain(_host(l)) != base or ASSET_RX.search(p.path):
            continue
        key = (p.hostname, p.path.rstrip('/') or '/')
        if key in seen:
            continue
        seen.add(key)
        (pref if SUB_RX.search((p.path + '?' + p.query).lower()) else other).append(p._replace(fragment='').geturl())
    return (pref + other)[:limit]


def crawl(url, links):
    """Periksa beberapa halaman dalam situs secara paralel (hanya halaman publik)."""
    targets = pick_subpages(url, links)
    if not targets:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(_scan_sub, t) for t in targets]
        done, _ = concurrent.futures.wait(futs, timeout=CRAWL_DEADLINE)
        return [f.result() for f in futs if f in done]


def _fetch_variant(url, ua):
    """Ambil dan nilai halaman dengan User-Agent tertentu (untuk deteksi cloaking)."""
    try:
        html, info = fetch_page(url, ua=ua)
        page = parse_html(html, info['final_url'])
        return {'score': score_content(url, page, info), 'error': None}
    except ValueError as e:
        return {'score': None, 'error': str(e)}


def cloaking_check(url, desktop_content):
    """Bandingkan halaman yang dilihat perangkat seluler dengan desktop. Kembalikan dict hasil."""
    variants = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        futs = {'iphone': ex.submit(_fetch_variant, url, UA_IPHONE), 'android': ex.submit(_fetch_variant, url, UA_ANDROID)}
        done, _ = concurrent.futures.wait(futs.values(), timeout=CRAWL_DEADLINE)
        for k, fu in futs.items():
            variants[k] = fu.result() if fu in done else {'score': None, 'error': 'timeout'}
    scored = {k: v['score'] for k, v in variants.items() if v['score'] is not None}
    if not scored:
        return None, variants
    device = max(scored, key=lambda k: scored[k]['score'] or 0)
    mobile = scored[device]
    desk = desktop_content['score'] or 0
    best = mobile['score'] or 0
    flagged = best >= 50 and best - desk >= 35
    return {'flagged': flagged, 'desktop': round(desk, 1), 'mobile': round(best, 1), 'device': device,
            'mobile_critical': mobile['critical']}, variants


def corroboration(url, links, url_scorer):
    """Sinyal penguat (tidak berdiri sendiri): ciri domain + domain tujuan tautan keluar."""
    host = _host(url)
    bonus, notes = 0, []
    label = host.split('.')[0] if host else ''
    if any(host.endswith(t) for t in RISKY_TLDS):
        bonus += 4
        notes.append('Domain memakai ekstensi yang sering dipakai situs judi (.' + host.rsplit('.', 1)[-1] + ').')
    if label.count('-') >= 3 or sum(c.isdigit() for c in label) >= 3:
        bonus += 3
        notes.append('Nama domain berisi banyak tanda hubung/angka (pola domain cadangan).')
    if url_scorer:
        base = _base_domain(host)
        ext = []
        for l in links:
            h = _host(l)
            if h and _base_domain(h) != base and _base_domain(h) not in ext:
                ext.append(_base_domain(h))
        ext = ext[:40]
        flagged = [h for h in ext if url_scorer('http://' + h) > 50]
        if len(flagged) >= 3 and len(flagged) / max(len(ext), 1) >= 0.3:
            bonus += 8
            notes.append(f'{len(flagged)} dari {len(ext)} domain tujuan tautan keluar tampak berbahaya (mis. {", ".join(flagged[:3])}).')
    return min(12, bonus), notes


def combine(url, url_prob, url_reasons, content, whitelisted, fetch_error=None, source='server', pages=None):
    """Gabungkan skor URL & isi halaman -> skor akhir + tingkat keyakinan."""
    c = content['score'] if content and content['informative'] and content['score'] is not None else None
    critical = list(content.get('critical', [])) if content else []
    ops_n = len(content['ops_groups']) if content else 0
    notes = []
    if c is None:
        final = url_prob
        if content and not content['informative']:
            notes.append('Halaman hampir tanpa teks (kemungkinan dirender JavaScript), penilaian bertumpu pada URL.')
    else:
        w = 0.25 if content['text_length'] >= 300 else 0.35
        final = w * url_prob + (1 - w) * c
        if content.get('edu_context') and c < 25:
            final = 0.2 * url_prob + 0.8 * c
            notes.append('Halaman membahas judi dari sisi edukasi/berita (bukan situs judi); kata kunci pada URL berasal dari topik artikel.')
        elif c < 15 and url_prob > 60 and not whitelisted:
            final = max(final, 0.6 * url_prob)
            notes.append('Isi halaman tampak bersih tetapi URL sangat mencurigakan; situs bisa saja menampilkan halaman berbeda untuk pemindai (cloaking).')
        if c >= 75 and ops_n >= 3:
            final = max(final, c)
        if whitelisted and c >= 60:
            notes.append('Domain resmi tetapi isinya memuat pola judi: kemungkinan situs diretas/disusupi.')
    if critical:
        final = max(final, CRITICAL_SCORE)
        notes.insert(0, 'Pola kritis terdeteksi: hasil dinaikkan ke tingkat BAHAYA.')
    final = round(min(final, 99.1), 1)

    conf = 50
    if c is not None:
        conf += 10 + (15 if content['text_length'] >= 500 else 5 if content['text_length'] >= 100 else 0)
        conf += 15 if abs(url_prob - c) <= 25 else -10
    else:
        conf -= 10
    scored = [p['score'] for p in (pages or []) if p.get('score') is not None]
    if len(scored) >= 2:
        conf += 5 if max(scored) - min(scored) <= 30 else -5
    conf += int(abs(final - 50) / 50 * 20)
    if critical:
        conf = max(conf, 80)
    if c is None and not critical:
        conf = min(conf, 60)
    conf = max(35, min(97, conf))

    if final > 50:
        verdict = 'BAHAYA'
        summary = f'Disimpulkan BERBAHAYA ({final}%): '
    elif final >= 30:
        verdict = 'MENCURIGAKAN'
        summary = f'Disimpulkan MENCURIGAKAN ({final}%): '
    else:
        verdict = 'AMAN'
        summary = f'Disimpulkan AMAN ({final}%): '
    if critical:
        summary += 'ditemukan pola kritis (' + critical[0] + ') '
    if c is None:
        summary += 'hanya struktur URL yang dapat dinilai' + (f' ({fetch_error})' if fetch_error else '') + '.'
    else:
        summary += f'skor URL {round(url_prob)}% dan skor isi situs {round(c)}% '
        summary += 'saling menguatkan.' if abs(url_prob - c) <= 25 else 'tidak sepenuhnya sejalan, isi situs diberi bobot lebih besar.'
    return {'percentage': final, 'verdict': verdict, 'summary': summary, 'confidence': conf, 'notes': notes,
            'url_score': round(url_prob, 1), 'content_score': c, 'critical': critical}


def _signals(url, page, content):
    """Ringkasan apa yang dilakukan halaman: formulir, tujuan kirim data, skrip, iframe, pengalihan."""
    if not page:
        return None
    forms = page.get('forms') or {}
    actions = forms.get('actions') or []
    own = _base_domain(_host(url))
    return {
        'forms': int(forms.get('count') or 0),
        'form_targets': sorted({_host(a) for a in actions if _host(a) and _base_domain(_host(a)) != own})[:10],
        'sensitive_fields': list((content or {}).get('sensitive_fields') or [])[:8],
        'script_hosts': list(page.get('script_hosts') or [])[:10],
        'iframe_hosts': sorted({_host(i) for i in (page.get('iframes') or []) if _host(i)})[:10],
        'redirect_to': (content or {}).get('redirect_target') or '',
        'external_links': sum(1 for l in (page.get('links') or []) if _host(l) and _base_domain(_host(l)) != own),
    }


def analyze(url, url_prob, url_reasons, whitelisted, page=None, url_scorer=None, deep=True):
    """Titik masuk utama: kembalikan dict hasil lengkap."""
    fetch_info, fetch_error, content, pages = {}, None, None, []
    cloak, cloak_variants = None, {}
    mode = 'extension' if page is not None else 'server-fetch'
    try:
        if page is None:
            html, fetch_info = fetch_page(url)
            page = parse_html(html, fetch_info['final_url'])
        else:
            page = clean_page(page)
        content = score_content(url, page, fetch_info)

        if mode == 'server-fetch':
            cloak, cloak_variants = cloaking_check(url, content)
            if cloak and cloak['flagged']:
                content['score'] = round(max(content['score'] or 0, cloak['mobile'] * 0.9), 1)
                content['informative'] = True
                content['critical'] = list(dict.fromkeys(content['critical'] + cloak['mobile_critical']))
                content['findings'].append(
                    f"Situs menampilkan isi berbeda ke perangkat {cloak['device']} (cloaking): "
                    f"skor desktop {round(cloak['desktop'])}%, seluler {round(cloak['mobile'])}%.")

        tgt = content.get('redirect_target')
        if tgt and url_scorer and content['score'] is not None:
            tp = url_scorer(tgt)
            if tp > 50:
                content['score'] = round(max(content['score'], min(100, tp * 0.8)), 1)
                content['findings'].append(f'Tujuan pengalihan ({_host(tgt)}) memiliki struktur URL berbahaya ({round(tp)}%).')

        if deep:
            subs = crawl(url, page['links'])
            pages = [{'url': fetch_info.get('final_url', url), 'score': content['score'], 'terms': content['core_terms'][:5]}] + subs
            sub_critical = [c for s in subs for c in s.get('critical', [])]
            if sub_critical:
                content['critical'] = list(dict.fromkeys(content['critical'] + sub_critical))
                content['findings'].append('KRITIS pada halaman dalam situs: ' + sub_critical[0])
            good = [x for x in subs if x.get('score') is not None and x.get('informative')]
            if good:
                best = max(good, key=lambda x: x['score'])
                base = content['score'] or 0
                if best['score'] * 0.9 > base:
                    content['score'] = round(best['score'] * 0.9, 1)
                    content['informative'] = True
                    path = urllib.parse.urlparse(best['url']).path or '/'
                    content['findings'].append(f'Halaman lain dalam situs ({len(subs)} diperiksa) lebih mengarah ke judi: skor {best["score"]}% pada {path}.')

        if content['score'] is not None and content['score'] >= 15 and not content.get('edu_context'):
            bonus, notes = corroboration(url, page['links'], url_scorer)
            if bonus:
                content['score'] = round(min(100, content['score'] + bonus), 1)
                content['findings'].extend(notes)
    except ValueError as e:
        fetch_error = str(e)
        content = content if content and content.get('critical') else None
    res = combine(url, url_prob, url_reasons, content, whitelisted, fetch_error, pages=pages)
    reasons = []
    if content:
        reasons.extend(content['findings'])
    if fetch_error:
        reasons.append('Isi situs tidak dapat dianalisis: ' + fetch_error)
    reasons.extend(res['notes'])
    reasons.extend('URL: ' + r for r in url_reasons)
    res.update(
        reasons=reasons, fetched=content is not None, fetch_error=fetch_error, mode=mode, deep=bool(deep), pages=pages,
        page={'title': content['title'], 'text_length': content['text_length'],
              'final_url': fetch_info.get('final_url', url)} if content else None,
        redirect_history=fetch_info.get('redirect_history', []),
        cloaking=({k: v for k, v in cloak.items() if k != 'mobile_critical'} if cloak else None),
        signals=_signals(url, page, content),
        scam_hits=content['scam_hits'] if content else [],
        sensitive_fields=content['sensitive_fields'] if content else [],
        engine_version='2.0',
    )
    return res
