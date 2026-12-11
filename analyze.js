/* Sentinel: client for the local analysis server (app.py, endpoint /analyze).
   All server text is written with textContent, never innerHTML. */

const SENTINEL_API = 'http://127.0.0.1:5000';

const SENTINEL_KEYWORDS = [
  'slot', 'gacor', 'judol', 'bet', 'judi', 'depo', 'wd', 'jackpot', 'maxwin',
  'togel', 'poker', '88', 'zeus', 'scatter', 'dana kaget', 'klaim saldo'
];

const SENTINEL_BADGE = {
  BAHAYA: { label: 'Berbahaya', tone: 'danger' },
  MENCURIGAKAN: { label: 'Mencurigakan', tone: 'warn' },
  AMAN: { label: 'Aman', tone: 'safe' }
};

/* Deep scans can take up to ~20 seconds, so the request gives up after 60. */
const SENTINEL_TIMEOUT_MS = 60000;

async function sentinelAnalyze(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SENTINEL_TIMEOUT_MS);
  try {
    const res = await fetch(SENTINEL_API + '/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: url, deep: true }),
      signal: ctl.signal
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/* Plain-language message for a failed scan. Never shows raw error text from the server. */
function sentinelErrorMessage(err) {
  if (err && err.name === 'AbortError') {
    return 'Pemindaian melewati batas 60 detik. Situs mungkin lambat atau server sedang sibuk. Coba lagi.';
  }
  if (err && /^HTTP \d+$/.test(err.message)) {
    return 'Server analisis menjawab dengan kesalahan (' + err.message + '). Periksa jendela app.py.';
  }
  return 'Tidak dapat terhubung ke server analisis. Jalankan app.py di komputer ini (127.0.0.1:5000), lalu coba lagi.';
}

function sentinelVerdict(data) {
  if (data && SENTINEL_BADGE[data.verdict]) return data.verdict;
  const p = Number(data && data.percentage) || 0;
  return p > 50 ? 'BAHAYA' : p >= 30 ? 'MENCURIGAKAN' : 'AMAN';
}

/* Returns a fragment of the address with the words that drove the score marked. */
function sentinelMarkUrl(url) {
  const frag = document.createDocumentFragment();
  const words = SENTINEL_KEYWORDS.slice().sort((a, b) => b.length - a.length);
  const escaped = words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const rx = new RegExp('(' + escaped.join('|') + ')', 'gi');
  let last = 0;
  let m;
  while ((m = rx.exec(url)) !== null) {
    if (m.index > last) frag.appendChild(document.createTextNode(url.slice(last, m.index)));
    const mark = document.createElement('span');
    mark.className = 'flag';
    mark.textContent = m[0];
    frag.appendChild(mark);
    last = m.index + m[0].length;
    if (m[0].length === 0) rx.lastIndex++;
  }
  if (last < url.length) frag.appendChild(document.createTextNode(url.slice(last)));
  return frag;
}

function sentinelSetText(root, role, text) {
  const el = root.querySelector('[data-role="' + role + '"]');
  if (el) el.textContent = text;
  return el;
}

/* Fill the shared result panel. root must contain the markup used by home.html and index.html. */
function renderSentinelResult(root, data, inputUrl) {
  const verdict = sentinelVerdict(data);
  const badge = SENTINEL_BADGE[verdict];
  const pct = Math.max(0, Math.min(100, Math.round(Number(data.percentage) || 0)));

  root.dataset.tone = badge.tone;
  root.hidden = false;
  sentinelSetText(root, 'verdict', badge.label);
  sentinelSetText(root, 'pct', pct + '%');

  const fill = root.querySelector('.meter-fill');
  if (fill) {
    fill.style.width = '0%';
    requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = pct + '%'; }));
  }

  const urlView = root.querySelector('[data-role="url"]');
  if (urlView) {
    urlView.textContent = '';
    urlView.appendChild(sentinelMarkUrl(inputUrl));
  }

  const urlScore = data.url_score != null ? Math.round(data.url_score) + '%' : '–';
  const contentScore = data.content_score != null ? Math.round(data.content_score) + '%' : 'n/a';
  const confidence = data.confidence != null ? data.confidence + '%' : '–';
  sentinelSetText(root, 'url-score', urlScore);
  sentinelSetText(root, 'content-score', contentScore);
  sentinelSetText(root, 'confidence', confidence);

  const critical = Array.isArray(data.critical) && data.critical.length ? data.critical[0] : '';
  const criticalEl = root.querySelector('[data-role="critical"]');
  if (criticalEl) {
    criticalEl.hidden = !critical;
    criticalEl.textContent = critical;
  }

  sentinelSetText(root, 'summary', data.summary || 'Hasil dihitung dari struktur URL saja.');

  const list = root.querySelector('[data-role="findings"]');
  if (list) {
    list.textContent = '';
    const items = (Array.isArray(data.reasons) ? data.reasons : []).slice(0, 12);
    if (!items.length) items.push('Tidak ada temuan.');
    items.forEach((t) => {
      const li = document.createElement('li');
      li.textContent = String(t);
      list.appendChild(li);
    });
  }

  const deep = root.querySelector('[data-role="deep"]');
  const pages = Array.isArray(data.pages) ? data.pages : [];
  if (deep) {
    deep.hidden = pages.length < 2;
    const pageList = root.querySelector('[data-role="pages"]');
    if (pageList) {
      pageList.textContent = '';
      pages.forEach((p) => {
        const li = document.createElement('li');
        const label = document.createElement('span');
        let path = String(p.url || '');
        try { const u = new URL(path); path = u.hostname + (u.pathname === '/' ? '' : u.pathname); } catch (e) { /* keep raw */ }
        label.textContent = path;
        const value = document.createElement('b');
        value.textContent = p.error ? 'gagal' : (p.score != null ? Math.round(p.score) + '%' : 'n/a');
        li.append(label, value);
        pageList.appendChild(li);
      });
    }
  }

  const source = root.querySelector('[data-role="source"]');
  if (source) {
    const engine = data.engine ? 'Mesin ' + data.engine : 'Mesin lokal';
    const fetched = data.fetched ? 'isi halaman dianalisis' : 'hanya struktur URL';
    source.textContent = engine + ' · ' + fetched;
  }
}

/* Message shown when the analysis server cannot be reached or returns an error. */
function renderSentinelError(root, message) {
  root.dataset.tone = 'warn';
  root.hidden = false;
  sentinelSetText(root, 'verdict', 'Tidak dapat memeriksa');
  sentinelSetText(root, 'pct', '–');
  const fill = root.querySelector('.meter-fill');
  if (fill) fill.style.width = '0%';
  const urlView = root.querySelector('[data-role="url"]');
  if (urlView) urlView.textContent = '';
  const criticalEl = root.querySelector('[data-role="critical"]');
  if (criticalEl) criticalEl.hidden = true;
  sentinelSetText(root, 'summary', message);
  const list = root.querySelector('[data-role="findings"]');
  if (list) list.textContent = '';
  const deep = root.querySelector('[data-role="deep"]');
  if (deep) deep.hidden = true;
}
