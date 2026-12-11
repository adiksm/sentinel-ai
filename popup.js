import { extractPage } from './extract.js';

const $ = (id) => document.getElementById(id);
const LABEL = { danger: 'Berbahaya: indikasi kuat judol atau penipuan', warn: 'Mencurigakan, waspada', safe: 'Aman', unknown: 'Pemindaian gagal' };
const OFFLINE_HINT = 'Tidak dapat menghubungi pemindai. Jalankan app.py di komputer ini (127.0.0.1:5000), lalu pindai ulang.';
const ORIGINS = { origins: ['http://*/*', 'https://*/*'] };
let activeTab = null;

function setStatus(source) {
  const s = $('status');
  s.className = 'status ' + (source === 'server' ? 'on' : 'off');
  s.querySelector('span').textContent = source === 'server' ? 'AI server aktif' : 'mode offline';
}

function render(r, url) {
  const box = $('result');
  box.hidden = false;
  box.className = 'result ' + r.level;
  $('badge').textContent = LABEL[r.level] || LABEL.warn;
  const hasScore = r.percentage != null;
  $('pct').textContent = hasScore ? r.percentage + '%' : '–';
  $('fill').style.width = '0';
  requestAnimationFrame(() => requestAnimationFrame(() => { $('fill').style.width = hasScore ? Math.min(100, r.percentage) + '%' : '0%'; }));
  $('sUrl').textContent = r.url_score != null ? Math.round(r.url_score) + '%' : hasScore ? Math.round(r.percentage) + '%' : '–';
  $('sContent').textContent = r.content_score != null ? Math.round(r.content_score) + '%' : 'n/a';
  $('sConf').textContent = r.confidence != null ? r.confidence + '%' : '–';
  $('summary').textContent = r.summary || r.error_hint || (r.source === 'server'
    ? 'Hanya struktur URL yang dianalisis (server lama).'
    : 'Server tidak aktif: hanya perkiraan dari struktur URL. Jalankan app.py untuk analisis isi situs.');
  const sigWrap = $('signalsWrap');
  const sigList = $('signals');
  sigList.textContent = '';
  const sig = r.signals;
  const lines = sig ? [
    sig.forms ? `${sig.forms} formulir` + (sig.form_targets && sig.form_targets.length ? `, mengirim data ke ${sig.form_targets.join(', ')}` : ', tanpa tujuan pihak lain') : null,
    sig.sensitive_fields && sig.sensitive_fields.length ? `Meminta data sensitif: ${sig.sensitive_fields.join(', ')}` : null,
    sig.redirect_to ? `Mengalihkan otomatis ke ${sig.redirect_to}` : null,
    sig.iframe_hosts && sig.iframe_hosts.length ? `Memuat iframe dari ${sig.iframe_hosts.join(', ')}` : null,
    sig.script_hosts && sig.script_hosts.length ? `Memanggil skrip dari ${sig.script_hosts.slice(0, 5).join(', ')}` : null,
    sig.external_links ? `${sig.external_links} tautan keluar ke situs lain` : null
  ].filter(Boolean) : [];
  lines.forEach((t) => { const li = document.createElement('li'); li.textContent = t; sigList.appendChild(li); });
  sigWrap.hidden = !lines.length;
  const pl = $('pages');
  pl.textContent = '';
  $('pagesWrap').hidden = !(r.pages && r.pages.length);
  (r.pages || []).forEach((x) => {
    const li = document.createElement('li');
    const a = document.createElement('span');
    const b = document.createElement('b');
    let path = x.url;
    try { const u = new URL(x.url); path = u.hostname + (u.pathname === '/' ? '' : u.pathname); } catch { /* biarkan */ }
    a.textContent = path;
    b.textContent = x.error ? 'gagal' : (x.score != null ? Math.round(x.score) + '%' : 'n/a');
    li.append(a, b);
    pl.appendChild(li);
  });
  const ul = $('reasons');
  ul.textContent = '';
  (r.reasons || []).forEach((t) => {
    const li = document.createElement('li');
    li.textContent = t;
    ul.appendChild(li);
  });
  let src = r.level === 'unknown'
    ? 'Tidak ada hasil'
    : r.source !== 'server'
    ? 'Perkiraan heuristik lokal'
    : r.fetched
      ? (r.mode === 'extension' ? 'URL + isi halaman (dibaca dari tab)' : 'URL + isi situs (diambil server)') +
        (r.pages && r.pages.length > 1 ? ' + ' + (r.pages.length - 1) + ' halaman dalam' : '')
      : 'Hanya struktur URL';
  try { src += ' · ' + new URL(url).hostname; } catch { /* biarkan */ }
  $('src').textContent = src;
  setStatus(r.source);
}

function busy(btn, on, idle) {
  btn.disabled = on;
  btn.firstChild.textContent = on ? 'Menganalisis… ' : idle;
}

async function readTabPage(tabId) {
  try {
    const [res] = await chrome.scripting.executeScript({ target: { tabId }, func: extractPage });
    return res && res.result ? res.result : null;
  } catch { return null; }
}

async function analyze(url, page, btn, idle, tabId) {
  busy(btn, true, idle);
  let r = null;
  try {
    r = await chrome.runtime.sendMessage({ type: 'analyze', url, page, deep: true, tabId });
  } catch { r = null; }
  busy(btn, false, idle);
  if (!r || r.error || !r.level) {
    r = { level: 'unknown', percentage: null, reasons: [], source: 'local', pages: [], error_hint: OFFLINE_HINT };
  }
  render(r, url);
  return r;
}

async function scanActive(url) {
  const page = await readTabPage(activeTab.id);          // isi halaman yang sedang dibuka
  const r = await analyze(url, page, $('scanBtn'), 'Pindai Halaman Ini ', activeTab.id);
  await chrome.storage.session.set({ ['tab:' + activeTab.id]: { url, ...r, at: Date.now() } });
}

(async function init() {
  const set = await chrome.storage.sync.get({ autoScan: true, deepAuto: false, notify: true, autoBlock: true });
  $('autoScan').checked = set.autoScan;
  $('notify').checked = set.notify;
  $('autoBlock').checked = set.autoBlock;
  $('deepAuto').checked = set.deepAuto && await chrome.permissions.contains(ORIGINS);
  $('autoScan').onchange = (e) => chrome.storage.sync.set({ autoScan: e.target.checked });
  $('notify').onchange = (e) => chrome.storage.sync.set({ notify: e.target.checked });
  $('autoBlock').onchange = (e) => chrome.storage.sync.set({ autoBlock: e.target.checked });
  $('deepAuto').onchange = async (e) => {
    if (e.target.checked) {
      const ok = await chrome.permissions.request(ORIGINS);   // harus dipanggil langsung dari klik pengguna
      e.target.checked = ok;
      chrome.storage.sync.set({ deepAuto: ok });
    } else {
      chrome.storage.sync.set({ deepAuto: false });
    }
  };

  [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = activeTab && activeTab.url;
  const ok = url && /^https?:/i.test(url);
  $('curUrl').textContent = url || '—';
  if (!ok) {
    $('scanBtn').disabled = true;
    $('scanBtn').firstChild.textContent = 'Halaman internal tidak dapat dipindai ';
    setStatus('local');
    $('status').querySelector('span').textContent = 'tidak tersedia';
  } else {
    const key = 'tab:' + activeTab.id;
    const cached = (await chrome.storage.session.get(key))[key];
    if (cached && cached.url === url && cached.deep) render(cached, url);
    else scanActive(url);
  }

  $('scanBtn').onclick = () => scanActive(url);
  const manual = async () => {
    let v = $('manual').value.trim();
    if (!v) return;
    if (!/^[a-z]+:\/\//i.test(v)) v = 'http://' + v;
    const err = $('manualErr');
    if (/\s/.test(v)) { err.textContent = 'Tautan tidak boleh mengandung spasi.'; err.hidden = false; $('manual').focus(); return; }
    try { new URL(v); } catch { err.textContent = 'Alamat tidak valid. Contoh: contoh.com/halaman'; err.hidden = false; $('manual').focus(); return; }
    err.hidden = true;
    await analyze(v, null, $('manualBtn'), 'Cek');        // server mengambil isi tautan tersebut (tanpa blokir tab)
  };
  $('manualBtn').onclick = manual;
  $('manual').addEventListener('keydown', (e) => { if (e.key === 'Enter') manual(); });
})();
