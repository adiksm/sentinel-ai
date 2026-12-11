// Pemindaian bersama Sentinel v2.0.
// Bila server app.py aktif -> skor dari server. Bila offline -> heuristik lokal yang meniru aturan v2.
export const SERVERS = ['http://127.0.0.1:5000', 'http://localhost:5000'];

// Kata judi yang khas: dicocokkan sebagai bagian dari teks (jarang muncul di kata biasa).
const STRONG_TERMS = ['slot', 'gacor', 'judol', 'togel', 'maxwin', 'sbobet', 'casino', 'kasino'];
// Kata pendek/umum: wajib batas kata (\b) agar tidak salah deteksi.
const WEAK_TERMS = ['judi', 'bet', 'poker', 'jackpot', 'zeus', 'scatter', 'depo', 'wd', '88', 'otp', 'pin'];
// Frasa penipuan Indonesia: wajib batas kata.
const SCAM_PHRASES = ['dana kaget', 'klaim saldo', 'tarif transaksi', 'blokir rekening', 'blokir sementara',
  'undian', 'cek resi', 'e tilang', 'aktivasi m banking'];
const RISKY_TLDS = ['xyz', 'top', 'site', 'online', 'club', 'win', 'vip', 'icu', 'click', 'fun', 'live'];
const SAFE_SUFFIXES = ['go.id', 'ac.id', 'sch.id', 'google.com'];
const CC_SECOND_LEVEL = ['co', 'go', 'ac', 'or', 'sch', 'web', 'my', 'net', 'com'];

const escapeRx = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const WORD_RX = new Map([...WEAK_TERMS, ...SCAM_PHRASES].map((t) => [t, new RegExp('\\b' + escapeRx(t) + '\\b')]));

export function isScannable(u) {
  try { const p = new URL(u).protocol; return p === 'http:' || p === 'https:'; } catch { return false; }
}
export function levelOf(p) { return p > 50 ? 'danger' : p >= 30 ? 'warn' : 'safe'; }

// Entropi Shannon (bit per karakter). Nama acak/DGA biasanya > ~3.3 pada panjang 10+.
export function shannonEntropy(s) {
  if (!s) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function splitHost(host) {
  const labels = String(host || '').replace(/^www\./, '').split('.').filter(Boolean);
  const n = labels.length;
  const tld = n ? labels[n - 1] : '';
  const twoPart = n >= 3 && tld.length === 2 && CC_SECOND_LEVEL.includes(labels[n - 2]);
  const regCount = twoPart ? 3 : 2;
  const label = n >= regCount ? labels[n - regCount] : (labels[0] || '');
  return { labels, tld, label, depth: Math.max(0, n - regCount) };
}

function parseHost(url) {
  try {
    const u = /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : 'http://' + url;
    return new URL(u).hostname.toLowerCase();
  } catch { return ''; }
}

function isSafeHost(host) {
  return SAFE_SUFFIXES.some((s) => host === s || host.endsWith('.' + s));
}

function normalizeInput(url) {
  let s = String(url);
  try { s = decodeURIComponent(s); } catch { /* biarkan apa adanya */ }
  return s.normalize('NFKC').toLowerCase();
}

// Perkiraan offline: hanya dari struktur URL (tanpa model ML dan tanpa isi halaman).
export function localScan(url) {
  const raw = String(url);
  const norm = normalizeInput(raw);
  const spaced = norm.replace(/[^a-z0-9]+/g, ' ');
  const host = parseHost(raw);
  const { tld, label, depth } = splitHost(host);
  const bare = label.replace(/-/g, '');
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');

  const strong = STRONG_TERMS.filter((t) => norm.includes(t));
  const weak = WEAK_TERMS.filter((t) => WORD_RX.get(t).test(spaced));
  const scam = SCAM_PHRASES.filter((t) => WORD_RX.get(t).test(spaced));
  const digits = (raw.match(/[0-9]/g) || []).length;
  // Simbol dihitung tanpa skema (https://) dan pemisah wajar (. / - ? = &)
  const symbols = (raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').match(/[^a-zA-Z0-9.\/\-?=&]/g) || []).length;
  const hyphens = (label.match(/-/g) || []).length;
  const entropy = shannonEntropy(bare);

  let p = 4;
  const reasons = [];
  if (strong.length) {
    p += 30 * Math.min(strong.length, 2);
    reasons.push('Mengandung kata kunci judi (' + strong.slice(0, 4).join(', ') + ').');
  }
  if (weak.length) {
    p += 8 * Math.min(weak.length, 3);
    reasons.push('Mengandung kata kunci mencurigakan (' + weak.slice(0, 4).join(', ') + ').');
  }
  if (scam.length) {
    p += 18 * Math.min(scam.length, 2);
    reasons.push('Mengandung pola penipuan/klaim palsu (' + scam.slice(0, 3).join(', ') + ').');
  }
  if (digits >= 4) { p += 12; reasons.push('Terdapat terlalu banyak angka acak yang tidak wajar.'); }
  if (raw.length >= 30) { p += 8; reasons.push('Panjang karakter URL melebihi batas normal.'); }
  if (symbols >= 5) { p += 8; reasons.push('Mengandung terlalu banyak simbol unik/aneh.'); }
  if (isIp) { p += 25; reasons.push('URL menggunakan format IP Address, bukan nama domain resmi.'); }
  if (RISKY_TLDS.includes(tld)) {
    p += 10;
    reasons.push('Memakai ekstensi domain yang sering dipakai situs judi/penipuan (.' + tld + ').');
  }
  if (depth >= 3) { p += 6; reasons.push('Subdomain terlalu dalam (' + depth + ' tingkat).'); }
  if (hyphens >= 3) { p += 8; reasons.push('Nama domain berisi banyak tanda hubung.'); }
  if (bare.length >= 10 && entropy >= 3.3) {
    p += 15;
    reasons.push('Nama domain tampak acak (entropi ' + entropy.toFixed(2) + '), pola DGA.');
  }

  const hits = strong.length + weak.length + scam.length;
  if (isSafeHost(host) && hits === 0) {
    p *= 0.1;
    reasons.length = 0;
    reasons.push('Tautan menggunakan domain resmi lembaga negara/pendidikan terverifikasi.');
  }
  if (!reasons.length) reasons.push('Struktur URL bersih dan menggunakan format yang wajar.');
  p = Math.max(1, Math.min(99.1, Math.round(p * 10) / 10));
  return { percentage: p, reasons };
}

export async function scanUrl(url) {
  for (const base of SERVERS) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 4000);
    try {
      const res = await fetch(base + '/predict', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }), signal: ctl.signal
      });
      clearTimeout(timer);
      if (!res.ok) continue;
      const d = await res.json();
      return { percentage: d.percentage, reasons: d.reasons || [], level: levelOf(d.percentage), source: 'server' };
    } catch { clearTimeout(timer); }
  }
  const l = localScan(url);
  return { ...l, level: levelOf(l.percentage), source: 'local' };
}

const VERDICT_LEVEL = { BAHAYA: 'danger', MENCURIGAKAN: 'warn', AMAN: 'safe' };

// Analisis mendalam (URL + isi halaman). `page` = sinyal dari ekstensi; bila null, server mengambil halaman sendiri.
export async function analyzeUrl(url, page, deep = true) {
  for (const base of SERVERS) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), deep ? 45000 : 25000);
    try {
      const res = await fetch(base + '/analyze', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url, page, deep }), signal: ctl.signal
      });
      clearTimeout(timer);
      if (res.status === 404) break;              // app.py lama tanpa /analyze -> mundur ke URL saja
      if (!res.ok) continue;
      const d = await res.json();
      return { ...d, level: VERDICT_LEVEL[d.verdict] || levelOf(d.percentage), source: 'server', deep: true };
    } catch { clearTimeout(timer); }
  }
  const r = await scanUrl(url);
  return { ...r, deep: false, content_score: null, url_score: r.percentage, confidence: null, summary: '' };
}
