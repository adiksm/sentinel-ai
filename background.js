import { scanUrl, analyzeUrl, isScannable } from './scanner.js';
import { extractFromTab } from './extract.js';

const DEFAULTS = { autoScan: true, deepAuto: false, notify: true, autoBlock: true };
const BLOCK_SCORE = 75;
const NOTIFY_COOLDOWN_MS = 10 * 60 * 1000;
const COLORS = { danger: '#ff4d5e', warn: '#f59e0b', safe: '#10b981' };
const ORIGINS = { origins: ['http://*/*', 'https://*/*'] };
const lastNotified = new Map();   // host -> waktu notifikasi terakhir (mencegah notifikasi berulang)

const getSettings = async () => ({ ...DEFAULTS, ...(await chrome.storage.sync.get(DEFAULTS)) });
const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return ''; } };
const getBypass = async () => (await chrome.storage.session.get({ bypassList: [] })).bypassList || [];

function paintBadge(tabId, r) {
  const text = r.level === 'danger' ? '!' : r.level === 'warn' ? '?' : 'OK';
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: COLORS[r.level] }).catch(() => {});
}

function notify(title, message) {
  chrome.notifications.create({ type: 'basic', iconUrl: 'icons/icon128.png', title, message });
}

async function maybeNotifyDanger(tab, r, s) {
  if (r.level !== 'danger' || !s.notify) return;
  const host = hostOf(tab.url);
  const now = Date.now();
  if (lastNotified.has(host) && now - lastNotified.get(host) < NOTIFY_COOLDOWN_MS) return;
  lastNotified.set(host, now);
  notify('Sentinel: situs berbahaya terdeteksi', `${r.percentage}% indikasi judol${r.deep ? ' (URL + isi situs)' : ''}\n${tab.url.slice(0, 120)}`);
}

// Blokir hanya bila hasil berasal dari server AI (heuristik offline terlalu kasar untuk memblokir).
function shouldBlock(r) {
  return r.source === 'server' && (r.level === 'danger' || Number(r.percentage) >= BLOCK_SCORE);
}

async function maybeBlock(tab, r, s) {
  if (!s.autoBlock || !tab || tab.id == null || !isScannable(tab.url || '') || !shouldBlock(r)) return false;
  if ((await getBypass()).includes(hostOf(tab.url))) return false;
  const cur = await chrome.tabs.get(tab.id).catch(() => null);
  if (!cur || cur.url !== tab.url) return false;          // tab sudah pindah halaman
  const params = new URLSearchParams({
    url: tab.url,
    score: String(r.percentage),
    level: r.level,
    reasons: JSON.stringify((r.reasons || []).slice(0, 8).map((x) => String(x).slice(0, 200)))
  });
  await chrome.tabs.update(tab.id, { url: chrome.runtime.getURL('blocked.html') + '?' + params.toString() }).catch(() => {});
  return true;
}

const RECENT_MS = 10 * 60 * 1000;          // hasil pemindaian dipakai ulang selama 10 menit
const recentScans = new Map();

async function scanTab(tab) {
  if (!tab || !tab.url || !isScannable(tab.url)) {
    if (tab && tab.id != null) chrome.action.setBadgeText({ tabId: tab.id, text: '' }).catch(() => {});
    return null;
  }
  const s = await getSettings();
  let r;
  const hit = recentScans.get(tab.url);
  if (hit && Date.now() - hit.at < RECENT_MS) {
    r = hit.r;                                                               // sudah diperiksa baru-baru ini
  } else {
    // Server membuka halaman, membaca formulir dan skripnya, lalu memeriksa halaman lain di situs yang sama.
    // Bila izin situs diberikan, isi halaman yang tampil di tab (termasuk yang dibuat JavaScript) ikut dikirim.
    const page = s.deepAuto && (await chrome.permissions.contains(ORIGINS)) ? await extractFromTab(tab.id) : null;
    r = await analyzeUrl(tab.url, page, true);
    if (recentScans.size > 200) recentScans.clear();
    recentScans.set(tab.url, { at: Date.now(), r });
  }
  await chrome.storage.session.set({ ['tab:' + tab.id]: { url: tab.url, ...r, at: Date.now() } });
  paintBadge(tab.id, r);
  await maybeNotifyDanger(tab, r, s);
  await maybeBlock(tab, r, s);
  return r;
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'sentinel-scan-link', title: 'Pindai tautan ini dengan Sentinel', contexts: ['link'] });
    chrome.contextMenus.create({ id: 'sentinel-scan-selection', title: 'Pindai teks terpilih sebagai URL', contexts: ['selection'] });
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  let url = info.menuItemId === 'sentinel-scan-link' ? info.linkUrl : (info.selectionText || '').trim();
  if (url && !/^[a-z]+:\/\//i.test(url)) url = 'http://' + url;
  if (!url || !isScannable(url)) return notify('Sentinel', 'Teks bukan URL yang valid.');
  notify('Sentinel', 'Memindai URL dan isi situs…');
  const r = await analyzeUrl(url, null, true);                              // server mengambil & menganalisis isi tautan
  const label = r.level === 'danger' ? 'Berbahaya' : r.level === 'warn' ? 'Mencurigakan' : 'Aman';
  notify('Sentinel: ' + label, `${r.percentage}% indikasi judol${r.confidence ? ` · keyakinan ${r.confidence}%` : ''}\n${url.slice(0, 120)}`);
});

chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status === 'complete' && (await getSettings()).autoScan) scanTab(tab);
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove('tab:' + tabId));

chrome.runtime.onMessage.addListener((msg, _sender, send) => {
  if (msg.type === 'analyze') {
    (async () => {
      const r = await analyzeUrl(msg.url, msg.page || null, msg.deep !== false);
      if (msg.tabId != null) {
        const tab = await chrome.tabs.get(msg.tabId).catch(() => null);
        if (tab && tab.url === msg.url) await maybeBlock(tab, r, await getSettings());
      }
      send(r);
    })().catch((e) => send({ error: String(e) }));
    return true;
  }
  if (msg.type === 'scanTab') {
    chrome.tabs.get(msg.tabId).then(scanTab).then(send).catch((e) => send({ error: String(e) }));
    return true;
  }
});
