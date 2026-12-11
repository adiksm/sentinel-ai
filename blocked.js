// Halaman peringatan Sentinel. Dimuat sebagai file eksternal (tanpa skrip inline, sesuai CSP MV3).
const $ = (id) => document.getElementById(id);

const params = new URLSearchParams(location.search);
const score = Math.max(0, Math.min(100, Number(params.get('score')) || 0));

let reasons = [];
try {
  const parsed = JSON.parse(params.get('reasons') || '[]');
  reasons = Array.isArray(parsed) ? parsed : [];
} catch { reasons = []; }

function safeHttpUrl(u) {
  try {
    const p = new URL(u);
    return (p.protocol === 'http:' || p.protocol === 'https:') ? p.href : null;
  } catch { return null; }
}

const target = safeHttpUrl(params.get('url') || '');

$('target').textContent = target || '(alamat tidak valid)';
$('score').textContent = score + '%';
requestAnimationFrame(() => requestAnimationFrame(() => { $('fill').style.width = score + '%'; }));

const list = $('reasons');
const items = reasons.length ? reasons : ['Skor tinggi dari analisis Sentinel.'];
items.forEach((t) => {
  const li = document.createElement('li');
  li.textContent = String(t).slice(0, 300);     // textContent: tidak pernah dirender sebagai HTML
  list.appendChild(li);
});

$('back').onclick = async () => {
  // Jangan pakai history.back(): entri sebelumnya bisa jadi situs berbahaya yang sama.
  try {
    const tab = await chrome.tabs.getCurrent();
    await chrome.tabs.update(tab.id, { url: 'chrome://newtab/' });
  } catch {
    location.replace('about:blank');
  }
};

$('proceed').onclick = async () => {
  if (!target) return;
  const host = new URL(target).hostname.toLowerCase();
  try {
    const { bypassList = [] } = await chrome.storage.session.get({ bypassList: [] });
    if (!bypassList.includes(host)) bypassList.push(host);
    await chrome.storage.session.set({ bypassList });
  } catch { /* penyimpanan sesi tidak tersedia: lanjutkan tetap */ }
  location.replace(target);
};

if (!target) $('proceed').disabled = true;
