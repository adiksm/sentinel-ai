// Diinjeksikan ke halaman lewat chrome.scripting.executeScript({ func: extractPage }).
// Fungsi ini HARUS mandiri: semua helper didefinisikan di dalamnya, tanpa variabel dari luar.
// Nilai isian form TIDAK pernah dibaca; hanya atribut label (type, name, id, placeholder, aria-label).
export function extractPage() {
  const MAX_TEXT = 60000;
  const MAX_INLINE = 40000;

  const nfkc = (s) => {
    const v = s == null ? '' : String(s);
    try { return v.normalize('NFKC'); } catch (e) { return v; }
  };
  const clip = (s, n) => (s == null ? '' : String(s)).slice(0, n);
  const hostOf = (u) => {
    try { return new URL(u, location.href).hostname.toLowerCase().replace(/^www\./, ''); } catch (e) { return ''; }
  };
  const absAttr = (el, attr) => {
    try { return new URL(el.getAttribute(attr) || location.href, location.href).href; } catch (e) { return ''; }
  };
  const pageHost = hostOf(location.href);
  const meta = (n) => {
    const e = document.querySelector('meta[name="' + n + '" i],meta[property="' + n + '" i]');
    return e ? e.content : '';
  };

  // 1. Teks tersembunyi (dinormalisasi NFKC agar homoglyph tidak lolos filter)
  const hidden = nfkc([...document.querySelectorAll(
    '[hidden],[style*="display:none" i],[style*="display: none" i],[style*="visibility:hidden" i],[style*="visibility: hidden" i]'
  )].map((e) => e.textContent || '').join(' ')).replace(/\s+/g, ' ');

  // 2. Teks terlihat (NFKC) dan jumlah karakter nyata (untuk mendeteksi banner trap)
  const visible = nfkc((document.body && document.body.innerText) || '').replace(/\s+/g, ' ').slice(0, MAX_TEXT);
  const visible_chars = visible.replace(/\s/g, '').length;

  // 3. Input & form: hanya atribut label, tanpa nilai
  const inputs = [...document.querySelectorAll('input,textarea,select')].slice(0, 200).map((el) => {
    const tag = el.tagName.toLowerCase();
    return {
      tag,
      type: clip(el.getAttribute('type') || (tag === 'input' ? 'text' : tag), 30).toLowerCase(),
      name: clip(el.getAttribute('name'), 120),
      id: clip(el.id, 120),
      placeholder: clip(nfkc(el.getAttribute('placeholder')), 200),
      aria_label: clip(nfkc(el.getAttribute('aria-label')), 200)
    };
  });
  const formEls = [...document.forms].slice(0, 50);
  const actions = formEls.map((f) => clip(absAttr(f, 'action'), 500));
  const methods = formEls.map((f) => clip((f.getAttribute('method') || 'get').toLowerCase(), 10));
  const has_password = !!document.querySelector('input[type=password]');

  // 4. Gambar: teks alt/title dan jumlah gambar dari domain lain (banner trap)
  const imgs = [...document.images].slice(0, 500);
  const img_alts = clip(nfkc(
    imgs.map((i) => [i.alt, i.title].filter(Boolean).join(' ')).filter(Boolean).join(' | ')
  ), 6000);
  const external_img_count = imgs.filter((i) => {
    const h = hostOf(i.src);
    return h && h !== pageHost;
  }).length;

  // 5. Handler inline (onclick, dll.), window.open, dan pengalihan ke URL eksternal
  const OPEN_RX = /(?:window\.open\s*\(|location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\()\s*["'](https?:\/\/[^"'\s]{3,500})/gi;
  const found = [];
  const scanText = (t) => {
    OPEN_RX.lastIndex = 0;
    let m;
    while ((m = OPEN_RX.exec(t)) !== null && found.length < 30) found.push(m[1]);
  };
  const attrTexts = [];
  for (const el of Array.from(document.querySelectorAll('*')).slice(0, 5000)) {
    for (const a of el.attributes) {
      if (a.name.startsWith('on')) attrTexts.push(a.value);
    }
  }
  attrTexts.forEach(scanText);
  const inlineJs = clip([...document.querySelectorAll('script:not([src])')]
    .map((s) => s.textContent || '').join('\n'), MAX_INLINE);
  scanText(inlineJs);

  const LOC_RX = /location(?:\.href)?\s*=\s*["'](https?:\/\/[^"'\s]+)|location\.(?:replace|assign)\s*\(\s*["'](https?:\/\/[^"'\s]+)/i;
  const locM = inlineJs.match(LOC_RX);
  const js_redirect = locM ? (locM[1] || locM[2] || '').slice(0, 500) : '';

  // Penanda pola obfuskasi (dinilai lebih lanjut oleh server)
  const script_flags = {
    atob: /\batob\s*\(/.test(inlineJs),
    document_write: /document\.write(?:ln)?\s*\(/.test(inlineJs),
    delayed_redirect: /set(?:Timeout|Interval)\s*\([\s\S]{0,300}?location/.test(inlineJs)
  };

  const refresh = document.querySelector('meta[http-equiv="refresh" i]');

  return {
    title: nfkc(document.title || '').slice(0, 300),
    description: nfkc(meta('description') || meta('og:description')).slice(0, 600),
    keywords: nfkc(meta('keywords')).slice(0, 600),
    text: visible,
    visible_chars,
    hidden_text: hidden.slice(0, 8000),
    links: [...document.links].map((a) => a.href).filter(Boolean).slice(0, 300),
    iframes: [...document.querySelectorAll('iframe[src]')].map((f) => f.src).slice(0, 20),
    forms: {
      count: formEls.length,
      has_password,
      actions: actions.slice(0, 50),
      methods: methods.slice(0, 50),
      inputs
    },
    img_text: img_alts,
    img_alts,
    external_img_count,
    handler_urls: found.slice(0, 30),
    inline_handlers: attrTexts.length,
    script_flags,
    meta_refresh: refresh ? refresh.content : '',
    js_redirect
  };
}

export async function extractFromTab(tabId) {
  try {
    const [res] = await chrome.scripting.executeScript({ target: { tabId }, func: extractPage });
    return res && res.result ? res.result : null;
  } catch { return null; }   // halaman internal / tanpa izin
}
