/* Opens the archive. The password unlocks a key, and the key decrypts the pages and pictures in this browser only. */
(async () => {
const SLOT = 'family-archive', BLANK = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7#';
const TYPE = {jpg:'image/jpeg', jpeg:'image/jpeg', png:'image/png', webp:'image/webp', gif:'image/gif', pdf:'application/pdf'};
const $ = s => document.querySelector(s), form = $('#lock'), msg = $('#msg');
const bytes = b => Uint8Array.from(atob(b), c => c.charCodeAt(0)), text = b => new TextDecoder().decode(b);
const get = async (f, how) => { const r = await fetch(f, how); if (!r.ok) throw new Error('offline'); return r.arrayBuffer(); };
const open = (key, buf) => crypto.subtle.decrypt({name:'AES-GCM', iv:buf.slice(0, 12)}, key, buf.slice(12)); // each file: 12 bytes of iv, then the data
const forget = () => { for (const s of [localStorage, sessionStorage]) try { s.removeItem(SLOT); } catch {} };
const saved = () => { for (const s of [sessionStorage, localStorage]) try { const v = JSON.parse(s.getItem(SLOT)); if (v) return v; } catch {} };

async function start({k, side}) {
  const key = await crypto.subtle.importKey('raw', bytes(k), 'AES-GCM', false, ['decrypt']);
  const main = JSON.parse(text(await open(key, await get('main.bin', {cache:'no-cache'}))));
  const done = new Map(), near = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { near.unobserve(e.target); fill(e.target); } }), {rootMargin:'600px'});
  const load = p => done.get(p) || done.set(p, get('files/' + main.files[p]).then(b => open(key, b)).then(b => URL.createObjectURL(new Blob([b], {type:TYPE[p.split('.').pop().toLowerCase()] || ''})))).get(p);
  const attrOf = el => ['src', 'href', 'data'].find(a => el.getAttribute(a)?.startsWith(BLANK));
  async function fill(el) { const a = attrOf(el); if (!a) return; const want = el.getAttribute(a), p = decodeURIComponent(want.slice(BLANK.length));
    try { const u = await load(p); if (el.getAttribute(a) === want) el.setAttribute(a, u); } catch { done.delete(p); } }
  const see = el => { if (el.nodeType !== 1) return; for (const x of [el, ...el.querySelectorAll('img,image,object')]) if (attrOf(x)) x.loading === 'lazy' ? near.observe(x) : fill(x); };
  new MutationObserver(ms => ms.forEach(m => m.type === 'attributes' ? see(m.target) : m.addedNodes.forEach(see))).observe(document.documentElement, {childList:true, subtree:true, attributes:true, attributeFilter:['src', 'href', 'data']});
  window.VAULT = {side, src:p => BLANK + encodeURIComponent(p), lock() { forget(); location.href = location.pathname; }};
  const css = document.createElement('style'); css.textContent = main.css; document.querySelector('link[rel=stylesheet]').replaceWith(css);
  document.title = main.title; document.body.innerHTML = main.body;
  for (const code of main.scripts) { const s = document.createElement('script'); s.textContent = code; document.body.append(s); }
}

const old = saved();
if (old) try { return await start(old); } catch (e) { if (e.message !== 'offline' && !(e instanceof TypeError)) forget(); }
form.hidden = false; $('#pw').focus();
if (!window.crypto?.subtle) { msg.textContent = 'This browser is too old to open the archive. Try a newer phone or computer.'; $('#open').disabled = true; return; }
$('#showPw').onchange = e => $('#pw').type = e.target.checked ? 'text' : 'password';
form.onsubmit = async e => { e.preventDefault(); msg.textContent = ''; const b = $('#open'); b.disabled = true; b.textContent = 'Opening…';
  try {
    const v = JSON.parse(text(await get('keys.json', {cache:'no-cache'}))), typed = $('#pw').value.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(typed), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2', hash:'SHA-256', salt:bytes(v.salt), iterations:v.rounds}, base, {name:'AES-GCM', length:256}, false, ['decrypt']);
    let found; for (const w of v.keys) try { found = JSON.parse(text(await open(key, bytes(w).buffer))); break; } catch {}
    if (!found) { msg.textContent = 'That password did not work. Capitals and spaces do not matter, so check the spelling.'; return; }
    try { ($('#keep').checked ? localStorage : sessionStorage).setItem(SLOT, JSON.stringify(found)); } catch {}
    await start(found);
  } catch { msg.textContent = 'The archive could not be loaded. Check the internet connection and try again.'; }
  finally { b.disabled = false; b.textContent = 'Open'; } };
})();
