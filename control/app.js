// OneTool IT Control - the owner's phone app (PWA). Version 5.3.4
// Works with the free relay (ntfy.sh) or your own VPS - switch any time in Settings, or from the owner PC.
// Security: this phone's private keys are made here, never leave it, and are locked with your PIN.
// Every command is signed by this phone and accepted by a PC only with the owner's certificate, for 10 minutes, once.
'use strict';

// =================================================================== crypto (same formats as OneTool IT on Windows)
const OWNER = { n: 'uDAgg2VTjVnt92tMxqVocpqEisk6xmKTQNhgG1D-9qNpsRbcM0X7K_ciyBBzM9b5G7cwYf7oQRnpIv63dgH_Pzg_ArjKBAja5oc4dPD-vv6u_1IZuaLfWJ29zRIKH2h_zalJgQZuRkeQ8ys14IWxdg2qkZZEZ_gk7JZ4l1RNL_8loWB-a856KrswI3KgzCv6Mm1S2WS-EFrii9OZ0jA_5ASORE5pj9GCnI3OYfAKDplfoQLbcu76He6xuThK_9wjQnSqHczlLuFLA34UjE5dK7lulyaY81JAMq7mw90FI16EQw7mrGXITgqjwKzQPUVjn_NprzvWOFYHBCRa-WyGOw', e: 'AQAB' };
const te = new TextEncoder(), td = new TextDecoder();
const S = (typeof crypto !== 'undefined' && crypto.subtle) ? crypto.subtle : null;
const C = {
  b64u(buf) { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'); },
  unb64u(s) { s = String(s || '').replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); const b = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i); return b; },
  enc(pairs) { return pairs.map(([k, v]) => k + '=' + C.std(te.encode(String(v == null ? '' : v)))).join('\n'); },
  std(bytes) { let s = ''; const b = new Uint8Array(bytes); for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); },
  dec(text) { const d = {}; for (const l of String(text || '').split('\n')) { const i = l.indexOf('='); if (i > 0) { try { const bin = atob(l.slice(i + 1)); const b = new Uint8Array(bin.length); for (let j = 0; j < bin.length; j++) b[j] = bin.charCodeAt(j); d[l.slice(0, i)] = td.decode(b); } catch (e) { } } } return d; },
  rand(n) { const b = new Uint8Array(n); crypto.getRandomValues(b); return b; },
  hex(b) { return Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join(''); },
  cat(...a) { const n = a.reduce((s, x) => s + x.length, 0); const o = new Uint8Array(n); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; },
  same(a, b) { a = new Uint8Array(a); b = new Uint8Array(b); if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; },
  async sha256(bytes) { return new Uint8Array(await S.digest('SHA-256', bytes)); },
  async hmac(key, data) { const k = await S.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return new Uint8Array(await S.sign('HMAC', k, data)); },
  async sub(secret, label) { return C.hmac(secret, te.encode(label)); },
  async aesCbc(dir, key, iv, data) { const k = await S.importKey('raw', key, { name: 'AES-CBC' }, false, [dir]); return new Uint8Array(await S[dir]({ name: 'AES-CBC', iv }, k, data)); },
  rsaPub(n, e, alg, use) { return S.importKey('jwk', { kty: 'RSA', n, e, alg: alg.name === 'RSA-OAEP' ? 'RSA-OAEP' : 'RS256', ext: true }, alg, false, [use]); },
  async verify(n, e, data, sig) { try { const k = await C.rsaPub(n, e, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, 'verify'); return await S.verify('RSASSA-PKCS1-v1_5', k, sig, data); } catch (x) { return false; } },
  async newKeys() {
    const pe = new Uint8Array([1, 0, 1]);
    const sign = await S.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: pe, hash: 'SHA-256' }, true, ['sign', 'verify']);
    const encr = await S.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: pe, hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
    return { sign, encr };
  },
  async pinKey(pin, salt) {
    const base = await S.importKey('raw', te.encode(pin), 'PBKDF2', false, ['deriveKey']);
    return S.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  },
  async wrap(keys, pin) {
    const salt = C.rand(16), iv1 = C.rand(12), iv2 = C.rand(12); const wk = await C.pinKey(pin, salt);
    const w1 = await S.wrapKey('pkcs8', keys.sign.privateKey, wk, { name: 'AES-GCM', iv: iv1 });
    const w2 = await S.wrapKey('pkcs8', keys.encr.privateKey, wk, { name: 'AES-GCM', iv: iv2 });
    const sp = await S.exportKey('jwk', keys.sign.publicKey), ep = await S.exportKey('jwk', keys.encr.publicKey);
    return { salt: C.b64u(salt), iv1: C.b64u(iv1), iv2: C.b64u(iv2), w1: C.b64u(w1), w2: C.b64u(w2), sn: sp.n, se: sp.e, en: ep.n, ee: ep.e };
  },
  async unwrap(w, pin, extractable) {
    const wk = await C.pinKey(pin, C.unb64u(w.salt));
    const sign = await S.unwrapKey('pkcs8', C.unb64u(w.w1), wk, { name: 'AES-GCM', iv: C.unb64u(w.iv1) }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, !!extractable, ['sign']);
    const encr = await S.unwrapKey('pkcs8', C.unb64u(w.w2), wk, { name: 'AES-GCM', iv: C.unb64u(w.iv2) }, { name: 'RSA-OAEP', hash: 'SHA-1' }, !!extractable, ['decrypt']);
    return { sign, encr };
  },
  async code(sn, en) { const h = C.hex(await C.sha256(te.encode(sn + '|' + en))).toUpperCase(); return h.slice(0, 4) + '-' + h.slice(4, 8); },
  // a command for one PC: fields + signature by this phone
  async command(keys, cert, pid, iid, cmd, arg, nowMs, minutes) {
    const ts = nowMs, exp = ts + (minutes || 10) * 60000;
    const text = C.enc([['v', '2'], ['cid', C.hex(C.rand(16))], ['iid', iid], ['cmd', cmd], ['arg', arg || ''], ['ts', ts], ['exp', exp], ['cert', cert], ['pid', pid]]);
    const sig = await S.sign('RSASSA-PKCS1-v1_5', keys.sign, te.encode(text));
    return { wire: 'OTP2.' + C.b64u(te.encode(text)) + '.' + C.b64u(sig), cid: C.dec(text).cid, exp };
  },
  // an answer from a PC: unwrap the key, check the HMAC, decrypt, check the PC's signature
  async open(keys, wire) {
    const p = String(wire).split('.'); if (p.length !== 3 || p[0] !== 'OTR2') return null;
    let k; try { k = new Uint8Array(await S.decrypt({ name: 'RSA-OAEP' }, keys.encr, C.unb64u(p[1]))); } catch (e) { return null; }
    if (k.length !== 64) return null;
    const all = C.unb64u(p[2]); if (all.length < 16 + 16 + 32) return null;
    const blob = all.slice(0, all.length - 32), tag = all.slice(all.length - 32);
    if (!C.same(await C.hmac(k.slice(32), blob), tag)) return null;
    let plain; try { plain = td.decode(await C.aesCbc('decrypt', k.slice(0, 32), blob.slice(0, 16), blob.slice(16))); } catch (e) { return null; }
    const i = plain.lastIndexOf('\ndsig='); if (i < 0) return null;
    const body = plain.slice(0, i), f = C.dec(body), dsig = C.dec(plain.slice(i + 1)).dsig || '';
    if (!f.devn || !dsig) return null;
    const ok = await C.verify(f.devn, f.deve, te.encode(body), C.unb64u(dsig));
    if (!ok) return null;
    return f;
  },
  async pairRequest(secret, pid, name, w) {
    const text = C.enc([['pid', pid], ['name', name], ['sn', w.sn], ['se', w.se], ['en', w.en], ['ee', w.ee], ['ua', (typeof navigator !== 'undefined' ? navigator.userAgent : 'test').slice(0, 160)]]);
    const mac = await C.hmac(await C.sub(secret, 'pair-mac'), te.encode(text));
    return 'OTQ1.' + C.b64u(te.encode(text)) + '.' + C.b64u(mac);
  },
  async pairAnswer(secret, wire) {
    if (!String(wire).startsWith('OTA1.')) return null;
    const all = C.unb64u(wire.slice(5)); if (all.length < 64) return null;
    const blob = all.slice(0, all.length - 32), tag = all.slice(all.length - 32);
    if (!C.same(await C.hmac(await C.sub(secret, 'pair-mac'), blob), tag)) return null;
    try { return C.dec(td.decode(await C.aesCbc('decrypt', await C.sub(secret, 'pair-enc'), blob.slice(0, 16), blob.slice(16)))); } catch (e) { return null; }
  },
  async ownerSigned(text, sigB64u) { return C.verify(OWNER.n, OWNER.e, te.encode(text), C.unb64u(sigB64u)); }
};

// =================================================================== relay (ntfy protocol - ntfy.sh or your VPS)
const R = {
  hdr(token) { return token ? { 'Authorization': 'Bearer ' + token } : {}; },
  // In the Android app (OneToolIT APK) requests go through the phone's own HTTP stack, like any normal app.
  // In a browser they go through fetch(), which always adds the page's Origin.
  native() { try { const c = typeof window !== 'undefined' && window.Capacitor; return !!(c && c.isNativePlatform && c.isNativePlatform() && c.Plugins && c.Plugins.CapacitorHttp); } catch (e) { return false; } },
  isFree(server) { return /^https:\/\/ntfy\.sh\/?$/i.test(String(server || '')); },
  BLOCKED: 'ntfy.sh (the free relay) no longer accepts messages sent from a web page - it refuses every browser, on Wi-Fi and mobile data. Use the OneToolIT Android app (it sends like a normal app), or your own server: on the owner PC open Owner > Phone app > Relay.',
  async req(method, url, token, body) {
    if (R.native()) {
      const r = await window.Capacitor.Plugins.CapacitorHttp.request({ method, url, headers: Object.assign({ 'Content-Type': 'text/plain' }, R.hdr(token)), data: body, responseType: 'text', connectTimeout: 15000, readTimeout: 30000 });
      return { status: r.status, text: typeof r.data === 'string' ? r.data : JSON.stringify(r.data || '') };
    }
    let r;
    try { r = await fetch(url, { method, body, headers: R.hdr(token), cache: 'no-store', referrerPolicy: 'no-referrer' }); }
    catch (e) {
      if (typeof navigator !== 'undefined' && navigator.onLine === false) throw new Error('this phone is offline - check Wi-Fi or mobile data');
      if (method === 'POST' && R.isFree(url.replace(/^(https:\/\/[^/]+).*$/, '$1'))) throw new Error(R.BLOCKED);
      throw new Error('could not reach ' + hostOf(url) + ' (no answer, or the server does not allow this app). Check the server address, or test it in the Relay tab.');
    }
    return { status: r.status, text: await r.text() };
  },
  err(status) { return status === 401 || status === 403 ? 'the server refused the access token (' + status + ')' : status === 429 ? 'too many requests (429) - wait a minute and try again' : 'server answered ' + status; },
  async publish(server, token, topic, body) {
    const r = await R.req('POST', server + '/' + topic, token, body);
    if (r.status === 403 && R.isFree(server) && /blocked/i.test(r.text)) throw new Error(R.BLOCKED);
    if (r.status < 200 || r.status > 299) throw new Error(R.err(r.status));
  },
  async poll(server, token, topic, since) {
    const r = await R.req('GET', server + '/' + topic + '/json?poll=1&since=' + encodeURIComponent(since || '1h'), token);
    if (r.status < 200 || r.status > 299) throw new Error(R.err(r.status));
    const out = []; for (const l of r.text.split('\n')) { if (!l.trim()) continue; try { const m = JSON.parse(l); if (m.event === 'message') out.push(m); } catch (e) { } }
    // ntfy turns messages of 4 KB or more into a file attachment: read the file (only from the same server, max 256 KB)
    for (const m of out) {
      const a = m.attachment;
      if (!a || !a.url || (a.size || 0) > 262144 || String(a.url).indexOf(server.replace(/\/+$/, '') + '/') !== 0) continue;
      try { const f = await R.req('GET', a.url, token); if (f.status >= 200 && f.status < 300) m.message = f.text.trim(); } catch (e) { }
    }
    return out;
  },
  async test(server, token) {
    const topic = 'ot-test-' + C.hex(C.rand(10)), mark = 'test ' + C.hex(C.rand(4));
    const t0 = Date.now(); await R.publish(server, token, topic, mark);
    // ntfy.sh stores new messages with a short delay (about 1 s): ask again for up to 10 s
    for (let i = 0; i < 12; i++) {
      await new Promise(r => setTimeout(r, i === 0 ? 700 : 800));
      const got = await R.poll(server, token, topic, '10m');
      if (got.some(m => m.message === mark)) return Date.now() - t0;
    }
    throw new Error('the message was sent, but it did not come back within 10 seconds (relay slow or overloaded) - try again in a minute');
  }
};
if (typeof module !== 'undefined') { module.exports = { C, R }; }

// =================================================================== storage (IndexedDB - stays on this phone)
const DB = {
  db: null,
  open() { return new Promise((ok, no) => { const r = indexedDB.open('onetool-control', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => { DB.db = r.result; ok(); }; r.onerror = () => no(r.error); }); },
  get(k) { return new Promise((ok, no) => { const r = DB.db.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); }); },
  set(k, v) { return new Promise((ok, no) => { const t = DB.db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => ok(); t.onerror = () => no(t.error); }); },
  del(k) { return new Promise(ok => { const t = DB.db.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = () => ok(); }); },
  clear() { return new Promise(ok => { const t = DB.db.transaction('kv', 'readwrite'); t.objectStore('kv').clear(); t.oncomplete = () => ok(); }); }
};

// =================================================================== app state
const FREE = 'https://ntfy.sh';
let ME = null;          // {pid,name,cert,inbox,owner,wrapped, server,token, prev,prevToken,prevUntil, relayTs}
let KEYS = null;        // unlocked keys (in memory only)
let FLEET = {};         // iid -> {pc,user,os,ip,up,disk,battery,score,accounts,cmdtopic,devn,seen,keyChanged}
let LOG = [];           // activity
let SINCE = {};         // server -> last message id
let tab = 'pcs', pollTimer = null, lastTouch = Date.now(), badPin = 0;
const PENDING = {};     // cid -> {iid,cmd,exp}
const ANS = {};         // iid -> answers shown in the PC sheet (this session)
function addAns(iid, kind, text) { (ANS[iid] = ANS[iid] || []).unshift({ t: Date.now(), kind, text }); ANS[iid] = ANS[iid].slice(0, 30); drawAnswers(); }

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (k === 'onclick') e.addEventListener('click', v); else if (k === 'class') e.className = v; else if (k === 'text') e.textContent = v; else e.setAttribute(k, v); }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const $main = () => document.getElementById('main');
function show(...nodes) { const m = $main(); m.replaceChildren(...nodes); window.scrollTo(0, 0); }
function sheet(...nodes) { const s = h('div', { class: 'sheet' }, h('div', {}, ...nodes)); s.addEventListener('click', e => { if (e.target === s) { s.remove(); if (!document.querySelector('.sheet')) { sheetIid = null; render(); } } }); document.body.append(s); return s; }
function closeSheets() { document.querySelectorAll('.sheet').forEach(x => x.remove()); }
function ago(ms) { const m = Math.round((Date.now() - ms) / 60000); return m < 1 ? 'now' : m < 60 ? m + ' min ago' : m < 1440 ? Math.round(m / 60) + ' h ago' : Math.round(m / 1440) + ' d ago'; }
function hostOf(u) { try { return new URL(u).host; } catch (e) { return u; } }
function relayPill() { const p = document.getElementById('relayPill'); if (!ME) { p.textContent = 'not paired'; return; } p.textContent = ME.server === FREE ? 'Free relay' : hostOf(ME.server); }
async function save() { await DB.set('me', ME); await DB.set('fleet', FLEET); await DB.set('log', LOG.slice(0, 300)); await DB.set('since', SINCE); }
function addLog(kind, text, pc) { LOG.unshift({ t: Date.now(), kind, text, pc: pc || '' }); LOG = LOG.slice(0, 300); }

// =================================================================== start
async function boot() {
  if (!S) { show(h('div', { class: 'card err' }, 'This browser has no secure crypto. Open the app over https (GitHub Pages or your server).')); return; }
  await DB.open();
  ME = await DB.get('me') || null; FLEET = await DB.get('fleet') || {}; LOG = await DB.get('log') || []; SINCE = await DB.get('since') || {};
  badPin = (await DB.get('badpin')) || 0;
  if (!R.native() && 'serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => { });
  document.querySelectorAll('nav a').forEach(a => a.addEventListener('click', e => { e.preventDefault(); tab = a.dataset.tab; render(); }));
  ['click', 'touchstart', 'keydown'].forEach(ev => document.addEventListener(ev, () => lastTouch = Date.now(), { passive: true }));
  setInterval(() => { if (KEYS && Date.now() - lastTouch > 5 * 60000) lockNow(); }, 15000);   // auto-lock after 5 minutes
  document.addEventListener('visibilitychange', () => { if (document.hidden) stopPoll(); else if (KEYS) startPoll(); });
  if (R.native()) {   // Android app: pairing links arrive from the browser's "Open in the OneToolIT app" button
    const A = window.Capacitor.Plugins.App;
    if (A) {
      A.addListener('appUrlOpen', e => { const b = pairBlob(e && e.url); if (b) pairStart(b); });
      try { const l = await A.getLaunchUrl(); const b = pairBlob(l && l.url); if (b) return pairStart(b); } catch (e) { }
    }
  }
  const m = pairBlob(location.href);
  if (m) { history.replaceState(null, '', location.pathname); return pairStart(m); }
  relayPill();
  if (!ME) return welcome();
  unlockScreen();
}

function pairBlob(u) { const m = String(u || '').match(/[#?&]pair=([A-Za-z0-9_-]+)/); return m ? m[1] : null; }
const APK_URL = 'https://jugger477.github.io/pc-passport/control/OneToolIT.apk';
function isAndroid() { return typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent || ''); }
// opens the installed Android app with this pairing (explicit package: works without verified app links)
function appIntent(blob) { return 'intent://jugger477.github.io/pc-passport/control/?pair=' + blob + '#Intent;scheme=https;package=com.noel.onetoolit;S.browser_fallback_url=' + encodeURIComponent(APK_URL) + ';end'; }
function welcome() {
  document.getElementById('nav').classList.add('hidden');
  const link = h('input', { placeholder: 'Paste the pairing link here', autocomplete: 'off' }), lmsg = h('p', { class: 'muted' }, '');
  show(h('div', { class: 'card' }, h('h2', { text: 'Welcome' }),
    h('p', {}, 'This app controls your PCs that run OneTool IT.'),
    h('p', { class: 'muted' }, 'To start, on the owner PC open OneTool IT > Owner > Phone app > Pair a phone, and scan the QR code with this phone\'s camera.' + (R.native() ? ' The page opens in the browser: tap "Open in the OneToolIT app" there.' : '')),
    h('label', {}, 'Or paste the pairing link'), link, lmsg,
    h('button', { onclick: () => { const b = pairBlob(link.value); if (!b) { lmsg.textContent = 'That is not a pairing link (it must contain #pair=).'; lmsg.className = 'err'; return; } pairStart(b); } }, 'Pair with this link'),
    R.native() ? '' : (isAndroid()
      ? h('p', { class: 'muted' }, 'On Android, use the OneToolIT app: ', h('a', { href: APK_URL }, 'download it here'), ' (the free relay does not accept messages from web pages).')
      : h('p', { class: 'muted' }, 'Tip: add this page to your home screen (Share > Add to Home Screen on iPhone).'))));
}

// =================================================================== PIN
function pinPad(title, sub, onDone, minLen) {
  let v = '';
  const dots = h('div', { class: 'dots' }), msg = h('div', { class: 'muted', style: 'text-align:center;min-height:20px' }, sub || '');
  const upd = () => dots.textContent = '•'.repeat(v.length);
  const keys = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '⌫', '0', 'OK'].map(k => h('button', { onclick: async () => {
    if (k === '⌫') v = v.slice(0, -1); else if (k === 'OK') { if (v.length < (minLen || 6)) { msg.textContent = 'At least ' + (minLen || 6) + ' digits.'; return; } const r = await onDone(v, msg); v = ''; if (r === false) { } } else if (v.length < 12) v += k; upd();
  } }, k));
  return h('div', { class: 'card' }, h('h2', { text: title }), dots, msg, h('div', { class: 'pinpad' }, keys));
}

function unlockScreen() {
  document.getElementById('nav').classList.add('hidden');
  show(pinPad('Unlock', badPin ? (10 - badPin) + ' tries left before this phone is unpaired' : 'Enter your PIN', async (pin, msg) => {
    msg.textContent = 'Checking…';
    try { KEYS = await C.unwrap(ME.wrapped, pin, false); badPin = 0; await DB.set('badpin', 0); lastTouch = Date.now(); document.getElementById('nav').classList.remove('hidden'); startPoll(); render(); }
    catch (e) {
      badPin++; await DB.set('badpin', badPin);
      if (badPin >= 10) { await DB.clear(); ME = null; KEYS = null; msg.textContent = ''; alert('10 wrong PINs: the keys on this phone were erased. Pair it again from the owner PC.'); return welcome(); }
      msg.textContent = 'Wrong PIN - ' + (10 - badPin) + ' tries left.';
    }
  }));
}
function lockNow() { KEYS = null; stopPoll(); closeSheets(); unlockScreen(); }

// =================================================================== pairing
async function pairStart(blob) {
  let f; try { f = C.dec(td.decode(C.unb64u(blob))); } catch (e) { f = {}; }
  f.blob = blob;
  if (f.v !== '1' || !f.topic || !f.secret || !f.server) return show(h('div', { class: 'card err' }, 'This pairing link is damaged. Show the QR code again on the owner PC.'));
  if (Date.now() > +f.until) return show(h('div', { class: 'card err' }, 'This pairing code expired (15 minutes). Make a new one on the owner PC.'));
  if (ME) { if (!confirm('This phone is already paired. Pair it again (the old pairing is replaced)?')) return boot(); }
  const name = h('input', { placeholder: 'Name of this phone (e.g. Noel iPhone)', maxlength: '40' });
  const chk = h('p', { class: 'muted' }, 'Checking the connection to the relay…');
  const go = h('button', { class: 'prim', disabled: 'disabled', onclick: () => { if (!name.value.trim()) { name.focus(); return; } pairPin(f, name.value.trim()); } }, 'Continue');
  show(h('div', { class: 'card' }, h('h2', { text: 'Pair with ' + (f.owner || 'the owner PC') }),
    h('p', { class: 'muted' }, 'Relay: ' + (f.server === FREE ? 'free (ntfy.sh)' : hostOf(f.server))),
    chk, h('label', {}, 'Phone name'), name, go));
  // test BEFORE making keys and a PIN, so a blocked relay is reported at once, with the reason
  try { const ms = await R.test(f.server, f.token); chk.textContent = '✔ Relay works (' + ms + ' ms)'; chk.className = 'ok'; go.removeAttribute('disabled'); }
  catch (e) {
    chk.textContent = '✖ The phone cannot use this relay: ' + e.message; chk.className = 'err';
    if (!R.native() && isAndroid()) chk.after(h('div', {},
      h('a', { class: 'btn prim', href: appIntent(f.blob) }, 'Open in the OneToolIT app'),
      h('p', { class: 'muted' }, 'Not installed yet? ', h('a', { href: APK_URL }, 'Download OneToolIT.apk'), ', install it, then scan the QR code again.')));
  }
}
function pairPin(f, name) {
  show(pinPad('Choose a PIN', '6 to 12 digits. It locks this app and its keys.', (p1) => {
    show(pinPad('Repeat the PIN', '', async (p2, msg) => { if (p2 !== p1) { msg.textContent = 'The PINs are different. Start again.'; setTimeout(() => pairPin(f, name), 900); return; } pairGo(f, name, p1); }));
  }));
}
async function pairGo(f, name, pin) {
  const st = h('p', { class: 'muted' }, 'Making this phone\'s keys (a few seconds)…'), codeBox = h('div', { class: 'code' }, '');
  show(h('div', { class: 'card' }, h('h2', { text: 'Pairing' }), st, codeBox));
  try {
    const keys = await C.newKeys(); const wrapped = await C.wrap(keys, pin);
    const secret = C.unb64u(f.secret), pid = C.hex(C.rand(16));
    const wire = await C.pairRequest(secret, pid, name, wrapped);
    await R.publish(f.server, f.token, f.topic, wire);
    codeBox.textContent = await C.code(wrapped.sn, wrapped.en);
    st.textContent = 'Check that the owner PC shows the same code, then click Approve there (and type the owner password). Waiting…';
    for (let i = 0; i < 180; i++) {
      await new Promise(r => setTimeout(r, 4000));
      const msgs = await R.poll(f.server, f.token, f.topic, '30m').catch(() => []);
      for (const m of msgs) {
        const a = await C.pairAnswer(secret, m.message); if (!a || a.pid !== pid) continue;
        ME = { pid, name, cert: a.cert, inbox: a.inbox, owner: a.owner, wrapped, server: a.server, token: a.token || '', prev: '', prevToken: '', prevUntil: 0, relayTs: 0 };
        FLEET = {}; LOG = []; SINCE = {}; await save(); await DB.set('badpin', 0); badPin = 0;
        KEYS = await C.unwrap(wrapped, pin, false);
        addLog('ok', 'Paired with ' + (a.owner || 'the owner PC') + '. PCs appear within a few minutes.'); await save();
        relayPill(); document.getElementById('nav').classList.remove('hidden'); startPoll(); tab = 'pcs'; return render();
      }
    }
    st.textContent = 'No approval in 12 minutes. Make a new QR code on the owner PC.'; st.className = 'err';
  } catch (e) { st.textContent = 'Pairing failed: ' + e.message; st.className = 'err'; }
}

// =================================================================== receiving (current server + previous one for 7 days)
function servers() { const l = [[ME.server, ME.token]]; if (ME.prev && Date.now() < ME.prevUntil && ME.prev !== ME.server) l.push([ME.prev, ME.prevToken]); return l; }
function startPoll() { stopPoll(); pull(); pollTimer = setInterval(pull, 4000); }
function stopPoll() { if (pollTimer) clearInterval(pollTimer); pollTimer = null; }
let pulling = false, relayErr = '';
async function pull() {
  if (pulling || !KEYS || !ME) return; pulling = true; let changed = false;
  try {
    for (const [sv, tk] of servers()) {
      let msgs; try { msgs = await R.poll(sv, tk, ME.inbox, SINCE[sv] || '12h'); relayErr = ''; } catch (e) { relayErr = hostOf(sv) + ': ' + e.message; continue; }
      for (const m of msgs) { SINCE[sv] = m.id; const f = await C.open(KEYS, m.message); if (f) { await onMessage(f); changed = true; } }
    }
    for (const [cid, p] of Object.entries(PENDING)) if (Date.now() > p.exp + 30000) { const t = 'No answer to "' + p.cmd + '" - the PC is probably off or offline (the command has expired and will not run later).'; addLog('bad', t, p.pc); addAns(p.iid, 'bad', t); delete PENDING[cid]; changed = true; }
  } finally { pulling = false; }
  const pill = document.getElementById('relayPill'); pill.classList.toggle('bad', !!relayErr); pill.classList.toggle('ok', !relayErr);
  if (changed) { await save(); if (!document.querySelector('.sheet')) render(); }
}
async function onMessage(f) {
  const iid = f.iid; if (!iid) return;
  // pin each PC's device key the first time (trust on first use) - a change is shown as a warning
  const old = FLEET[iid];
  if (old && old.devn && old.devn !== f.devn) { old.keyChanged = true; addLog('bad', 'WARNING: ' + (f.pc || iid) + ' answered with a DIFFERENT device key. If OneTool IT was not reinstalled there, do not trust it.', f.pc); return; }
  if (f.t === 'hello') { FLEET[iid] = Object.assign(old || {}, { pc: f.pc, user: f.user, os: f.os, ip: f.ip, up: f.up, disk: f.disk, battery: f.battery, score: f.score, accounts: f.accounts, cmdtopic: f.cmdtopic, devn: f.devn, ver: f.ver, relay: f.relay, seen: Date.now() }); }
  else if (f.t === 'result') {
    if (FLEET[iid]) FLEET[iid].seen = Date.now();
    delete PENDING[f.cid];
    addLog(f.ok === '1' ? 'ok' : 'bad', f.text, f.pc);
    addAns(iid, f.ok === '1' ? 'ok' : 'bad', f.text);
  } else if (f.t === 'relay') {
    // a server switch, signed by the OWNER KEY (checked here with the owner's public key built into this app)
    const ok = await C.ownerSigned('otrl1|' + f.server + '|' + (f.token || '') + '|' + f.ts, f.osig);
    if (!ok) { addLog('bad', 'Refused a server change that was not signed by the owner.'); return; }
    if (+f.ts <= (ME.relayTs || 0)) return;
    switchRelay(f.server, f.token || '', +f.ts); addLog('ok', 'The owner moved everything to ' + (f.server === FREE ? 'the free relay (ntfy.sh)' : hostOf(f.server)) + '. The old one is still checked for 7 days.');
  }
}
function switchRelay(server, token, ts) {
  if (server !== ME.server) { ME.prev = ME.server; ME.prevToken = ME.token; ME.prevUntil = Date.now() + 7 * 86400000; }
  ME.server = server; ME.token = server === FREE ? '' : token; if (ts) ME.relayTs = ts; relayPill();
}

// =================================================================== sending a command
async function send(iid, cmd, arg) {
  const pc = FLEET[iid]; if (!pc || !pc.cmdtopic) throw new Error('unknown PC');
  if (pc.keyChanged) throw new Error('this PC\'s device key changed - re-pair or check the PC first');
  const c = await C.command(KEYS, ME.cert, ME.pid, iid, cmd, arg, Date.now(), 10);
  PENDING[c.cid] = { iid, cmd, exp: c.exp, pc: pc.pc };
  let sent = 0, err = '';
  for (const [sv, tk] of servers()) { try { await R.publish(sv, tk, pc.cmdtopic, c.wire); sent++; } catch (e) { err = e.message; } }
  if (!sent) { delete PENDING[c.cid]; throw new Error(err || 'could not reach the relay'); }
  addLog('wait', 'Sent "' + cmd + '" - waiting for the answer (valid 10 min).', pc.pc); addAns(iid, 'wait', 'Sent "' + cmd + '" - waiting for the answer…'); await save();
  setTimeout(pull, 1500);
}

// =================================================================== screens
function render() {
  document.querySelectorAll('nav a').forEach(a => a.classList.toggle('on', a.dataset.tab === tab));
  if (tab === 'pcs') return pcsScreen(); if (tab === 'activity') return activityScreen(); return settingsScreen();
}
function online(p) { return p.seen && Date.now() - p.seen < 40 * 60000; }
function pcsScreen() {
  const list = Object.entries(FLEET).sort((a, b) => (online(b[1]) - online(a[1])) || String(a[1].pc).localeCompare(b[1].pc));
  const q = h('input', { placeholder: 'Search PCs, users, IP…' });
  const box = h('div');
  const draw = () => {
    const t = q.value.toLowerCase();
    box.replaceChildren(...list.filter(([, p]) => !t || [p.pc, p.user, p.ip].join(' ').toLowerCase().includes(t)).map(([iid, p]) =>
      h('div', { class: 'card pc', onclick: () => pcSheet(iid) }, h('span', { class: 'dot' + (online(p) ? ' on' : '') }),
        h('div', {}, h('b', { text: (p.keyChanged ? '⚠ ' : '') + p.pc }), h('small', { text: p.user || '' }), h('small', { text: p.ip || '' })),
        h('div', { class: 'r' }, online(p) ? 'online' : 'last seen ' + ago(p.seen), p.score ? h('div', { text: 'Shield ' + p.score }) : '', p.battery ? h('div', { text: '🔋 ' + p.battery }) : ''))));
    if (!list.length) box.replaceChildren(h('div', { class: 'card muted' }, 'No PC yet. PCs appear here within a few minutes of pairing (OneTool IT must be open on them, it starts with Windows).'));
  };
  q.addEventListener('input', draw); draw();
  show(h('h2', { text: list.length + ' PC' + (list.length === 1 ? '' : 's') + ' · ' + list.filter(x => online(x[1])).length + ' online' }), q, box,
    relayErr ? h('div', { class: 'card err' }, 'Relay problem: ' + relayErr) : '');
}
let sheetIid = null;
function drawAnswers() {
  const box = document.getElementById('answers'); if (!box || !sheetIid) return;
  const l = ANS[sheetIid] || [];
  box.replaceChildren(...(l.length ? l.map(a => h('div', { class: 'log ' + a.kind }, h('i', { text: new Date(a.t).toLocaleTimeString() }), a.text)) : [h('div', { class: 'muted' }, 'Answers from this PC appear here.')]));
}
function pcSheet(iid) {
  closeSheets(); sheetIid = iid; const p = FLEET[iid]; if (!p) return;
  const out = h('div', { id: 'answers' });
  const run = async (cmd, arg) => { try { await send(iid, cmd, arg); } catch (e) { addAns(iid, 'bad', e.message); } };
  const confirmRun = (q, cmd, arg) => { if (confirm(q + '\n\nPC: ' + p.pc)) run(cmd, arg); };
  const kv = (k, v) => v ? h('div', { class: 'kv' }, h('span', { text: k }), h('span', { text: v })) : '';
  const s = sheet(
    h('h2', { text: p.pc }),
    p.keyChanged ? h('div', { class: 'log bad' }, 'This PC\'s device key changed. Commands are blocked until you check it.') : '',
    kv('Signed in', p.user), kv('Windows', p.os), kv('IP', p.ip), kv('Up for', p.up ? p.up + ' h' : ''), kv('Disk', p.disk), kv('Battery', p.battery), kv('Cyber Shield', p.score), kv('OneTool IT', p.ver), kv('Relay', p.relay), kv('Last seen', p.seen ? ago(p.seen) : ''),
    h('div', { class: 'grid' },
      h('button', { onclick: () => run('status') }, 'Status'), h('button', { onclick: () => run('lock') }, 'Lock'),
      h('button', { onclick: () => { const t = prompt('Message to show on the screen:'); if (t) run('message', t); } }, 'Message'),
      h('button', { onclick: () => run('users') }, 'Accounts'),
      h('button', { class: 'danger', onclick: () => restartAsk('restart') }, 'Restart'), h('button', { class: 'danger', onclick: () => restartAsk('shutdown') }, 'Shut down'),
      h('button', { onclick: () => run('cancel') }, 'Cancel restart'), h('button', { onclick: () => run('ping') }, 'Ping'),
      h('button', { class: 'danger', onclick: () => { const m = prompt('Cut the internet for how many minutes? (5-240)\nIt comes back by itself after that.', '30'); if (m) confirmRun('Cut the internet for ' + m + ' minutes? The PC cannot be reached until it comes back.', 'cutnet', m); } }, 'Cut internet'),
      h('button', { onclick: () => run('netback') }, 'Internet back')),
    accountsBox(p, run, confirmRun),
    h('h2', { text: 'Answers' }), out,
    h('button', { onclick: () => { sheetIid = null; s.remove(); render(); } }, 'Close'));
  drawAnswers();
  function restartAsk(cmd) {
    const what = cmd === 'restart' ? 'Restart' : 'Shut down';
    const x = sheet(h('h2', { text: what + ' ' + p.pc + '?' }), h('p', { class: 'muted' }, 'The user sees a warning and can save their work.'),
      h('button', { class: 'danger', onclick: () => { x.remove(); run(cmd, '60'); } }, what + ' in 1 minute'),
      h('button', { class: 'danger', onclick: () => { x.remove(); run(cmd, '300'); } }, what + ' in 5 minutes'),
      h('button', { class: 'danger', onclick: () => { x.remove(); if (confirm(what + ' NOW, without waiting?')) run(cmd, 'now'); } }, what + ' now'),
      h('button', { onclick: () => x.remove() }, 'Cancel'));
  }
}
function accountsBox(p, run, confirmRun) {
  const acc = String(p.accounts || '').split(';').filter(Boolean).map(x => x.split(':'));
  if (!acc.length) return '';
  return h('div', {}, h('h2', { text: 'OneTool IT accounts' }), ...acc.map(([n, st, role]) => h('div', { class: 'kv' }, h('span', { text: n + ' · ' + (role || '') }),
    st === 'Active' ? h('a', { href: '#', class: 'err', onclick: e => { e.preventDefault(); const msg = prompt('Deactivate ' + n + '. Message the user will see:', 'Your access was paused. Contact your IT department.'); if (msg !== null) confirmRun('Deactivate account ' + n + '?', 'revoke', n + '|keep|' + msg); } }, 'Deactivate')
      : h('a', { href: '#', class: 'okc', onclick: e => { e.preventDefault(); confirmRun('Reactivate account ' + n + '?', 'restore', n); } }, st + ' · Reactivate'))));
}
function activityScreen() {
  show(h('h2', { text: 'Activity' }), ...(LOG.length ? LOG.slice(0, 150).map(l => h('div', { class: 'log ' + l.kind }, h('i', { text: new Date(l.t).toLocaleString() + (l.pc ? ' · ' + l.pc : '') }), l.text)) : [h('div', { class: 'card muted' }, 'Nothing yet.')]));
}
function settingsScreen() {
  const mode = h('select', {}, h('option', { value: 'free' }, 'Free relay (ntfy.sh)'), h('option', { value: 'vps' }, 'My own server (VPS)'));
  mode.value = ME.server === FREE ? 'free' : 'vps';
  const url = h('input', { placeholder: 'https://alerts.mycompany.com', value: ME.server === FREE ? '' : ME.server, autocapitalize: 'off', autocorrect: 'off' });
  const tok = h('input', { placeholder: 'Access token (tk_…)', type: 'password', value: ME.server === FREE ? '' : ME.token, autocapitalize: 'off' });
  const res = h('div', { class: 'muted' });
  const vpsBox = h('div', {}, h('label', {}, 'Server address'), url, h('label', {}, 'Access token'), tok);
  const syncVis = () => vpsBox.classList.toggle('hidden', mode.value !== 'vps'); mode.addEventListener('change', syncVis); syncVis();
  const target = () => mode.value === 'free' ? [FREE, ''] : [url.value.trim().replace(/\/+$/, ''), tok.value.trim()];
  show(
    h('h2', { text: 'Relay server' }),
    h('div', { class: 'card' }, h('p', { class: 'muted' }, 'Now: ' + (ME.server === FREE ? 'free relay (ntfy.sh)' : hostOf(ME.server)) + (ME.prev && Date.now() < ME.prevUntil ? ' · also checking ' + hostOf(ME.prev) + ' until ' + new Date(ME.prevUntil).toLocaleDateString() : '')),
      h('p', { class: 'muted' }, 'To move ALL your PCs, use the owner PC (Owner > Phone app > Switch server): it moves the PCs and this phone together. Change it here only to follow a switch by hand.'),
      mode, vpsBox,
      h('button', { onclick: async () => { const [s, t] = target(); if (!/^https:\/\/[^/]+$/.test(s)) { res.textContent = 'Use an https:// address without a path.'; return; } res.textContent = 'Testing…'; try { res.textContent = '✔ Works (' + await R.test(s, t) + ' ms)'; } catch (e) { res.textContent = '✖ ' + e.message; } } }, 'Test'),
      h('button', { class: 'prim', onclick: async () => { const [s, t] = target(); if (!/^https:\/\/[^/]+$/.test(s)) { res.textContent = 'Use an https:// address without a path.'; return; } try { await R.test(s, t); } catch (e) { if (!confirm('The test failed (' + e.message + '). Switch anyway?')) return; } switchRelay(s, t, 0); addLog('ok', 'Relay changed on this phone to ' + hostOf(s) + '.'); await save(); render(); } }, 'Use this server'),
      res),
    h('h2', { text: 'Security' }),
    h('div', { class: 'card' },
      h('div', { class: 'kv' }, h('span', { text: 'This phone' }), h('span', { text: ME.name })),
      h('div', { class: 'kv' }, h('span', { text: 'Paired with' }), h('span', { text: ME.owner || '' })),
      h('div', { class: 'kv' }, h('span', { text: 'Phone id' }), h('span', { text: ME.pid.slice(0, 8) + '…' })),
      h('button', { onclick: lockNow }, 'Lock now'),
      h('button', { onclick: changePin }, 'Change PIN'),
      h('button', { class: 'danger', onclick: async () => { if (!confirm('Erase this phone\'s keys and unpair it? Also revoke it on the owner PC (Owner > Phone app).')) return; await DB.clear(); ME = null; KEYS = null; stopPoll(); relayPill(); welcome(); } }, 'Unpair and erase')),
    h('p', { class: 'muted', style: 'text-align:center' }, 'OneTool IT Control 5.3.4'));
}
function changePin() {
  show(pinPad('Current PIN', '', async (old, msg) => {
    let ext; try { ext = await C.unwrap(ME.wrapped, old, true); } catch (e) { msg.textContent = 'Wrong PIN.'; return; }
    show(pinPad('New PIN', '6 to 12 digits', (p1) => {
      show(pinPad('Repeat the new PIN', '', async (p2, m2) => {
        if (p1 !== p2) { m2.textContent = 'Different - start again.'; setTimeout(changePin, 900); return; }
        const sp = ME.wrapped; const salt = C.rand(16), iv1 = C.rand(12), iv2 = C.rand(12); const wk = await C.pinKey(p1, salt);
        const w1 = await S.wrapKey('pkcs8', ext.sign, wk, { name: 'AES-GCM', iv: iv1 }), w2 = await S.wrapKey('pkcs8', ext.encr, wk, { name: 'AES-GCM', iv: iv2 });
        ME.wrapped = Object.assign({}, sp, { salt: C.b64u(salt), iv1: C.b64u(iv1), iv2: C.b64u(iv2), w1: C.b64u(w1), w2: C.b64u(w2) }); ext = null;
        await save(); addLog('ok', 'PIN changed.'); tab = 'settings'; render();
      }));
    }));
  }));
}

if (typeof window !== 'undefined' && typeof module === 'undefined') boot().catch(e => show(h('div', { class: 'card err' }, 'Error: ' + e.message)));
