// The phone's own key and settings, kept where both the page and the service worker can read them (IndexedDB).
'use strict';
const PhoneStore = (function () {
  const open = () => new Promise((ok, bad) => {
    const r = indexedDB.open('wsa-phone', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => ok(r.result); r.onerror = () => bad(r.error);
  });
  async function get(k) {
    const db = await open();
    return new Promise((ok, bad) => { const r = db.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => ok(r.result); r.onerror = () => bad(r.error); });
  }
  async function set(k, v) {
    const db = await open();
    return new Promise((ok, bad) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => ok(); t.onerror = () => bad(t.error); });
  }
  // Ask the box: at the office address (Wi-Fi or the VPN), else through its away port when the administrator allows
  // that (Settings, Phone app). The one that answered last is tried first.
  async function call(path, opts) {
    const key = await get('key');
    const away = await get('away');
    const last = await get('base');
    const init = Object.assign({ credentials: 'omit', cache: 'no-store' }, opts || {});
    delete init.office;
    init.headers = Object.assign({ 'X-WSA-Phone': key || '', 'X-WSA': '1' }, (opts && opts.body) ? { 'Content-Type': 'application/json' } : {});
    // (office: the office address only: the Assistant is never asked through the away port)
    let bases = away && !(opts && opts.office) ? [location.origin, away] : [location.origin];
    if (last && bases.indexOf(last) > 0) bases = [last].concat(bases.filter((b) => b !== last));
    let err;
    for (const base of bases) {
      try {
        const r = await fetch(base + path, Object.assign({}, init, { signal: AbortSignal.timeout(6000) }));
        if (r.status === 404 && base === away) { err = new Error('Answering away from the office is turned off on the box.'); continue; }
        if (base !== last && !(opts && opts.office)) await set('base', base);
        return r;
      } catch (e) { err = e; }
    }
    throw (err && err.message && err.name !== 'TypeError' && err.name !== 'TimeoutError') ? err
      : new Error(away ? 'The box cannot be reached.' : 'The box cannot be reached: connect to the office Wi-Fi or the VPN.');
  }
  return { get, set, call };
})();
