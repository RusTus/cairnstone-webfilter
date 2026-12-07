// Browser extension for the web filter (built and signed by the filter box; see webui/wsaweb/extension.py).
// Reports to the box, about once a minute:
//   - each page opened in a tab (not frames, not background loads), with its title and HOW it was opened:
//     a clicked link, typed in the address bar, a bookmark, back/forward, a reload, a form...
//   - how long each page was in front: its tab active, the browser window focused, the person not idle.
//   - the words searched for on the big search sites (Google, Bing, DuckDuckGo, Yahoo, YouTube, Ecosia, Brave),
//     unless the administrator turns that off (Group Policy: send_searches = 0)
//   - the Windows user and computer names, when Group Policy gives them (user, computer: %LogonUser%, %ComputerName%)
// Not sent: what is on the page, anything typed into it, cookies, passwords. The part of the address after '?' only
// when the administrator turns that on (Group Policy: send_query).
// Where to: the box's office address first, then its away address (the box's public name), with this browser's own
// key (asked for once with the key from Group Policy). When neither answers, reports wait here and go when one does.
// Away (only the away address answers), reports are kept back when the administrator says so (never, or only in
// working hours); the box checks that too.
// Blocking while away (unless the administrator turns it off): when the office address does not answer, pages are
// checked here against the rules of the laptop's policy group and the away filter (a compact copy of the category
// lists, rules.js), and blocked ones show this extension's own block page. In the office it does nothing: the box
// filters.
'use strict';
importScripts('rules.js');
const BOX = '__BOX__';
const AWAY = '__AWAY__';
const FLUSH_MINUTES = 1;
const IDLE_SECONDS = 60;
const SEGMENT_SECONDS = 300;   // a page in front for a long time is reported in 5-minute pieces (the live view)
const MAX_QUEUE = 20000;   // about two weeks of a busy browser, when the box cannot be reached
const FILTER_KEY = 'https://away-filter.invalid/filter';   // where the away filter is kept (the extension's cache)

const now = () => Math.floor(Date.now() / 1000);
const local = (k, d) => chrome.storage.local.get(k).then((o) => (o[k] === undefined ? d : o[k]));
const session = (k, d) => chrome.storage.session.get(k).then((o) => (o[k] === undefined ? d : o[k]));

async function managed() {
  try { return await chrome.storage.managed.get(null); } catch (e) { return {}; }
}

async function installId() {
  let id = await local('install', '');
  if (!id) { id = crypto.randomUUID(); await chrome.storage.local.set({ install: id }); }
  return id;
}

function clean(u, keepQuery) {
  try {
    const x = new URL(u);
    if (x.protocol !== 'http:' && x.protocol !== 'https:') return null;
    if (BOX && u.startsWith(BOX + '/')) return null;   // the box itself
    x.hash = ''; x.username = ''; x.password = '';
    if (!keepQuery) x.search = '';
    return x.href.slice(0, 600);
  } catch (e) { return null; }
}

// The words of a search on a search site, from its address ('' when it is not one).
const ENGINES = [
  [/(^|\.)google\.[a-z.]+$/, /^\/search/, 'q'],
  [/(^|\.)bing\.com$/, /^\/search/, 'q'],
  [/(^|\.)duckduckgo\.com$/, /^\/(html\/?)?$/, 'q'],
  [/(^|\.)search\.yahoo\.com$/, /^\/search/, 'p'],
  [/(^|\.)youtube\.com$/, /^\/results/, 'search_query'],
  [/(^|\.)ecosia\.org$/, /^\/search/, 'q'],
  [/^search\.brave\.com$/, /^\/search/, 'q'],
];
function searchOf(u) {
  try {
    const x = new URL(u);
    for (const [host, path, key] of ENGINES) {
      if (host.test(x.hostname) && path.test(x.pathname)) return (x.searchParams.get(key) || '').replace(/\s+/g, ' ').trim().slice(0, 200);
    }
  } catch (e) { /* not an address */ }
  return '';
}

// One queue, kept in storage so nothing is lost when the browser stops the worker.
let chain = Promise.resolve();
function queue(ev) {
  chain = chain.then(async () => {
    if (!(await mayKeep(ev.t))) return;
    const q = await local('queue', []);
    q.push(ev);
    if (q.length > MAX_QUEUE) q.splice(0, q.length - MAX_QUEUE);
    await chrome.storage.local.set({ queue: q });
  });
  return chain;
}

// ---- pages opened ----
const titles = new Map();  // "tab url" -> title, as titles come in (the tab may have moved on when the report is made)
chrome.tabs.onUpdated.addListener((id, info, tab) => {
  if (info.title && tab.url) {
    titles.set(id + ' ' + clean(tab.url, true), info.title.slice(0, 300));
    if (titles.size > 500) titles.delete(titles.keys().next().value);
  }
});
chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (d.frameId !== 0 || d.tabId < 0) return;
  const m = await managed();
  const url = clean(d.url, m.send_query === true);
  if (!url) return;
  const t = now();
  setTimeout(async () => {  // the title comes a moment later
    let title = '', incog = false;
    try {
      const tab = await chrome.tabs.get(d.tabId);
      incog = !!tab.incognito;
      const full = clean(d.url, true);
      if (tab.url && clean(tab.url, true) === full) title = (tab.title || '').slice(0, 300);
      else title = titles.get(d.tabId + ' ' + full) || '';
    } catch (e) { /* closed */ }
    queue({ k: 'nav', t, url, title, how: d.transitionType, q: d.transitionQualifiers || [], tab: d.tabId, incog });
  }, 4000);
  refocus();
});

// ---- searches (also the ones a page makes without loading a new page, like YouTube's) ----
const lastSearch = new Map();  // tab -> [words, time]
async function noteSearch(d) {
  if (d.frameId !== 0 || d.tabId < 0) return;
  const words = searchOf(d.url);
  if (!words) return;
  const m = await managed();
  if (m.send_searches === false) return;
  const t = now(), was = lastSearch.get(d.tabId);
  if (was && was[0] === words && t - was[1] < 30) return;  // the same search, loaded twice
  lastSearch.set(d.tabId, [words, t]);
  if (lastSearch.size > 200) lastSearch.delete(lastSearch.keys().next().value);
  const url = clean(d.url, m.send_query === true);
  if (url) queue({ k: 'search', t, url, search: words });
}
chrome.webNavigation.onCommitted.addListener(noteSearch);
chrome.webNavigation.onHistoryStateUpdated.addListener(noteSearch);

// ---- time in front ----
async function current() {
  if ((await session('idle', 'active')) !== 'active') return null;
  const w = await chrome.windows.getLastFocused({ populate: false }).catch(() => null);
  if (!w || !w.focused) return null;
  const [tab] = await chrome.tabs.query({ active: true, windowId: w.id });
  if (!tab || !tab.url) return null;
  const m = await managed();
  const url = clean(tab.url, m.send_query === true);
  return url ? { url, title: (tab.title || '').slice(0, 300), tab: tab.id, incog: !!tab.incognito } : null;
}

let focusChain = Promise.resolve();
function refocus(force) {
  focusChain = focusChain.then(async () => {
    const was = await session('front', null);
    const cur = await current();
    const t = now();
    const same = was && cur && was.url === cur.url && was.tab === cur.tab;
    if (same && !force) {
      if (cur.title && cur.title !== was.title) { was.title = cur.title; await chrome.storage.session.set({ front: was }); }
      return;
    }
    if (was) {
      const secs = t - was.start;
      if (secs >= 2) await queue({ k: 'active', t: was.start, secs, url: was.url, title: cur && same ? cur.title : was.title });
    }
    await chrome.storage.session.set({ front: cur ? { ...cur, start: t } : null });
  });
  return focusChain;
}

chrome.tabs.onActivated.addListener(() => refocus());
chrome.tabs.onUpdated.addListener((id, info) => { if (info.title || info.url) refocus(); });
chrome.windows.onFocusChanged.addListener(() => refocus());
chrome.idle.setDetectionInterval(IDLE_SECONDS);
chrome.idle.onStateChanged.addListener(async (s) => { await chrome.storage.session.set({ idle: s }); refocus(); });

// ---- away from the office: what the administrator lets it report ----
async function mayKeep(t) {
  if (await session('where', 'office') !== 'away') return true;
  const c = await local('config', null);
  if (!c || c.away_report === 'always') return true;
  if (c.away_report === 'off') return false;
  const d = new Date(t * 1000);
  const hm = String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  return (c.work_days || []).indexOf((d.getDay() + 6) % 7) >= 0 && hm >= c.work_from && hm < c.work_to;
}

// ---- sending ----
const names = (m) => ({ user: typeof m.user === 'string' ? m.user.slice(0, 64) : '',
  computer: typeof m.computer === 'string' ? m.computer.slice(0, 64) : '' });
const post = (url, headers, body) => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers },
  body: JSON.stringify(body), credentials: 'omit', cache: 'no-store' });

// This browser's own key, asked for with the key from Group Policy ('' when the box does not answer).
async function ownKey(where, m) {
  let k = await local('key', '');
  if (k) return k;
  try {
    const r = await post(where + '/api/ext/enrol', { 'X-WSA-Ext': m.token }, { install: await installId(), ...names(m) });
    if (!r.ok) return '';
    const x = await r.json();
    await chrome.storage.local.set({ key: x.key, config: { away_report: x.away_report, work_days: x.work_days,
      work_from: x.work_from, work_to: x.work_to, t: now() } });
    return x.key;
  } catch (e) { return ''; }
}

// Send to one address: true when the box took them; null when it could not be reached.
async function sendTo(where, m, body) {
  const key = await ownKey(where, m);
  const headers = key ? { 'X-WSA-Install': await installId(), 'X-WSA-Key': key } : { 'X-WSA-Ext': m.token };
  let r;
  try { r = await post(where + '/api/ext/events', headers, body); } catch (e) { return null; }
  if (r.status === 401 && key) await chrome.storage.local.remove('key');  // the box forgot it: ask again next time
  return r.ok;
}

async function refreshConfig(where) {
  const c = await local('config', null);
  const key = await local('key', '');
  if (!key || (c && now() - c.t < 3600)) return;
  try {
    const r = await fetch(where + '/api/ext/config', { headers: { 'X-WSA-Install': await installId(), 'X-WSA-Key': key },
      credentials: 'omit', cache: 'no-store' });
    if (r.ok) await chrome.storage.local.set({ config: { ...(await r.json()), t: now() } });
  } catch (e) { /* next hour */ }
}

async function flush() {
  const m = await managed();
  if (!m.token || !BOX) return;
  const front = await session('front', null);
  if (front && now() - front.start >= SEGMENT_SECONDS) await refocus(true);
  await chain;
  const q = await local('queue', []);
  const brands = (navigator.userAgentData && navigator.userAgentData.brands || []).map((b) => b.brand).join(' ');
  const batch = q.slice(0, 500);
  const body = { v: 1, install: await installId(), version: chrome.runtime.getManifest().version, ...names(m),
    browser: /Edge/.test(brands) ? 'Edge' : /Chrome/.test(brands) ? 'Chrome' : 'Chromium', events: batch };
  const here = await locate();
  const where = here === 'office' ? BOX : (AWAY && AWAY !== BOX ? AWAY : '');
  if (!where) return;  // away, and no away address: kept until back in the office
  const sent = await sendTo(where, m, body);
  if (sent === null) return;
  await refreshConfig(where);
  await fetchRules(false);
  await sendAsks(where, m);
  if (!sent || !batch.length) return;  // kept for the next try
  chain = chain.then(async () => {
    const rest = (await local('queue', [])).slice(batch.length);
    await chrome.storage.local.set({ queue: rest });
  });
  await chain;
}

// ---- where it is: the office address answers only in the office (or on its VPN) ----
async function locate() {
  let here = false;
  if (BOX) {
    try {
      const r = await fetch(BOX + '/api/ext/here', { credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(5000) });
      here = r.ok && (await r.json()).here === true;
    } catch (e) { /* not reachable: away */ }
  }
  const where = here ? 'office' : 'away';
  await chrome.storage.session.set({ where });
  return where;
}

// ---- blocking while away ----
let mem = null;   // {rules, filter}, until the worker stops or new rules come
async function loadRules() {
  if (mem) return mem;
  const rules = await local('rules', null);
  let filter = null;
  try {
    const r = await (await caches.open('wsa')).match(FILTER_KEY);
    if (r) filter = parseFilter(await r.arrayBuffer());
  } catch (e) { /* none yet: the lists typed by the administrator still work */ }
  mem = { rules, filter };
  return mem;
}

async function keyHeaders(where, m) {
  const key = await ownKey(where, m);
  return key ? { 'X-WSA-Install': await installId(), 'X-WSA-Key': key } : null;
}

// The rules: every 6 hours in the office (ready for when the laptop leaves), every 15 minutes away (2 minutes for
// half an hour after asking for access). The away filter only when it changed.
async function fetchRules(force) {
  const m = await managed();
  if (!m.token || !BOX) return;
  const where = (await session('where', 'away')) === 'office' ? BOX : (AWAY && AWAY !== BOX ? AWAY : '');
  if (!where) return;
  const asked = await session('asked', 0);
  const every = where === BOX ? 6 * 3600 : (now() - asked < 1800 ? 120 : 900);
  if (!force && now() - (await local('rules_t', 0)) < every) return;
  const h = await keyHeaders(where, m);
  if (!h) return;
  let r;
  try { r = await fetch(where + '/api/ext/rules', { headers: h, credentials: 'omit', cache: 'no-store' }); } catch (e) { return; }
  if (r.status === 401) { await chrome.storage.local.remove('key'); return; }
  if (!r.ok) return;
  const rules = await r.json();
  await chrome.storage.local.set({ rules, rules_t: now() });
  if (rules.block && rules.filter && rules.filter.version) {
    try {
      const c = await caches.open('wsa');
      const old = await c.match(FILTER_KEY);
      if (!old || old.headers.get('X-Version') !== rules.filter.version) {
        const f = await fetch(where + '/api/ext/filter', { headers: h, credentials: 'omit', cache: 'no-store' });
        if (f.ok) {
          const buf = await f.arrayBuffer();
          parseFilter(buf);  // (a whole one)
          await c.put(FILTER_KEY, new Response(buf, { headers: { 'X-Version': rules.filter.version } }));
        }
      }
    } catch (e) { /* the next time */ }
  }
  mem = null;
}

async function verdictFor(url) {
  if ((await session('where', 'away')) === 'office') return null;
  if ((BOX && url.startsWith(BOX + '/')) || (AWAY && url.startsWith(AWAY + '/'))) return null;
  let x;
  try { x = new URL(url); } catch (e) { return null; }
  if (x.protocol !== 'http:' && x.protocol !== 'https:') return null;
  const { rules, filter } = await loadRules();
  const v = decide(rules, filter, x.hostname, x.pathname, new Date());
  if (!v) return null;
  if (v.check) {  // the box's own answer for this site, when it gave one today
    const c = (await local('checked', {}))[v.site];
    if (c && now() - c.t < 86400) {
      if (!c.block && !c.warn) return null;
      Object.assign(v, { action: c.warn ? 'warn' : 'block', category: c.category || v.category, check: false });
    }
  }
  if (v.action === 'warn' && ((await session('passes', {}))[v.site] || 0) > now()) return null;
  return { ...v, url: url.slice(0, 2000), t: now() };
}

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || d.tabId < 0) return;
  const v = await verdictFor(d.url);
  if (v) {
    chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL('block.html') + '#' + encodeURIComponent(JSON.stringify(v)) })
      .catch(() => {});
    return;
  }
  if ((await session('where', 'away')) !== 'office') {
    const { rules } = await loadRules();
    const safe = rules && rules.block && !rules.audit && rules.safe_search ? safeUrl(d.url) : null;
    if (safe) chrome.tabs.update(d.tabId, { url: safe }).catch(() => {});
  }
});

// Request access from away: sent now, or kept until the box can be reached.
async function sendAsks(where, m) {
  const asks = await local('asks', []);
  if (!asks.length) return;
  const h = await keyHeaders(where, m);
  if (!h) return;
  const left = [];
  for (const a of asks) {
    try {
      const r = await post(where + '/api/ext/request', h, a);
      if (!r.ok && r.status >= 500) left.push(a);
    } catch (e) { left.push(a); }
  }
  await chrome.storage.local.set({ asks: left });
}

async function checkSite(site) {
  const m = await managed();
  const here = await session('where', 'away');
  const where = here === 'office' ? BOX : (AWAY && AWAY !== BOX ? AWAY : '');
  if (!where || !m.token) return { ok: false };
  try {
    const h = await keyHeaders(where, m);
    if (!h) return { ok: false };
    const r = await fetch(where + '/api/ext/check?site=' + encodeURIComponent(site),
      { headers: h, credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(8000) });
    if (!r.ok) return { ok: false };
    const c = await r.json();
    const checked = await local('checked', {});
    checked[site] = { block: !!c.block, warn: !!c.warn, category: c.category || null, t: now() };
    const keys = Object.keys(checked);
    if (keys.length > 500) keys.sort((a, b) => checked[a].t - checked[b].t).slice(0, keys.length - 500).forEach((k) => delete checked[k]);
    await chrome.storage.local.set({ checked });
    return { ok: true, ...checked[site] };
  } catch (e) { return { ok: false }; }
}

// The extension's block page asks for: its texts, the box's answer, Continue (a Warn site), Request access.
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (!sender.url || !sender.url.startsWith(chrome.runtime.getURL('block.html'))) return false;
  (async () => {
    if (msg.cmd === 'texts') {
      const { rules } = await loadRules();
      const r = rules || {};
      return { texts: r.texts || {}, langs: r.langs || null, lang: r.lang || 'en', name: r.name, contact: r.contact, theme: r.theme, group: r.group,
        warn_minutes: r.warn_minutes, requests: !!r.requests };
    }
    if (msg.cmd === 'check') return checkSite(String(msg.site || '').slice(0, 253));
    if (msg.cmd === 'continue') {
      const passes = await session('passes', {});
      passes[String(msg.site).slice(0, 253)] = now() + 60 * Math.min(1440, Math.max(1, Number(msg.minutes) || 10));
      await chrome.storage.session.set({ passes });
      return { ok: true };
    }
    if (msg.cmd === 'ask') {
      const asks = await local('asks', []);
      asks.push({ site: String(msg.site || '').slice(0, 253), who: String(msg.who || '').slice(0, 80),
        why: String(msg.why || '').slice(0, 500), category: String(msg.category || '').slice(0, 40), t: now() });
      await chrome.storage.local.set({ asks: asks.slice(-50) });
      await chrome.storage.session.set({ asked: now() });
      const m = await managed();
      const here = await session('where', 'away');
      const where = here === 'office' ? BOX : (AWAY && AWAY !== BOX ? AWAY : '');
      if (where && m.token) await sendAsks(where, m);
      return { ok: true };
    }
    return null;
  })().then(reply, () => reply(null));
  return true;
});

chrome.alarms.create('flush', { periodInMinutes: FLUSH_MINUTES });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === 'flush') flush(); });
chrome.runtime.onStartup.addListener(async () => { refocus(); await locate(); fetchRules(false); });
chrome.runtime.onInstalled.addListener(() => { installId(); refocus(); });
