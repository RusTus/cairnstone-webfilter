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
'use strict';
const BOX = '__BOX__';
const AWAY = '__AWAY__';
const FLUSH_MINUTES = 1;
const IDLE_SECONDS = 60;
const SEGMENT_SECONDS = 300;   // a page in front for a long time is reported in 5-minute pieces (the live view)
const MAX_QUEUE = 20000;   // about two weeks of a busy browser, when the box cannot be reached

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
  let sent = null;
  for (const where of AWAY && AWAY !== BOX ? [BOX, AWAY] : [BOX]) {
    sent = await sendTo(where, m, body);
    if (sent === null) continue;  // not reachable from here: the next address
    await chrome.storage.session.set({ where: where === BOX ? 'office' : 'away' });
    await refreshConfig(where);
    break;
  }
  if (!sent || !batch.length) return;  // kept for the next try
  chain = chain.then(async () => {
    const rest = (await local('queue', [])).slice(batch.length);
    await chrome.storage.local.set({ queue: rest });
  });
  await chain;
}

chrome.alarms.create('flush', { periodInMinutes: FLUSH_MINUTES });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === 'flush') flush(); });
chrome.runtime.onStartup.addListener(() => refocus());
chrome.runtime.onInstalled.addListener(() => { installId(); refocus(); });
