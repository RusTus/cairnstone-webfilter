// Web UI: plain JavaScript, no build step. Pages: dashboard, activity, devices, device, policy, status, wall.
// Shared helpers (icons, esc, num, bytes, when, ago, catName) are in common.js.
'use strict';

const ACTIONS = {
  block: ['Blocked', 'b-bad'], pass: ['Allowed', 'b-ok'], allow: ['Allowed', 'b-ok'], end: ['Finished', 'b-plain'],
  audit: ['Would block', 'b-warn'], warn: ['Warned', 'b-warn'], continue: ['Continued', 'b-serious'], safesearch: ['SafeSearch', 'b-info'], 'ech-stripped': ['Allowed', 'b-ok'], canary: ['Bypass stopped', 'b-warn'],
  through: ['Passing through', 'b-plain'], monitor: ['Monitored', 'b-info'],
};
function actionBadge(a) {
  const x = ACTIONS[a] || [a, 'b-plain'];
  return '<span class="badge ' + x[1] + '">' + esc(x[0]) + '</span>';
}

let ME = { role: 'admin' };  // the signed-in account (/api/auth/me)
let NAMES = {}, AUTO = {};  // device address -> name given by an admin / name the device detector learned
function devLabel(ip) { return NAMES[ip] || AUTO[ip] || ip; }
async function loadNames() {
  try { const r = await api('/api/devices/names'); NAMES = r.names; AUTO = r.auto; } catch (e) { /* keep old */ }
  try {
    const a = await api('/api/apps');
    APP_NAMES = {}; a.apps.forEach(function (x) { APP_NAMES[x.id] = x.name; });
  } catch (e) { /* keep old */ }
}
function devLink(ip) {
  return '<a href="#/device?ip=' + encodeURIComponent(ip) + '" title="' + esc(ip) + '">' + esc(devLabel(ip)) + '</a>';
}

// the last time the person clicked, typed or scrolled: background refreshes don't keep a forgotten tab signed in
let lastInput = Date.now();
['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(function (ev) {
  document.addEventListener(ev, function () { lastInput = Date.now(); }, { capture: true, passive: true });
});
// Changes that take a moment (the box checks and applies them): a "Saving..." pill in the top bar after half a
// second, then "Saved" for a moment, so a click never looks like it did nothing. Whatever page is open.
const BUSY = { n: 0, t: null, shown: false, done: null };
function busyStart(label) {
  BUSY.n++;
  if (BUSY.n === 1) {
    clearTimeout(BUSY.done);
    BUSY.t = setTimeout(function () {
      const el = document.getElementById('busy-pill');
      if (!el) return;
      el.classList.remove('done'); el.lastElementChild.textContent = label || 'Saving\u2026';
      el.firstElementChild.innerHTML = icon('refresh');
      el.hidden = false; BUSY.shown = true;
    }, 500);
  }
}
function busyEnd(ok, doneText) {
  BUSY.n = Math.max(0, BUSY.n - 1);
  if (BUSY.n) return;
  clearTimeout(BUSY.t);
  const el = document.getElementById('busy-pill');
  if (!el || !BUSY.shown) return;
  BUSY.shown = false;
  if (!ok) { el.hidden = true; return; }
  el.classList.add('done'); el.firstElementChild.innerHTML = icon('check'); el.lastElementChild.textContent = doneText || 'Saved';
  BUSY.done = setTimeout(function () { el.hidden = true; el.classList.remove('done'); }, 1800);
}
async function api(path, opts) {
  opts = opts || {};
  const change = opts.method && opts.method !== 'GET' && !opts.quiet;
  if (!change) return api0(path, opts);
  const save = opts.method === 'PUT';
  busyStart(opts.busy || (save ? 'Saving\u2026' : 'Working\u2026'));
  let ok = false;
  try { const d = await api0(path, opts); ok = true; return d; } finally { busyEnd(ok, save ? 'Saved' : 'Done'); }
}
async function api0(path, opts) {
  let r;
  try {
    r = await fetch(path, {
      method: opts.method || 'GET', credentials: 'same-origin',
      headers: Object.assign({ 'X-WSA': '1', 'X-WSA-Active': Date.now() - lastInput < 20000 ? '1' : '0' },
        opts.body ? { 'Content-Type': 'application/json' } : {}),
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
  } catch (e) {
    // The browser never reached the box: it is restarting, the network dropped, or a new certificate
    // is in use that this tab has not accepted yet.
    const lost = new Error('Lost the connection to the box. Reload the page (the web interface may have just restarted, for example with a new certificate).');
    lost.status = 0;
    throw lost;
  }
  if (r.status === 401 && !opts.noRedirect) { showLogin(); throw new Error('signed out'); }
  const data = await r.json().catch(function () { return {}; });
  if (!r.ok) {
    const d = data.detail;
    const err = new Error(Array.isArray(d) ? d.map(function (x) { return x.msg; }).join('; ') : (d || ('Error ' + r.status)));
    err.status = r.status;
    throw err;
  }
  return data;
}

// ---- theme ----
function setTheme(t) {
  document.documentElement.setAttribute('data-theme', t);
  try { localStorage.setItem('wsa-theme', t); } catch (e) { /* storage blocked */ }
  document.querySelectorAll('[data-theme-set]').forEach(function (b) {
    b.classList.toggle('on', b.dataset.themeSet === t);
  });
}

// ---- sign in / out ----
function showLogin() {
  stopTimer();
  document.getElementById('app').hidden = true;
  document.getElementById('login').hidden = false;
}
async function start() {
  drawIcons(document);
  setTheme(document.documentElement.getAttribute('data-theme') || 'dark');
  document.querySelectorAll('[data-theme-set]').forEach(function (b) {
    b.addEventListener('click', function () { setTheme(b.dataset.themeSet); });
  });
  document.getElementById('login-form').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    const f = ev.target, err = document.getElementById('login-error');
    err.hidden = true;
    const codeRow = document.getElementById('login-code-row');
    try {
      const r = await api('/api/auth/login', { method: 'POST', noRedirect: true, quiet: true,
        body: { username: f.username.value, password: f.password.value, code: codeRow.hidden ? '' : f.code.value } });
      if (r.need_code) {  // two-step sign-in: the password was right, now the code
        codeRow.hidden = false;
        f.code.required = true;
        f.code.focus();
        return;
      }
      f.password.value = ''; f.code.value = ''; f.code.required = false; codeRow.hidden = true;
      enter();
    } catch (e) { err.textContent = e.message; err.hidden = false; if (!codeRow.hidden) f.code.select(); }
  });
  document.getElementById('logout').addEventListener('click', async function () {
    try { await api('/api/auth/logout', { method: 'POST', noRedirect: true, quiet: true }); } catch (e) { /* ignore */ }
    showLogin();
  });
  window.addEventListener('hashchange', function () {  // a side panel does not follow you to another page
    const pv = document.getElementById('allowpv'), why = document.getElementById('why'), np = document.getElementById('needspv');
    if (pv) pv.remove();
    if (np) np.remove();
    if (why) why.hidden = true;
    route();
    codeCheck();
  });
  codeCheck();
  setInterval(codeCheck, 120000);
  loadBrand();
  await loadFormat();
  try {
    await api('/api/auth/me', { noRedirect: true });
    enter();
  } catch (e) { showLogin(); }
}
// A tab left open across an update keeps running the old page: when the box serves newer code than this tab
// loaded, say so with a Reload bar (checked every 2 minutes and on each page change, at most once a minute).
let codeSeen = null, codeAsked = 0;
async function codeCheck() {
  if (Date.now() - codeAsked < 60000 && codeSeen !== null) return;
  codeAsked = Date.now();
  let tag = '';
  try {
    for (const f of ['/static/app.js', '/static/app.css', '/static/common.js']) {
      const r = await fetch(f, { method: 'HEAD', cache: 'no-cache' });
      if (!r.ok) return;
      tag += (r.headers.get('etag') || r.headers.get('last-modified') || '') + '|';
    }
  } catch (e) { return; }  // the box is restarting: ask again later
  if (codeSeen === null) { codeSeen = tag; return; }
  if (tag === codeSeen || document.getElementById('code-new')) return;
  const bar = document.createElement('div');
  bar.id = 'code-new';
  bar.className = 'code-new';
  bar.setAttribute('role', 'status');
  bar.innerHTML = icon('refresh') + '<span>A new version is installed on the box. Reload to use it.</span>' +
    '<button type="button" class="btn small-btn" id="code-reload">Reload</button>' +
    '<button type="button" class="icon-btn" id="code-later" title="Later" aria-label="Later">' + icon('x') + '</button>';
  document.body.appendChild(bar);
  bar.querySelector('#code-reload').addEventListener('click', function () { location.reload(); });
  bar.querySelector('#code-later').addEventListener('click', function () { bar.remove(); codeSeen = tag; });
}
async function enter() {
  const me = await api('/api/auth/me');
  ME = me;
  document.getElementById('user-name').textContent = me.user;
  // help desk accounts: read only (the server refuses changes; this hides what they cannot open at all)
  document.body.classList.toggle('viewer', me.role === 'viewer');
  document.getElementById('ro-pill').hidden = me.role !== 'viewer';
  document.querySelectorAll('[data-admin]').forEach(function (a) { a.hidden = me.role !== 'admin'; });
  document.getElementById('nav-setup').hidden = me.role !== 'admin' || me.setup_done;
  // first sign-in after installing: the getting-started checklist, until an administrator finishes it
  if (me.role === 'admin' && !me.setup_done && /^#?\/?(dashboard)?$/.test(location.hash)) history.replaceState(null, '', '#/setup');
  document.getElementById('login').hidden = true;
  document.getElementById('app').hidden = false;
  await loadNames();
  updatePill();
  route();
}
// Settings, Updates: a pill in the top bar for administrators while a new version is ready (checked by the box)
async function updatePill(u) {
  const pill = document.getElementById('upd-pill');
  if (!ME || ME.role !== 'admin') { pill.hidden = true; return; }
  if (!u) { try { u = await api('/api/update'); } catch (e) { return; } }
  pill.hidden = u.state !== 'available' || u.running;
}

// The organisation's name and logo (Branding page): in the top bar and on the sign-in page.
const PRODUCT = 'Cairnstone Web Filter';  // the product's own name; Branding's organisation name and logo go first
async function loadBrand() {
  let b;
  try { b = await api('/api/branding/public', { noRedirect: true }); } catch (e) { return; }
  const logo = b.logo ? '<img class="brand-logo" src="/api/branding/logo?v=' + encodeURIComponent(b.v) + '" alt="">' : '';
  const top = document.querySelector('.topbar .brand');
  top.innerHTML = (logo || '<img class="brand-mark" src="/static/favicon.svg" alt="">') +
    '<span class="brand-name">' + esc(b.name || PRODUCT) + '</span>' + (b.name ? '<span class="brand-sub">' + PRODUCT + '</span>' : '');
  top.classList.toggle('has-logo', !!b.logo);
  const lh = document.querySelector('.login-head');
  lh.querySelector('.brand-mark').hidden = !!b.logo;
  let li = lh.querySelector('.brand-logo');
  if (b.logo) {
    if (!li) { li = document.createElement('img'); li.className = 'brand-logo'; li.alt = ''; lh.prepend(li); }
    li.src = '/api/branding/logo?v=' + encodeURIComponent(b.v);
  } else if (li) li.remove();
  lh.querySelector('h1').textContent = b.name || PRODUCT;
  document.title = b.name || PRODUCT;  // the browser tab
}

// ---- pages ----
let timer = null;
let leaveCheck = null;  // set by a page with unsaved changes
function stopTimer() { if (timer) { clearInterval(timer); timer = null; } }
// the main switch: show "Audit only" in the top bar on every page while enforcement is off
async function refreshMode() {
  let r;
  try { r = await api('/api/policy/mode', { noRedirect: true }); } catch (e) { return; }
  const pill = document.getElementById('mode-pill');
  if (!pill) return;
  pill.hidden = r.mode !== 'audit';
  pill.className = 'mode-pill m-audit';
  pill.lastChild.textContent = 'Audit only';
}
function route() {
  stopTimer();
  refreshMode();
  netBanner();
  if (leaveCheck && !leaveCheck()) { history.replaceState(null, '', '#/policy'); return; }
  leaveCheck = null;
  window.onbeforeunload = null;
  const page = (location.hash.replace(/^#\/?/, '').split('?')[0]) || 'dashboard';
  const pages = { dashboard: dashboard, activity: activity, devices: devicesPage, device: devicePage,
    policy: policyPage, status: statusPage, wall: wallPage, users: usersPage, reports: reportsPage, sites: sitesPage, intrusions: idsPage, review: reviewPage, assistant: assistantPage,
    backup: backupPage, alerts: alertsPage, requests: requestsPage, accounts: accountsPage, adminlog: adminLogPage, setup: setupPage, branding: brandingPage, settings: settingsPage, allow: allowPage, person: personPage, agents: agentsPage };
  const fn = pages[page] || dashboard;
  document.querySelectorAll('.sidebar a').forEach(function (a) {
    a.classList.toggle('active', a.dataset.page === (page === 'device' ? 'devices' : pages[page] ? page : 'dashboard'));
  });
  // a fresh container per page: a slow reply for the page left behind lands in the old, detached one
  const old = document.getElementById('main'), main = old.cloneNode(false);
  old.replaceWith(main);
  fn(main);
  if (page !== 'requests') api('/api/requests/count', { noRedirect: true }).then(function (r) { setRequestCount(r.pending); }).catch(function () {});
}
function card(accent, iconName, title, body, right, help) {
  return '<section class="card accent-' + accent + '"><div class="card-head">' + icon(iconName) +
    '<h2>' + esc(title) + '</h2>' + (help ? helpTip(help) : '') + (right ? '<span class="right">' + right + '</span>' : '') + '</div>' + body + '</section>';
}
function statCard(accent, iconName, value, label, help) {
  return '<section class="card accent-' + accent + '"><div class="stat"><span class="stat-icon">' + icon(iconName) +
    '</span><div><div class="stat-value">' + esc(value) + '</div><div class="stat-label">' + esc(label) +
    (help ? helpTip(help) : '') + '</div></div></div></section>';
}
function bars(items, fmt, nameFmt, link) {
  if (!items.length) return '<p class="empty">Nothing yet.</p>';
  const max = Math.max.apply(null, items.map(function (x) { return x[1]; })) || 1;
  return '<ul class="bars">' + items.map(function (x) {
    const name = nameFmt ? nameFmt(x[0]) : x[0];
    const label = link ? '<button class="link-btn" data-' + link + '="' + esc(x[0]) + '">' + esc(name) + '</button>' : esc(name);
    return '<li><div class="row"><span class="name" title="' + esc(x[0]) + '">' + label + '</span><span class="num">' +
      esc(fmt(x[1])) + '</span></div><div class="track"><div class="fill" data-w="' + (100 * x[1] / max).toFixed(1) +
      '"></div></div></li>';
  }).join('') + '</ul>';
}
function sizeBars(root) {
  root.querySelectorAll('[data-w]').forEach(function (el) { if (/^\d+(\.\d+)?$/.test(el.dataset.w)) el.style.width = el.dataset.w + '%'; });
}
// (the CSP refuses style="" in HTML: bars carry data-w and get their width here, also when drawn later)
let sizePending = false;
new MutationObserver(function () {
  if (sizePending) return;
  sizePending = true;
  requestAnimationFrame(function () { sizePending = false; sizeBars(document.body); });
}).observe(document.documentElement, { childList: true, subtree: true });
function linkDevices(root) {
  root.querySelectorAll('[data-device]').forEach(function (b) {
    b.addEventListener('click', function () { location.hash = '#/device?ip=' + encodeURIComponent(b.dataset.device); });
  });
  root.querySelectorAll('[data-site]').forEach(function (b) {
    b.addEventListener('click', function () { location.hash = '#/activity?site=' + encodeURIComponent(b.dataset.site); });
  });
}

// ---- device quick look: hover (or focus) any device name for who, what and today's numbers; click for everything ----
const DEVPEEK = { cache: {}, timer: null, el: null, at: null };
function devPeekTarget(t) {
  const a = t && t.closest ? t.closest('a[href^="#/device?ip="], [data-device]') : null;
  if (!a || a.closest('.dev-peek')) return null;
  const ip = a.dataset.device || decodeURIComponent((a.getAttribute('href') || '').split('ip=')[1] || '').split('&')[0];
  return ip ? { a: a, ip: ip } : null;
}
function devPeekHide() {
  clearTimeout(DEVPEEK.timer);
  if (DEVPEEK.el) DEVPEEK.el.remove();
  DEVPEEK.el = null; DEVPEEK.at = null;
}
function devPeekHtml(ip, d) {
  if (!d) return '<p class="muted small">Loading…</p>';
  if (d.error) return '<p class="muted small">' + esc(d.error) + '</p>';
  const ab = d.about || {};
  const what = [ab.maker, ab.kind, ab.os].filter(Boolean).join(' · ');
  const top = (d.blocked_sites || []).slice(0, 3);
  return '<div class="dp-head"><b>' + esc(d.name || d.auto_name || ip) + '</b> <span class="mono muted small">' + esc(ip) + '</span></div>' +
    (what ? '<div class="sub">' + esc(what) + '</div>' : '') +
    '<dl class="dp-kv">' +
    '<dt>Signed in</dt><dd>' + (d.user ? icon('user') + esc(d.user) : '<span class="muted">Nobody (from the domain controllers)</span>') + '</dd>' +
    (d.domain_pc ? '<dt>Computer</dt><dd>' + esc(typeof d.domain_pc === 'string' ? d.domain_pc : d.domain_pc.name || '') + '</dd>' : '') +
    '<dt>Policy</dt><dd>' + esc(d.group || 'Default') + '</dd>' +
    '<dt>Last seen</dt><dd>' + (d.last ? esc(ago(d.last)) : '<span class="muted">Not today</span>') + '</dd></dl>' +
    '<div class="dp-nums"><div><b>' + esc(num(d.lookups)) + '</b><span>lookups</span></div><div><b class="' + (d.blocks ? 'dp-warn' : '') + '">' +
    esc(num(d.blocks)) + '</b><span>blocked</span></div><div><b>' + esc(num(d.sites)) + '</b><span>sites</span></div><div><b>' +
    esc(bytes((d.bytes_up || 0) + (d.bytes_down || 0))) + '</b><span>data</span></div></div>' +
    (top.length ? '<div class="dp-top"><span class="muted small">Most blocked</span>' + top.map(function (x) {
      return '<div><span>' + esc(x[0]) + '</span><span class="num">' + esc(num(x[1])) + '</span></div>';
    }).join('') + '</div>' : '') +
    '<div class="dp-foot muted small">Last 24 hours · click the name for everything</div>';
}
function devPeekPlace(a) {
  const el = DEVPEEK.el;
  if (!el) return;
  const r = a.getBoundingClientRect(), w = el.offsetWidth, h = el.offsetHeight;
  let x = Math.min(window.innerWidth - w - 12, Math.max(12, r.left));
  let y = r.bottom + 6;
  if (y + h > window.innerHeight - 8) y = Math.max(8, r.top - h - 6);
  el.style.left = x + 'px'; el.style.top = y + 'px';
}
async function devPeekShow(tg) {
  devPeekHide();
  DEVPEEK.at = tg.ip;
  const el = DEVPEEK.el = document.createElement('div');
  el.className = 'dev-peek'; el.setAttribute('role', 'tooltip');
  const c = DEVPEEK.cache[tg.ip];
  const fresh = c && Date.now() - c.t < 60000;
  el.innerHTML = devPeekHtml(tg.ip, fresh ? c.d : null);
  document.body.appendChild(el);
  devPeekPlace(tg.a);
  if (fresh) return;
  let d;
  try { d = await api('/api/devices/' + encodeURIComponent(tg.ip) + '?hours=24'); } catch (e) { d = { error: e.message }; }
  if (!d.error) DEVPEEK.cache[tg.ip] = { t: Date.now(), d: d };
  if (DEVPEEK.at === tg.ip && DEVPEEK.el === el) { el.innerHTML = devPeekHtml(tg.ip, d); devPeekPlace(tg.a); }
}
document.addEventListener('mouseover', function (ev) {
  if (ev.target.closest && ev.target.closest('.dev-peek')) { clearTimeout(DEVPEEK.timer); return; }
  const tg = devPeekTarget(ev.target);
  if (!tg) { if (DEVPEEK.el || DEVPEEK.timer) { clearTimeout(DEVPEEK.timer); DEVPEEK.timer = setTimeout(devPeekHide, 250); } return; }
  if (DEVPEEK.at === tg.ip && DEVPEEK.el) { clearTimeout(DEVPEEK.timer); return; }
  clearTimeout(DEVPEEK.timer);
  DEVPEEK.timer = setTimeout(function () { devPeekShow(tg); }, 400);
});
document.addEventListener('focusin', function (ev) {
  const tg = devPeekTarget(ev.target);
  if (tg) { clearTimeout(DEVPEEK.timer); DEVPEEK.timer = setTimeout(function () { devPeekShow(tg); }, 400); }
});
['scroll', 'hashchange', 'keydown'].forEach(function (k) { window.addEventListener(k, devPeekHide, true); });
document.addEventListener('click', function (ev) { if (!(ev.target.closest && ev.target.closest('.dev-peek'))) devPeekHide(); });
// Download links fetch the file over the page's own connection and save it from memory. Chrome's download
// manager starts a connection of its own, and on a box whose certificate the browser does not trust (one
// reached by address over a VPN, say) it fails with "Check internet connection" even though the page works.
// A refusal from the box now shows its reason instead of a failed download.
document.addEventListener('click', async function (ev) {
  const a = ev.target.closest && ev.target.closest('a[download][href^="/api/"]');
  if (!a || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
  ev.preventDefault();
  if (a.dataset.getting) return;
  a.dataset.getting = '1';
  busyStart('Downloading\u2026');
  let ok = false;
  try {
    let r;
    try {
      r = await fetch(a.getAttribute('href'), { credentials: 'same-origin', headers: { 'X-WSA': '1' } });
    } catch (e) {
      throw new Error('Lost the connection to the box while downloading. Try again.');
    }
    if (r.status === 401) { showLogin(); return; }
    if (!r.ok) {
      const d = (await r.json().catch(function () { return {}; })).detail;
      throw new Error(typeof d === 'string' ? d : 'The box answered ' + r.status + '.');
    }
    const cd = r.headers.get('Content-Disposition') || '';
    const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
    const name = m ? decodeURIComponent(m[1]) : (a.getAttribute('download') || a.getAttribute('href').split('?')[0].split('/').pop());
    const url = URL.createObjectURL(await r.blob());
    const tmp = document.createElement('a');
    tmp.href = url; tmp.download = name; document.body.appendChild(tmp); tmp.click(); tmp.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
    ok = true;
  } catch (e) {
    alert(e.message);
  } finally {
    delete a.dataset.getting;
    busyEnd(ok, 'Downloaded');
  }
});

async function dashboard(main) {
  async function draw() {
    let s, w = null;
    try { s = await api('/api/activity/summary?hours=24'); } catch (e) { return; }
    try { w = await api('/api/wall/feed'); } catch (e) { /* the strip is optional */ }
    const recent = s.recent_blocks.length ? '<div class="table-wrap"><table class="fixed"><thead><tr><th class="w-time">Time</th><th class="w-dev">Device</th>' +
      '<th>Site</th></tr></thead><tbody>' + s.recent_blocks.map(function (e) {
        return '<tr><td>' + esc(when(e.t)) + '</td><td class="site"><button class="link-btn" data-device="' + esc(e.client) +
          '" title="Open this device (' + esc(e.client) + ')">' + esc(devLabel(e.client)) + '</button></td><td class="site" title="' + esc(e.site) +
          '">' + esc(e.site) + '<div class="sub">' + esc(catName(e.category)) + '</div></td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="empty">No blocks in the last 24 hours.</p>';
    main.innerHTML = '<div class="page-head"><h1>Dashboard</h1><span class="muted">Last 24 hours</span></div>' +
      attentionStrip(w) + '<div class="grid stats">' +
      statCard('blue', 'globe', num(s.lookups), 'Lookups', 'lookups') +
      statCard('green', 'monitor', num(s.devices), 'Devices') +
      statCard('amber', 'data', bytes(s.bytes_up + s.bytes_down), 'Data (HTTPS)', 'data') +
      statCard('red', 'shieldx', num(s.blocks), 'Blocked', 'blocked') +
      '</div><div class="grid two">' +
      card('purple', 'tag', 'Blocked by category', bars(s.blocked_categories, num, catName)) +
      card('teal', 'shieldx', 'Most blocked sites', bars(s.blocked_sites, num, null, 'site')) +
      card('blue', 'data', 'Most data by site', bars(s.data_sites, bytes, null, 'site')) +
      card('green', 'monitor', 'Most data by device', bars(s.data_devices, bytes, devLabel, 'device')) +
      card('amber', 'activity', 'Busiest devices (lookups)', bars(s.busiest_devices, num, devLabel, 'device')) +
      card('red', 'clock', 'Recent blocks', '<div class="card-body flush">' + recent + '</div>') +
      '</div>';
    sizeBars(main);
    linkDevices(main);
  }
  main.innerHTML = '<div class="page-head"><h1>Dashboard</h1></div><p class="muted">Loading…</p>';
  await draw();
  timer = setInterval(draw, 15000);
}

// Activity: who was signed in at the device (with the domain controller that said so), and service accounts
// (LDAP binds, backups) that signed in there just before
function actUser(e) {
  const thru = e.through ? '<span class="badge b-plain" title="Passing through, never filtered (Settings, Sites)">Through: ' +
    esc(e.through) + '</span>' : '';
  if (e.dc_self) {
    return '<span class="badge b-plain" title="A domain controller\'s own address: nobody signs in here. Its lookups are made ' +
      'for other devices (it is their DNS server); their connections show the real device.">' + esc(e.dc_self) + ' · domain controller</span>';
  }
  const dc = function (x) { return x ? ' <span class="badge b-plain mono small" title="Reported by this domain controller">' + esc(x) + '</span>' : ''; };
  if (e.vpn) {  // a VPN tunnel address: the person who had the tunnel at that time (Settings, VPN users)
    return '<span class="badge b-info" title="Had this VPN tunnel address at the time (from the firewall)">VPN</span> ' +
      (e.user ? '<button class="link-btn plain-link" data-filter-who="' + esc(e.user) + '" title="Show only ' + esc(e.user) + '">' +
        esc(e.user) + '</button>' : '<span class="muted">user not known</span>') + (thru ? ' ' + thru : '');
  }
  if (e.at_server) {  // on the Servers list (not e.server: that is the address the device talked to): who signed in through it around then, nobody in particular
    const who = (e.also || []).map(function (a) {
      return '<button class="link-btn plain-link" data-filter-who="' + esc(a.user) + '" title="Show only ' + esc(a.user) + '">' + esc(a.user) + '</button>';
    }).join(', ');
    return '<span class="badge b-info" title="On the Servers list (Logged-on users page)">Server</span>' + (thru ? ' ' + thru : '') +
      (who ? '<div class="sub">Signed in through it: ' + who + '</div>' : '');
  }
  const also = (e.also || []).map(function (a) {
    return '<button class="link-btn plain-link" data-filter-who="' + esc(a.user) + '" title="Show only ' + esc(a.user) + '">' +
      esc(a.user) + '</button>' + (a.dc ? ' <span class="mono">(' + esc(a.dc) + ')</span>' : '');
  }).join(', ');
  return (e.user ? '<button class="link-btn plain-link" data-filter-who="' + esc(e.user) + '" title="Show only ' + esc(e.user) +
    '">' + esc(e.user) + '</button>' + dc(e.dc) : '') + (thru ? (e.user ? ' ' : '') + thru : '') + (also ? '<div class="sub">' + (e.user ? 'Also: ' : 'Service: ') + also + '</div>' : '');
}

// The host and outside port of an away address (https://name:port)
function awayHost(u) { try { return new URL(u).hostname; } catch (e) { return u; } }
function awayPort(u) { try { return new URL(u).port || '443'; } catch (e) { return '443'; } }

// Page buttons under a long table: Newest (back to the live first page), Newer, Older. `go(n)` shows page n (0 = newest).
// `pages`: how many there are, when known ("Page 1 of 4").
function pager(page, more, go, pages) {
  const d = document.createElement('div');
  d.className = 'pager';
  d.innerHTML = '<button type="button" class="btn ghost small-btn" data-to="0"' + (page ? '' : ' disabled') + '>Newest</button>' +
    '<button type="button" class="btn ghost small-btn" data-to="' + (page - 1) + '"' + (page ? '' : ' disabled') + '>Newer</button>' +
    '<span class="muted small">Page ' + (page + 1) + (pages ? ' of ' + Math.max(pages, page + 1) : '') + '</span>' +
    '<button type="button" class="btn ghost small-btn" data-to="' + (page + 1) + '"' + (more ? '' : ' disabled') + '>Older</button>';
  d.querySelectorAll('button').forEach(function (b) {
    b.addEventListener('click', function () { go(Number(b.dataset.to)); });
  });
  return d;
}

async function activity(main) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  main.innerHTML = '<div class="page-head"><h1>Activity' + helpTip('activity') + '</h1><span class="muted" id="act-count"></span></div>' +
    '<section class="card accent-blue"><form class="filters" id="act-filters">' +
    '<input type="search" name="client" placeholder="Device address" value="' + esc(q.get('client') || '') + '">' +
    '<input type="search" name="who" placeholder="User" value="' + esc(q.get('who') || '') + '">' +
    '<input type="search" name="site" placeholder="Site contains…" value="' + esc(q.get('site') || '') + '">' +
    '<select name="action"><option value="">Any result</option><option value="block">Blocked</option>' +
    '<option value="audit">Would block (Audit only)</option><option value="warn">Warning shown</option><option value="monitor">Monitored</option>' +
    '<option value="pass">Allowed (lookups)</option><option value="allow">Allowed (connections)</option>' +
    '<option value="end">Finished (with data)</option><option value="through">Passing through only</option></select>' +
    '<select name="kind"><option value="">Lookups and connections</option><option value="dns">Lookups</option>' +
    '<option value="conn">Connections</option><option value="end">Data used</option></select>' +
    '<select name="hours"><option value="1">Last hour</option><option value="24" selected>Last 24 hours</option>' +
    '<option value="168">Last 7 days</option></select>' +
    '<label class="id-switch act-through" title="Other sites and the Don\'t filter list (Settings, Sites): never filtered">' +
    '<span>Show traffic passing through</span><input type="checkbox" class="switch" name="through" value="true"></label></form>' +
    '<div class="table-wrap" id="act-table"></div></section>';
  const form = document.getElementById('act-filters');
  if (q.get('action')) form.elements.action.value = q.get('action');
  const PAGE = 500;
  let page = 0, until = 0, newest = 0;
  async function load() {
    if (page && !this_page_wanted) return;  // older pages stay as they are (not live)
    this_page_wanted = false;
    const p = new URLSearchParams(new FormData(form));
    p.set('limit', PAGE + 1);
    if (page) { p.set('offset', page * PAGE); p.set('until', until); }
    let rows;
    try { rows = await api('/api/activity/events?' + p.toString()); } catch (e) { return; }
    const more = rows.length > PAGE;
    rows = rows.slice(0, PAGE);
    if (!page && rows.length) newest = rows[0].t;
    document.getElementById('act-count').textContent = page ? 'Page ' + (page + 1) + ', not live' :
      more ? 'Newest ' + PAGE + ', live' : rows.length + (rows.length === 1 ? ' event' : ' events');
    const t = document.getElementById('act-table');
    const pg = pager(page, more, function (to) {
      if (to && !page) until = newest;
      page = to;
      this_page_wanted = true;
      load();
      document.getElementById('act-count').scrollIntoView({ block: 'nearest' });
    });
    if (!rows.length) { t.innerHTML = '<p class="empty">Nothing matches.</p>'; if (page) t.appendChild(pg); return; }
    t.innerHTML = '<table><thead><tr><th>Time</th><th>Device</th><th>User</th><th>Address</th><th>Site</th><th>What</th><th>Result</th>' +
      '<th>Category</th><th>Policy</th><th class="num">Data</th><th class="row-act"></th></tr></thead><tbody>' + rows.map(function (e) {
        const what = e.virus ? 'Virus' : e.file ? 'Download' : e.kind === 'dns' ? 'Lookup ' + (e.detail || '') : e.kind === 'end' ? 'Connection ' + duration(e.secs)
          : 'Connection ' + String(e.detail || '').toUpperCase();
        const data = e.kind === 'end' ? bytes(e.bytes_up + e.bytes_down) : '';
        return '<tr><td>' + esc(when(e.t)) + '</td><td><button class="link-btn" data-device="' + esc(e.client) +
          '" title="Open this device">' + esc(devLabel(e.client)) + '</button></td><td>' + actUser(e) +
          '</td><td><button class="link-btn mono small" data-filter-client="' +
          esc(e.client) + '" title="Show only this address">' + esc(e.client) + '</button></td><td class="site"><button class="link-btn plain-link" data-filter-site="' + esc(e.site) + '" title="Show only ' +
          esc(e.site) + '">' + esc(e.site) + '</button>' +
          (e.file ? '<div class="sub dl-file">' + icon('download') + esc(e.file) + (e.virus ? ' \u00b7 ' + esc(e.virus) : '') + '</div>' : '') + '</td><td>' +
          esc(what) + '</td><td>' + actionBadge(e.action) + '</td><td>' + (e.category ? esc(catName(e.category)) : '') +
          '</td><td>' + esc(e.action === 'through' ? '' : e.group || '') + '</td><td class="num">' + esc(data) + '</td><td class="num row-act">' +
          (e.site ? whyBtn(e.client, e.site, e) : '') + allowRowBtn(e) +
          (e.site && e.action !== 'through' && !/^[0-9.:]+$/.test(e.site) ? needsBtn(e.site, e.client, e.group, true) : '') + '</td></tr>';
      }).join('') + '</tbody></table>';
    if (page || more) t.appendChild(pg);
    wireWhy(t);
    wireAllow(t);
    wireNeeds(t);
    t.querySelectorAll('[data-device]').forEach(function (b) {
      b.addEventListener('click', function () { location.hash = '#/device?ip=' + encodeURIComponent(b.dataset.device); });
    });
    t.querySelectorAll('[data-filter-client]').forEach(function (b) {
      b.addEventListener('click', function () { form.client.value = b.dataset.filterClient; fresh(); });
    });
    t.querySelectorAll('[data-filter-site]').forEach(function (b) {
      b.addEventListener('click', function () { form.site.value = b.dataset.filterSite; fresh(); });
    });
    t.querySelectorAll('[data-filter-who]').forEach(function (b) {
      b.addEventListener('click', function () { form.who.value = b.dataset.filterWho; fresh(); });
    });
  }
  let this_page_wanted = false;
  function fresh() { page = 0; load(); }  // new filters: back to the newest, live
  form.addEventListener('input', function () { clearTimeout(form._t); form._t = setTimeout(fresh, 300); });
  form.addEventListener('change', function () { clearTimeout(form._t); form._t = setTimeout(fresh, 300); });
  form.addEventListener('submit', function (ev) { ev.preventDefault(); fresh(); });
  await load();
  timer = setInterval(load, 15000);
}

// ---- settings: time and network ----
// Policy page: find AD group names in the directory (Settings, Directory) and add them to a textarea
let DIR_ON = null;
async function dirFinder(ta) {
  const box = document.getElementById('dir-find');
  if (!box || !ta) return;
  if (DIR_ON === null) {
    try { const c = await api('/api/directory', { noRedirect: true }); DIR_ON = !!(c.servers.length && c.has_password); } catch (e) { DIR_ON = false; }
  }
  if (!DIR_ON) return;
  box.hidden = false;
  const q = document.getElementById('dir-find-q'), dl = document.getElementById('dir-find-list');
  let t = null, last = '';
  q.addEventListener('input', function () {
    clearTimeout(t);
    t = setTimeout(async function () {
      const v = q.value.trim();
      if (v.length < 2 || v === last) return;
      last = v;
      try {
        const r = await api('/api/directory/groups?q=' + encodeURIComponent(v));
        dl.innerHTML = r.groups.map(function (n) { return '<option value="' + esc(n) + '">'; }).join('');
      } catch (e) { /* the box's own message shows on Settings, Directory */ }
    }, 250);
  });
  const add = function () {
    const v = q.value.trim();
    if (!v) return;
    const have = ta.value.split('\n').map(function (x) { return x.trim().toLowerCase(); });
    if (have.indexOf(v.toLowerCase()) < 0) {
      ta.value = (ta.value.trim() ? ta.value.trim() + '\n' : '') + v;
      ta.dispatchEvent(new Event('input'));
    }
    q.value = '';
  };
  document.getElementById('dir-find-add').addEventListener('click', add);
  q.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); add(); } });
}

async function settingsPage(main) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  let tab = ['network', 'sites', 'updates', 'terminal', 'extension', 'agent', 'phone', 'web', 'directory', 'vpn', 'elk', 'lansweeper', 'language', 'proxy', 'inspection'].indexOf(q.get('tab')) >= 0 ? q.get('tab') : 'time';
  const admin = ME.role === 'admin';
  main.innerHTML = '<div class="page-head"><h1>Settings' + helpTip('settings') + '</h1></div><div class="tabs" id="st-tabs">' +
    [['time', 'Time'], ['network', 'Network'], ['sites', 'Sites'], ['updates', 'Updates'], ['web', 'Web interface'], ['directory', 'Directory'], ['vpn', 'VPN users'], ['lansweeper', 'Lansweeper'], ['language', 'Language'], ['proxy', 'Proxy'], ['inspection', 'HTTPS inspection']]
      .concat(admin ? [['elk', 'Elk DNS log'], ['extension', 'Browser extension'], ['agent', 'Agent'], ['phone', 'Phone app'], ['terminal', 'Terminal']] : []).map(function (t) {
      return '<button type="button" class="tab' + (t[0] === tab ? ' on' : '') + '" data-tab="' + t[0] + '">' + t[1] + '</button>';
    }).join('') + '</div><div id="st-body"><p class="muted">Loading…</p></div>';
  main.querySelectorAll('#st-tabs .tab').forEach(function (b) {
    b.addEventListener('click', function () {
      tab = b.dataset.tab;
      main.querySelectorAll('#st-tabs .tab').forEach(function (x) { x.classList.toggle('on', x === b); });
      history.replaceState(null, '', '#/settings?tab=' + tab);
      draw();
    });
  });
  const ro = admin ? '' : ' disabled';
  const saveRow = function (id) {
    return admin ? '<div class="btn-row"><button class="btn" type="submit" id="' + id + '">Save</button><span class="save-msg" id="' + id +
      '-msg"></span></div>' : '<p class="hint">Only administrators can change these.</p>';
  };
  async function drawTime(body) {
    let t;
    try { t = await api('/api/settings/time'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const off = t.utc_offset ? 'UTC' + t.utc_offset.slice(0, 3) + ':' + t.utc_offset.slice(3) : '';
    const sync = t.synced ? '<span class="badge b-ok">In sync</span>' + (t.server ? ' <span class="muted">with ' + esc(t.server) + '</span>' : '')
      : t.ntp_on ? '<span class="badge b-warn">Not in sync yet</span>' : '<span class="badge b-bad">Time servers off</span>';
    body.innerHTML = '<form id="st-time"><div class="grid two">' +
      card('blue', 'clock', 'Clock', '<div class="card-body form-grid">' +
        '<div class="st-now"><span class="st-big">' + esc(t.local) + '</span><span class="muted">' + esc(t.zone) + (off ? ' · ' + esc(off) : '') +
        '</span><div>' + sync + '</div></div>' +
        '<label>Time zone<select name="zone"' + ro + '>' + t.zones.map(function (z) {
          return '<option' + (z === t.zone ? ' selected' : '') + '>' + esc(z) + '</option>';
        }).join('') + '</select><span class="hint">Used for reports, the Activity times and scheduled emails.</span></label></div>', null, 'clock') +
      card('teal', 'globe', 'Time servers (NTP)', '<div class="card-body form-grid">' +
        '<label class="radio-row"><input type="radio" name="ntpmode" value="std"' + (t.ntp.length ? '' : ' checked') + ro + '> Standard servers ' +
        '<span class="muted">(Debian’s pool on the internet)</span></label>' +
        '<label class="radio-row"><input type="radio" name="ntpmode" value="own"' + (t.ntp.length ? ' checked' : '') + ro + '> These servers</label>' +
        '<label>Servers, one per line<textarea name="ntp" rows="3" placeholder="dc1.school.local&#10;10.0.0.10"' + ro + '>' +
        esc(t.ntp.join('\n')) + '</textarea><span class="hint">In a Windows domain, use your domain controllers: matching sign-ins ' +
        'to devices and Kerberos need clocks within 5 minutes of each other.</span></label></div>', null, 'ntp') +
      '</div>' + saveRow('st-time-save') + '</form>';
    const f = document.getElementById('st-time');
    const sync2 = function () { f.ntp.disabled = !admin || f.ntpmode.value !== 'own'; };
    f.querySelectorAll('[name=ntpmode]').forEach(function (r) { r.addEventListener('change', sync2); }); sync2();
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-time-save-msg');
      const ntp = f.ntpmode.value === 'own' ? f.ntp.value.split(/[\s,]+/).filter(Boolean) : [];
      if (f.ntpmode.value === 'own' && !ntp.length) { msg.className = 'save-msg bad'; msg.textContent = 'List at least one server, or choose Standard.'; return; }
      msg.className = 'save-msg'; msg.textContent = 'Saving…';
      try {
        await api('/api/settings/time', { method: 'PUT', body: { zone: f.zone.value, ntp: ntp } });
        await drawTime(body);
        const m2 = document.getElementById('st-time-save-msg'); m2.className = 'save-msg ok'; m2.textContent = 'Saved.';
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  async function drawNet(body) {
    await drawNet0(body);
    if (!body.querySelector('#conn-wrap')) body.insertAdjacentHTML('beforeend', '<div id="conn-wrap"></div>');
    await connCard(body.querySelector('#conn-wrap'));
  }

  // How this box is connected: in line, gateway on a stick, DNS server or watch only
  async function connCard(wrap) {
    let c;
    try { c = await api('/api/settings/connection'); } catch (e) { wrap.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const modes = [
      { id: 'inline', title: 'In line (bridge)', what: 'Traffic goes through the box, between your router and your network. Needs two network ' +
          'ports (three with a separate management port).', works: 'Everything: names, site names in HTTPS, apps, intrusion detection, ' +
          'HTTPS inspection.', warn: 'If the box stops, hardware bypass (where the box has it) or the software fail-open keeps the network up.',
        tag: 'Recommended' },
      { id: 'gateway', title: 'Gateway on a stick', what: 'Devices use the box as their gateway, on one port; it passes everything on to ' +
          'your router.', works: 'Names, site names in HTTPS, apps, intrusion detection (HTTPS inspection: through the proxy).', warn: 'No fail-open: if this box stops, the internet stops. Every ' +
          'packet crosses the one port twice, so about half its speed.' },
      { id: 'dns', title: 'DNS server', what: 'Devices use the box as their DNS server (your DHCP server hands it out). It asks your own ' +
          'DNS servers and checks every name a device looks up.', works: 'Categories, block page, safe search, logs and reports per device.',
        warn: 'Names only: no apps, no intrusion detection, no site names inside HTTPS. A device set to another DNS server gets ' +
          'around it, unless your firewall blocks DNS to the internet.' },
      { id: 'watch', title: 'Watch only', what: 'A switch mirror (SPAN) port copies traffic to the box. Nothing goes through it.',
        works: 'Logs, reports, alerts and intrusion detection, with no risk to the network.', warn: 'Blocks nothing.' }
    ];
    let pick = wrap._pick || c.mode;
    const lock = admin ? '' : ' disabled';
    const st = c.dns.status;
    const dnsState = c.mode !== 'dns' && c.mode !== 'gateway' ? '' : !st ? '<p class="hint">Starting\u2026</p>' :
      st.error ? '<p class="form-error">' + icon('alert') + ' ' + esc(st.error) + '</p>' :
      st.listening ? '<p class="conn-ok">' + icon('check') + '<span>Answering: ' + esc(num(st.answered || 0)) + ' questions answered' +
        (st.failed ? ', ' + esc(num(st.failed)) + ' not answered by your DNS servers' : '') +
        (st.refused ? ', ' + esc(num(st.refused)) + ' refused (from outside your private networks)' : '') + ' since it started.</span></p>' : '';
    const tiles = modes.map(function (m) {
      const avail = c.available.indexOf(m.id) >= 0;
      return '<label class="conn-mode' + (pick === m.id ? ' on' : '') + (avail ? '' : ' soon') + '"><input type="radio" name="conn" value="' +
        m.id + '"' + (pick === m.id ? ' checked' : '') + (avail ? lock : ' disabled') + '><div><div class="conn-title">' + esc(m.title) +
        (m.tag ? ' <span class="badge b-ok">' + esc(m.tag) + '</span>' : '') + (c.mode === m.id ? ' <span class="badge">Now</span>' : '') +
        (avail ? '' : ' <span class="badge b-warn">Coming in a later release</span>') + '</div>' +
        '<p>' + esc(m.what) + '</p><p class="small"><b>Works:</b> ' + esc(m.works) + '</p>' +
        '<p class="small warn-text">' + icon('alert') + '<span>' + esc(m.warn) + '</span></p></div></label>';
    }).join('');
    const addr = c.address || 'this box\u2019s address';
    const gw = pick === 'gateway';
    const dnsBox = pick === 'dns' || gw ? '<div class="conn-dns form-grid">' +
      (gw && c.bridge ? '<p class="form-error">' + icon('alert') + ' This box has a filtering bridge. Remove it first (Status page, or ' +
        '<code>sudo wsa-bridge remove</code>): gateway on a stick uses one port.</p>' : '') +
      (gw ? '<p class="hint">The box forwards for the devices on this one port and sends their traffic on to your router with ' +
        'its own address (so the answers come back through it). It is also their DNS server, so it sees the names they look up. ' +
        'IPv4 only.</p>' : '') +
      '<label>Pass questions on to these DNS servers, one per line<textarea name="upstream" rows="3" class="mono" placeholder="' +
        esc((c.dns.suggested || []).join('\n') || '192.168.1.1') + '"' + lock + '>' + esc((c.dns.upstream.length ? c.dns.upstream : c.dns.suggested || []).join('\n')) +
        '</textarea><span class="hint">Your domain controllers on a Windows network (so names like <span class="mono">server1</span> ' +
        'and your own domain keep working), otherwise your router.</span></label>' +
      '<p class="hint"><b>Then</b> set your DHCP server (the router, or Windows DHCP) to hand out <span class="mono">' + esc(addr) +
        '</span> as ' + (gw ? 'the gateway (router) <b>and</b> the DNS server. Try it on one device first (give it these by hand).' :
        'the DNS server. Give a second DNS server only if devices may get around the filter when this box is off.') + '</p>' +
      (gw && c.mode === 'gateway' ? '<p class="' + (c.gateway_on ? 'conn-ok' : 'form-error') + '">' + icon(c.gateway_on ? 'check' : 'alert') +
        '<span>' + (c.gateway_on ? 'Forwarding for devices that use this box as their gateway.' : 'Not forwarding: save again, or see the admin log.') +
        '</span></p>' : '') +
      dnsState + '</div>' : '';
    const wp = (c.watch && c.watch.ports) || [];
    const wcur = (c.watch && c.watch.port) || (wp[0] && wp[0].name) || '';
    const wnow = wp.filter(function (p) { return p.name === wcur; })[0];
    const watchBox = pick !== 'watch' ? '' : '<div class="conn-dns form-grid">' + (!wp.length ?
      '<p class="form-error">' + icon('alert') + ' There is no free port for the copies: the box needs a second network port that ' +
        'is not the management port' + (c.bridge ? ' and not in the filtering bridge' : '') + '.</p>' :
      '<label>Port the switch\u2019s mirror port is plugged into<select name="watchport"' + lock + '>' + wp.map(function (p) {
        return '<option value="' + esc(p.name) + '"' + (p.name === wcur ? ' selected' : '') + '>' + esc(p.name) + ' \u2014 ' +
          (p.link ? 'link up' + (p.speed ? ', ' + esc(p.speed >= 1000 ? p.speed / 1000 + ' Gb/s' : p.speed + ' Mb/s') : '') : 'no link') + '</option>';
      }).join('') + '</select><span class="hint">On the switch, mirror the port your router (or firewall) is plugged into, ' +
        'both directions, to this port. The box sends nothing on it and takes no address there.</span></label>' +
      '<p class="hint">Sites and apps a policy would block or warn about are logged as <b>Would block</b>; intrusion detection ' +
        'watches this port too. A mirror port can drop copies when the network is busy, so a few connections may be missing.</p>' +
      (c.mode === 'watch' && wnow ? '<p class="' + (wnow.link ? 'conn-ok' : 'form-error') + '">' + icon(wnow.link ? 'check' : 'alert') +
        '<span>' + (wnow.link ? 'Reading copies on ' + esc(wnow.name) + '.' : esc(wnow.name) + ' has no link: check the cable to the ' +
        'switch\u2019s mirror port.') + '</span></p>' : '')) + '</div>';
    wrap.innerHTML = card('blue', 'network', 'How this box is connected', '<div class="card-body"><div class="conn-modes">' + tiles + '</div>' + dnsBox + watchBox +
      (admin ? '<div class="btn-row"><button type="button" class="btn" id="conn-save">Save</button><span class="save-msg" id="conn-msg"></span></div>' : '') +
      '</div>', null, 'connection');
    wrap.querySelectorAll('input[name=conn]').forEach(function (r) {
      r.addEventListener('change', function () { wrap._pick = r.value; connCard(wrap); });
    });
    const sv = wrap.querySelector('#conn-save');
    if (sv) sv.addEventListener('click', async function () {
      const msg = wrap.querySelector('#conn-msg');
      const ta = wrap.querySelector('textarea[name=upstream]');
      const up = ta ? ta.value.split(/\s+/).filter(Boolean) : c.dns.upstream;
      const wsel = wrap.querySelector('select[name=watchport]');
      if (c.mode === 'gateway' && pick !== 'gateway' && !confirm('Stop being the gateway?\n\nDevices that use this box as their gateway ' +
        'lose the internet until your DHCP server hands out the router again (and they renew their address). Change the DHCP ' +
        'server first.')) return;
      if (pick === 'gateway' && c.mode !== 'gateway' && !confirm('Become the gateway on a stick?\n\nNothing changes for devices until ' +
        'your DHCP server hands out this box as their gateway. From then on, if this box stops, their internet stops.')) return;
      sv.disabled = true;
      try {
        await api('/api/settings/connection', { method: 'PUT', body: { mode: pick, upstream: up, port: wsel ? wsel.value : null } });
        wrap._pick = null; await connCard(wrap);
        const m2 = wrap.querySelector('#conn-msg'); if (m2) { m2.className = 'save-msg ok'; m2.textContent = 'Saved.'; }
      } catch (e) { msg.className = 'save-msg err'; msg.textContent = e.message; sv.disabled = false; }
    });
  }

  async function drawNet0(body) {
    let n;
    try { n = await api('/api/settings/network'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = !admin || !n.managed || n.pending ? ' disabled' : '';
    const st = n.mode === 'static';
    body.innerHTML = '<form id="st-net">' +
      (n.managed ? '' : n.on_bridge ? '<p class="notice">' + icon('alert') + ' This box has two ports, so its address is on the ' +
        'filtering bridge. To change the address: remove the bridge (<code>sudo wsa-bridge remove</code>), change it here, then set ' +
        'the bridge up again on the Status page. The host name can be changed here.</p>' :
        '<p class="notice">' + icon('alert') + (n.error ? esc(n.error) : 'The management port (' + esc(n.iface) +
        ') is set up by something other than Debian’s network settings, so its address cannot be changed here. The host name can.') + '</p>') +
      '<div class="grid two">' +
      card('green', 'network', 'Management port' + (n.iface ? ': ' + n.iface : ''), '<div class="card-body form-grid">' +
        '<p class="muted st-cur">Now: <span class="mono">' + esc(n.address || 'no address') + '</span>' + (n.gateway ? ', gateway <span class="mono">' +
          esc(n.gateway) + '</span>' : '') + ' · ' + (n.mode === 'dhcp' ? 'from DHCP' : n.mode === 'static' ? 'fixed' : 'set elsewhere') + '</p>' +
        ((n.v4 || []).length > 1 ? '<p class="form-error">' + icon('alert') + ' This port has more than one address: <span class="mono">' +
          esc(n.v4.join(', ')) + '</span>. The box may send from the wrong one. Usually a DHCP client left running: press Save to set the ' +
          'port up again.</p>' : '') +
        (n.link_local ? '<p class="hint">From a computer on the same local network the box also answers at <span class="mono">' +
          esc(n.link_local) + '</span> (IPv6), even if the address above is wrong. In PuTTY or ssh add your own network adapter’s ' +
          'number, like <span class="mono">' + esc(n.link_local) + '%5</span>.</p>' : '') +
        '<div class="seg text" id="st-mode"><button type="button" data-m="dhcp"' + (st ? '' : ' class="on"') + lock + '>DHCP (automatic)</button>' +
        '<button type="button" data-m="static"' + (st ? ' class="on"' : '') + lock + '>Fixed address</button></div>' +
        '<label>Address and network size<input name="address" class="mono" placeholder="192.168.1.5/24" value="' + esc(n.address || '') + '"' + lock + '></label>' +
        '<label>Gateway<input name="gateway" class="mono" placeholder="192.168.1.1" value="' + esc(n.gateway || '') + '"' + lock + '></label>' +
        '<label>DNS servers, one per line (up to 3)<textarea name="dns" rows="3" class="mono"' + lock + (n.dns_managed_elsewhere ? ' disabled' : '') + '>' +
          esc((n.dns || []).join('\n')) + '</textarea><span class="hint">What the box itself uses (list downloads, updates, time servers). ' +
          'Devices on the network keep using their own DNS.</span></label>' +
        '<label class="check-row"><input type="checkbox" name="selfcheck"' + (n.selfcheck !== false ? ' checked' : '') + (admin ? '' : ' disabled') +
          '> Repair the port by itself</label><span class="hint">Every minute the box compares this port with the settings above. ' +
          'If the address or its routes are missing, or an extra address appears, two minutes in a row, it sets the port up again ' +
          '(no reboot, at most every 10 minutes, noted in the admin log). Fixed addresses only.</span></div>', null, 'mgmt_port') +
      card('purple', 'server', 'Name and domain', '<div class="card-body form-grid"><label>Host name<input name="hostname" maxlength="63" value="' +
        esc(n.hostname) + '"' + (admin ? '' : ' disabled') + '><span class="hint">Letters, digits and hyphens. Shown in emails, reports ' +
        'and the diagnostic report.</span></label>' +
        '<label>Domain<input name="domain" class="mono" maxlength="253" placeholder="example.com" value="' + esc(n.domain || '') + '"' +
        (admin ? '' : ' disabled') + '><span class="hint">The box’s full name is <span class="mono" id="st-fqdn"></span>. Leave empty ' +
        'for none.</span></label>' +
        '<label>Search domains, one per line (up to 6)<textarea name="search" rows="3" class="mono" placeholder="corp.local&#10;example.com"' +
        (admin && !n.dns_managed_elsewhere ? '' : ' disabled') + '>' + esc((n.search || []).join('\n')) + '</textarea>' +
        '<span class="hint">Short names the box looks up (like <span class="mono">dc1</span>) are tried with each, in order.' +
        (!st ? ' With DHCP, your DHCP server may replace these when the lease renews.' : '') + '</span></label></div>') +
      '</div><p class="hint st-undo">' + icon('shield') + 'A new address is tried for 2 minutes: open the box at its new address and ' +
      'press Keep. If you don’t (or can’t reach it), it goes back to the old settings by itself.</p>' + saveRow('st-net-save') + '</form>';
    const f = document.getElementById('st-net');
    let mode = st ? 'static' : 'dhcp';
    const fqdn = function () {
      const d = f.domain.value.trim().replace(/\.$/, '');
      document.getElementById('st-fqdn').textContent = (f.hostname.value.trim() || n.hostname) + (d ? '.' + d : '');
    };
    f.hostname.addEventListener('input', fqdn); f.domain.addEventListener('input', fqdn); fqdn();
    const sync2 = function () {
      ['address', 'gateway'].forEach(function (k) { f[k].disabled = !!lock || mode !== 'static'; });
      f.dns.disabled = !!lock || mode !== 'static' || n.dns_managed_elsewhere;
    };
    f.querySelectorAll('#st-mode button').forEach(function (b) {
      b.addEventListener('click', function () {
        mode = b.dataset.m;
        f.querySelectorAll('#st-mode button').forEach(function (x) { x.classList.toggle('on', x === b); });
        sync2();
      });
    });
    sync2();
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-net-save-msg');
      const bodyIn = { hostname: f.hostname.value.trim(), mode: mode, address: f.address.value.trim(), gateway: f.gateway.value.trim(),
        dns: f.dns.value.split(/[\s,]+/).filter(Boolean), domain: f.domain.value.trim(),
        search: f.search.value.split(/[\s,]+/).filter(Boolean), selfcheck: f.selfcheck.checked };
      const netChange = mode !== n.mode || (mode === 'static' && (bodyIn.address !== (n.address || '') || bodyIn.gateway !== (n.gateway || '') ||
        bodyIn.dns.join(' ') !== (n.dns || []).join(' ') || (n.v4 || []).length > 1));
      if (netChange && !confirm(mode === 'static'
        ? 'Change the management address to ' + bodyIn.address.split('/')[0] + '?\n\nThis page will lose its connection. Open https://' +
          bodyIn.address.split('/')[0] + ':' + n.port + '/ and press Keep within 2 minutes, or the box goes back to its old settings.'
        : 'Switch the management port to DHCP?\n\nIts new address comes from your DHCP server (look it up there). Open the box at that ' +
          'address and press Keep within 2 minutes, or it goes back to its old settings.')) return;
      msg.className = 'save-msg'; msg.textContent = 'Saving…';
      try {
        const r = await api('/api/settings/network', { method: 'PUT', body: bodyIn });
        if (r.network) {
          const url = r.new_ip ? 'https://' + r.new_ip + ':' + n.port + '/#/settings?tab=network' : null;
          body.innerHTML = '<section class="card accent-amber"><div class="card-body st-moving">' + icon('network') +
            '<div><h2>Moving to the new settings…</h2><p>' + (url ? 'Open <a href="' + esc(url) + '">' + esc(url) + '</a> and press <b>Keep</b>.'
              : 'Find the box’s new address in your DHCP server, open it on port ' + esc(n.port) + ' and press <b>Keep</b>.') +
            ' Within 2 minutes, or it goes back by itself and this page works again.</p></div></div></section>';
        } else { await drawNet(body); const m2 = document.getElementById('st-net-save-msg'); m2.className = 'save-msg ok'; m2.textContent = 'Saved.'; }
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  async function drawWeb(body) {
    let w;
    try { w = await api('/api/settings/web'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const mins = function (m) { return m === 0 ? 'Never' : m < 60 ? m + ' minutes' : m === 60 ? '1 hour' : (m / 60) + ' hours'; };
    const url = location.protocol + '//' + location.hostname + ':' + w.port + '/';
    body.innerHTML = '<form id="st-web"><div class="grid three">' +
      card('blue', 'globe', 'Address and port', '<div class="card-body form-grid"><p class="muted st-cur">Now: <span class="mono">' +
        esc(url) + '</span></p><label>Port<input name="port" type="number" min="1024" max="65535" class="mono" value="' + esc(w.configured_port) +
        '"' + lock + '><span class="hint">8443 is the standard. A new port is tried for 2 minutes, like a new address: open it and ' +
        'press Keep.</span></label></div>', null, 'web_port') +
      card('purple', 'lock', 'Who can open it', '<div class="card-body form-grid">' +
        '<label class="radio-row"><input type="radio" name="who" value="any"' + (w.allow.length ? '' : ' checked') + lock + '> Any address</label>' +
        '<label class="radio-row"><input type="radio" name="who" value="nets"' + (w.allow.length ? ' checked' : '') + lock + '> Only these networks</label>' +
        '<label>Networks or addresses, one per line<textarea name="allow" rows="3" class="mono" placeholder="192.168.10.0/24&#10;10.0.0.25"' + lock + '>' +
        esc(w.allow.join('\n')) + '</textarea><span class="hint">You are connecting from <span class="mono">' + esc(w.client) +
        '</span>. A list without it is refused, so you cannot lock yourself out. Include other sites\u2019 boxes (Sites page) too.</span></label></div>',
        null, 'web_access') +
      card('teal', 'user', 'Sign-in', '<div class="card-body form-grid">' +
        '<label>Sign out when idle for<select name="idle"' + lock + '>' + w.idle_choices.map(function (m) {
          return '<option value="' + m + '"' + (m === w.idle_minutes ? ' selected' : '') + '>' + esc(mins(m)) + '</option>'; }).join('') +
        '</select><span class="hint">An open page that refreshes itself (Dashboard, Activity) counts as in use.</span></label>' +
        '<label>Sign out after at most<select name="hours"' + lock + '>' + w.session_choices.map(function (h) {
          return '<option value="' + h + '"' + (h === w.session_hours ? ' selected' : '') + '>' + esc(h === 1 ? '1 hour' : h + ' hours') + '</option>'; }).join('') +
        '</select><span class="hint">For new sign-ins.</span></label></div>', null, 'web_session') +
      '</div>' + saveRow('st-web-save') + '</form><div class="grid one" id="cert-wrap"></div>';
    const f = document.getElementById('st-web');
    const sync2 = function () { f.allow.disabled = !admin || f.who.value !== 'nets'; };
    f.querySelectorAll('[name=who]').forEach(function (r) { r.addEventListener('change', sync2); }); sync2();
    certCard(document.getElementById('cert-wrap'));
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-web-save-msg');
      const port = Number(f.port.value);
      const allow = f.who.value === 'nets' ? f.allow.value.split(/[\s,]+/).filter(Boolean) : [];
      if (f.who.value === 'nets' && !allow.length) { msg.className = 'save-msg bad'; msg.textContent = 'List at least one network, or choose Any address.'; return; }
      const newUrl = location.protocol + '//' + location.hostname + ':' + port + '/#/settings?tab=web';
      if (port !== w.configured_port && !confirm('Move the web interface to port ' + port + '?\n\nThis page will lose its connection. Open ' +
        newUrl + ' and press Keep within 2 minutes, or it goes back to port ' + w.configured_port + ' by itself.')) return;
      msg.className = 'save-msg'; msg.textContent = 'Saving…';
      try {
        const r = await api('/api/settings/web', { method: 'PUT', body: { port: port, allow: allow, idle_minutes: Number(f.idle.value), session_hours: Number(f.hours.value) } });
        if (r.port) {
          body.innerHTML = '<section class="card accent-amber"><div class="card-body st-moving">' + icon('globe') +
            '<div><h2>Moving to port ' + esc(r.port) + '…</h2><p>Open <a href="' + esc(newUrl) + '">' + esc(newUrl) + '</a> and press <b>Keep</b>. ' +
            'Within 2 minutes, or it goes back by itself and this page works again.</p></div></div></section>';
        } else { await drawWeb(body); const m2 = document.getElementById('st-web-save-msg'); m2.className = 'save-msg ok'; m2.textContent = 'Saved.'; }
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  async function drawDir(body) {
    let c;
    try { c = await api('/api/directory'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const chk = function (on) { return on ? ' checked' : ''; };
    const caList = (c.ca_info || []).map(function (x) {
      return '<li><b>' + esc(x.subject) + '</b><br><span class="muted small">Until ' + esc(x.expires) + ' · SHA-256 <span class="mono">' +
        esc(x.sha256) + '</span></span></li>';
    }).join('');
    body.innerHTML = (c.available ? '' : '<p class="form-error">The LDAP library is missing on this box (python3-ldap3). Run the installer again.</p>') +
      '<form id="st-dir"><div class="grid two">' +
      card('blue', 'server', 'Directory server', '<div class="card-body form-grid">' +
        '<div class="seg-row"><label class="radio-row"><input type="radio" name="kind" value="ad"' + chk(c.kind === 'ad') + lock + '> Active Directory</label>' +
        '<label class="radio-row"><input type="radio" name="kind" value="ldap"' + chk(c.kind === 'ldap') + lock + '> Other LDAP (OpenLDAP, Samba, FreeIPA)</label></div>' +
        '<label>Servers, one per line<textarea name="servers" rows="2" class="mono" spellcheck="false" placeholder="dc1.school.local&#10;dc2.school.local"' + lock + '>' +
        esc(c.servers.join('\n')) + '</textarea><span class="hint">Their full names, as on their certificates. Tried in order.</span></label>' +
        '<label>Connection<select name="security"' + lock + '><option value="ldaps"' + (c.security === 'ldaps' ? ' selected' : '') +
        '>LDAPS (port 636)</option><option value="starttls"' + (c.security === 'starttls' ? ' selected' : '') + '>StartTLS (port 389)</option></select>' +
        '<span class="hint">Always encrypted, and the server\u2019s certificate is always checked.</span></label>' +
        '<label>Base DN<input name="base" class="mono" spellcheck="false" placeholder="Found by itself (like DC=school,DC=local)" value="' + esc(c.base) + '"' + lock + '></label>' +
        '<label>Service account<input name="bind_user" spellcheck="false" autocomplete="off" placeholder="svc-filter@school.local" value="' + esc(c.bind_user) + '"' + lock + '>' +
        '<span class="hint">A plain account that may read users and groups (any domain user can). Not an administrator.</span></label>' +
        '<label>Its password<input name="bind_password" type="password" autocomplete="new-password" placeholder="' +
        (c.has_password ? 'Saved (type to change)' : '') + '"' + lock + '></label></div>', null, 'directory') +
      card('purple', 'lock', 'Certificate authority', '<div class="card-body form-grid">' +
        '<label>Your organisation\u2019s CA certificate (Base-64)<textarea name="ca" rows="5" class="mono" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"' + lock + '>' +
        esc(c.ca) + '</textarea><span class="hint">Domain controllers\u2019 certificates usually come from your own CA, which this box does not know yet. ' +
        'Leave empty if they use a public one.</span></label>' +
        (admin ? '<label class="btn ghost file-btn">' + icon('upload') + 'Open a .cer or .pem file<input type="file" id="dir-ca-file" accept=".cer,.crt,.pem" hidden></label>' : '') +
        (caList ? '<ul class="st-ca">' + caList + '</ul><p class="hint">Compare the SHA-256 with the CA\u2019s own (certlm.msc on a domain computer, the certificate\u2019s Details).</p>' : '') +
        '</div>', null, 'directory_ca') +
      '</div><div class="grid one">' +
      card('teal', 'users', 'Used for', '<div class="card-body form-grid">' +
        '<label class="check-row"><input type="checkbox" name="signin"' + chk(c.signin) + lock + '> Sign in to this web interface with directory accounts</label>' +
        '<div class="grid two st-inner"><label>Administrators: members of<textarea name="admin_groups" rows="2" spellcheck="false" placeholder="Filter Admins"' + lock + '>' +
        esc(c.admin_groups.join('\n')) + '</textarea></label>' +
        '<label>Help desk (read only): members of<textarea name="viewer_groups" rows="2" spellcheck="false" placeholder="IT Help Desk"' + lock + '>' +
        esc(c.viewer_groups.join('\n')) + '</textarea></label></div>' +
        '<span class="hint">Groups inside these groups count too. People sign in with their usual name and password and show as ' +
        '<span class="mono">name@domain</span>. The box\u2019s own accounts keep working, so a directory outage never locks you out. ' +
        'Safest: give a group by its full name (<span class="mono">CN=Filter Admins,OU=IT,DC=example,DC=org</span>) - a short name ' +
        'matches any group of that name, which someone allowed to create groups could copy.</span>' +
        '<label class="check-row"><input type="checkbox" name="lookup_groups"' + chk(c.lookup_groups) + lock + '> Look up the groups of signed-in people ' +
        '(for policy groups by AD group) when the domain controller script does not send them</label>' +
        '<span class="hint">The current script sends them itself; older copies do not. The Policy page can also search the directory for group names.</span>' +
        '</div>', null, 'directory_use') +
      '</div>' + (admin ? '<div class="btn-row"><button class="btn" type="submit" id="st-dir-save">Save</button>' +
        '<button class="btn ghost" type="button" id="st-dir-test">' + icon('check') + 'Test connection</button>' +
        '<span class="save-msg" id="st-dir-save-msg"></span></div>' : '<p class="hint">Only administrators can change these.</p>') +
      '</form><div id="st-dir-result"></div>' +
      (c.servers.length && c.has_password ? '<div class="grid one">' + card('blue', 'search', 'Check a person', '<div class="card-body">' +
        '<form id="st-dir-who" class="st-who-form"><input name="who" placeholder="User name, like ateacher" spellcheck="false" autocomplete="off">' +
        '<button class="btn" type="submit">Check</button></form><div id="st-dir-who-out"></div>' +
        '<p class="hint">Their groups, and what directory sign-in would give them. Uses the saved settings.</p></div>', null, 'directory_check') + '</div>' : '') +
      (admin ? '<div id="st-signin"></div>' : '');
    if (admin) drawSignin(document.getElementById('st-signin'));
    const f = document.getElementById('st-dir');
    const form = function () {
      const ls = function (v) { return v.split(/\n+/).map(function (x) { return x.trim(); }).filter(Boolean); };
      return { kind: f.kind.value, servers: ls(f.servers.value), security: f.security.value, base: f.base.value.trim(),
        bind_user: f.bind_user.value.trim(), bind_password: f.bind_password.value, ca: f.ca.value, signin: f.signin.checked,
        admin_groups: ls(f.admin_groups.value), viewer_groups: ls(f.viewer_groups.value), lookup_groups: f.lookup_groups.checked };
    };
    const fileIn = document.getElementById('dir-ca-file');
    if (fileIn) fileIn.addEventListener('change', function () {
      const file = fileIn.files[0]; if (!file) return;
      const rd = new FileReader();
      rd.onload = function () {
        const t = String(rd.result);
        if (t.indexOf('-----BEGIN CERTIFICATE-----') < 0) { alert('Export the certificate as Base-64 (.cer), not DER.'); return; }
        f.ca.value = (f.ca.value.trim() ? f.ca.value.trim() + '\n' : '') + t.trim();
      };
      rd.readAsText(file);
    });
    if (admin) {
      f.addEventListener('submit', async function (ev) {
        ev.preventDefault();
        const msg = document.getElementById('st-dir-save-msg');
        msg.className = 'save-msg'; msg.textContent = 'Saving…';
        try { await api('/api/directory', { method: 'PUT', body: form() }); await drawDir(body);
          const m2 = document.getElementById('st-dir-save-msg'); m2.className = 'save-msg ok'; m2.textContent = 'Saved.';
        } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
      });
      document.getElementById('st-dir-test').addEventListener('click', async function () {
        const out = document.getElementById('st-dir-result');
        const msg = document.getElementById('st-dir-save-msg');
        msg.className = 'save-msg'; msg.textContent = 'Testing…';
        try {
          const r = await api('/api/directory/test', { method: 'POST', body: form() });
          msg.textContent = r.ok ? '' : '';
          out.innerHTML = '<div class="grid one">' + card(r.ok ? 'green' : 'red', r.ok ? 'check' : 'alert', r.ok ? 'Test passed' : 'Test found a problem',
            '<div class="card-body">' + r.servers.map(function (sv) {
              return '<h3 class="sub-head mono">' + esc(sv.server) + '</h3><ul class="st-steps">' + sv.steps.map(function (st) {
                return '<li class="' + (st.ok ? 'ok' : 'bad') + '">' + icon(st.ok ? 'check' : 'x') + '<span>' + esc(st.what) + '</span></li>';
              }).join('') + '</ul>';
            }).join('') + '<p class="hint">Tested with what is on the form; press Save to keep it.</p></div>') + '</div>';
        } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
      });
    }
    const who = document.getElementById('st-dir-who');
    if (who) who.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const out = document.getElementById('st-dir-who-out');
      if (!admin) { out.innerHTML = '<p class="hint">Only administrators can check people.</p>'; return; }
      out.innerHTML = '<p class="muted">Looking…</p>';
      try {
        const r = await api('/api/directory/lookup', { method: 'POST', body: { name: who.who.value } });
        const ROLE = { admin: 'Administrator', viewer: 'Help desk (read only)' };
        out.innerHTML = '<dl class="kv about st-who"><dt>Name</dt><dd>' + esc(r.user) + ' <span class="muted mono small">' + esc(r.dn) + '</span></dd>' +
          '<dt>Groups</dt><dd>' + (r.groups.length ? r.groups.map(function (g) { return '<span class="badge b-plain">' + esc(g) + '</span>'; }).join(' ') : '<span class="muted">None found</span>') + '</dd>' +
          '<dt>Web interface</dt><dd>' + (r.role ? '<span class="badge b-info">' + ROLE[r.role] + '</span> as <span class="mono">' + esc(r.signs_in_as) + '</span>'
            : '<span class="muted">' + (c.signin ? 'Cannot sign in (not in the administrators or help desk groups)' : 'Directory sign-in is off') + '</span>') + '</dd></dl>';
      } catch (e) { out.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; }
    });
  }
  // Sign-in page for devices the domain does not know (signin.py): phones, guest and personal laptops
  async function drawSignin(el) {
    let x;
    try { x = await api('/api/signin/settings'); } catch (e) { el.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const hours = [1, 2, 4, 8, 10, 12].map(function (h) { return '<option value="' + h + '"' + (h === x.hours ? ' selected' : '') + '>' + h + ' hour' + (h > 1 ? 's' : '') + '</option>'; }).join('');
    const list = x.signed_in.length ? '<div class="table-wrap"><table><thead><tr><th>Signed in</th><th>Device</th><th>Since</th><th>Until</th><th></th></tr></thead><tbody>' +
      x.signed_in.map(function (r) {
        return '<tr><td>' + esc(r.name || r.user) + ' <span class="muted small">' + esc(r.user) + '</span></td><td class="mono"><a href="#/device/' + encodeURIComponent(r.ip) + '">' + esc(r.ip) + '</a></td><td>' +
          esc(ago(r.t)) + '</td><td>' + esc(when(r.until)) + '</td><td class="actions"><button type="button" class="btn ghost small-btn" data-si-out="' + esc(r.ip) + '">' + icon('x') + 'Sign out</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="empty">Nobody signed in through it now.</p>';
    el.innerHTML = '<div class="grid one">' + card('purple', 'user', 'Sign-in page for other devices', '<div class="card-body">' +
      '<p>Phones, guest laptops and personal devices are not signed in to the domain, so they get the policy of their network. With this on, a person can sign in at ' +
      '<a class="mono" href="' + esc(x.url) + '" target="_blank" rel="noopener">' + esc(x.url) + '</a> with their directory account, and that device gets their policy group ' +
      '(as a PC does from its domain logon). The block page offers the link on devices with nobody signed in.</p>' +
      '<div class="ex-form"><label class="check"><input type="checkbox" id="si-on"' + (x.enabled ? ' checked' : '') + (x.directory ? '' : ' disabled') + '> Offer the sign-in page</label>' +
      '<label>Signed in for<select id="si-hours">' + hours + '</select></label></div>' +
      (x.directory ? '' : '<p class="form-warn">' + icon('alert') + '<span>Set up the directory above first: passwords are checked there.</span></p>') +
      '<p>' + ((x.captive || []).length ? 'Devices open it by themselves on: <b>' + esc(x.captive.join(', ')) + '</b>' :
        'No group asks devices to open it by themselves yet.') + ' <span class="muted">(Policy, a group\'s <a href="#/policy">Ask devices to sign in</a>: ' +
        'for guest and Wi-Fi networks.)</span></p>' +
      '<p class="muted small">The password is checked by the directory and never kept. Only that device (its address and, when known, its network card), until the time runs out, ' +
      'Sign out, or someone signs in to the domain there. Five wrong tries for an account, or ten from a device, wait 15 minutes (well under the domain\'s lockout).</p>' +
      '<h3 class="sub-head">Signed in now (' + esc(num(x.count)) + ')</h3>' + list + '<p class="form-error" id="si-err" hidden></p></div>', null, 'signin_page') + '</div>';
    const err = function (m) { const e = document.getElementById('si-err'); e.textContent = m || ''; e.hidden = !m; };
    const save = async function () {
      try { await api('/api/signin/settings', { method: 'PUT', body: { enabled: document.getElementById('si-on').checked, hours: Number(document.getElementById('si-hours').value) } }); drawSignin(el); }
      catch (e) { err(e.message); }
    };
    document.getElementById('si-on').addEventListener('change', save);
    document.getElementById('si-hours').addEventListener('change', save);
    el.querySelectorAll('[data-si-out]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await api('/api/signin/settings/out', { method: 'POST', body: { ip: b.dataset.siOut } }); drawSignin(el); } catch (e) { err(e.message); }
      });
    });
  }
  // Sites: this box's site (from Active Directory's Sites and Subnets) and what only passes through
  // ---- updates: what is installed, a newer tested version, Update now, earlier versions (pattern from Cairnstone NAS) ----
  let updTimer = null;
  // the night window as a little 24-hour strip, with the moon over the hours updates may install
  function updNight(u) {
    const n = u.night || [1, 5], on = !!u.auto;
    const cells = [];
    for (let h = 0; h < 24; h++) {
      const inn = h >= n[0] && h < n[1];
      cells.push('<span class="un-h' + (inn ? ' in' : '') + '" title="' + h + ':00"></span>');
    }
    const pad = function (h) { return (h < 10 ? '0' : '') + h + ':00'; };
    return '<div class="upd-night' + (on ? ' on' : '') + '"><div class="un-head">' + icon('moon') + '<span>' +
      (on ? 'Installs between <b>' + pad(n[0]) + '</b> and <b>' + pad(n[1]) + '</b>, box time' :
        'When on, installs between ' + pad(n[0]) + ' and ' + pad(n[1]) + ', box time') + '</span></div>' +
      '<div class="un-bar">' + cells.join('') + '</div><div class="un-ticks"><span>00</span><span>06</span><span>12</span>' +
      '<span>18</span><span>24</span></div><p class="hint">Only versions whose checks passed. Each one is tried once; if it ' +
      'does not start, the box goes back and an administrator decides.</p></div>';
  }
  const UPD_RUNNING = '<p><span class="badge b-info">Updating…</span> The box is installing the new version: the log below ' +
    'follows it. Filtering pauses for a few seconds while the services restart, and this page reloads by itself when the ' +
    'new version answers.</p>';
  // VPN users: who had which VPN tunnel address, from the firewall's SSL-VPN tunnel-up / tunnel-down syslog (vpnusers.py)
  async function drawVpn(body) {
    let v;
    try { v = await api('/api/vpnusers'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const on = v.senders.length > 0;
    const state = !on ? '<span class="badge b-plain">Off</span> <span class="muted">List the firewall’s address to start listening.</span>'
      : v.listen ? '<span class="badge b-ok">Listening</span> on <b class="mono">' + esc(v.listen[0]) + '</b> UDP port <b class="mono">' + esc(v.listen[1]) + '</b>'
      : '<span class="badge b-bad">Not listening</span> <span class="muted">' + esc(v.error || '') + '</span>';
    const last = v.last ? 'Last tunnel event ' + esc(ago(v.last).toLowerCase()) + ' (' + esc(num(v.events)) + ' since the web interface started).' :
      on ? 'No tunnel events yet.' : '';
    const unknown = (v.unknown || []).length ? '<p class="hint">Packets from addresses not listed above were dropped: ' +
      v.unknown.map(function (u) { return '<span class="mono">' + esc(u.ip) + '</span> (' + esc(num(u.count)) + ', ' + esc(ago(u.last).toLowerCase()) + ')'; }).join(', ') +
      '. If one of them is the firewall, add it.</p>' : '';
    const sugg = v.suggest && admin ? '<div class="via-sug"><span class="muted small">Tunnel addresses seen:</span> <button type="button" class="btn ghost small-btn" id="vpn-sug">' +
      icon('plus') + esc(v.suggest) + '</button></div>' : '';
    const rows = (v.sessions || []).map(function (s) {
      return '<tr><td>' + esc(s.user) + '</td><td class="mono">' + esc(s.ip) + '</td><td class="nowrap">' + esc(timeShort(s.from)) + '</td><td class="nowrap">' +
        (s.open ? '<span class="badge b-ok">Connected</span>' : s.to ? esc(timeShort(s.to)) : '<span class="muted">-</span>') + '</td></tr>';
    }).join('');
    body.innerHTML = '<form id="st-vpn"><div class="grid two">' +
      card('blue', 'lock', 'Firewall syslog', '<div class="card-body form-grid"><div>' + state + '</div>' + (last ? '<p class="hint">' + last + '</p>' : '') +
        '<label>Firewall addresses that send it, one per line<textarea name="senders" rows="2" class="mono" spellcheck="false" placeholder="192.0.2.1"' + lock + '>' +
        esc(v.senders.join('\n')) + '</textarea><span class="hint">Only packets from these addresses are kept. The box listens on its management ' +
        'address only (' + esc(v.address || 'not known yet') + '), never on the bridge.</span></label>' + unknown +
        '<label>UDP port<input name="port" type="number" min="1024" max="65535" class="mono" value="' + esc(v.port) + '"' + lock + '></label>' +
        '<p class="hint">On the firewall, send its SSL-VPN tunnel-up and tunnel-down events (FortiGate: a second syslog server, log IDs ' +
        '0101039947 and 0101039948) to this address and port. The box only listens: it never connects to the firewall or changes it.</p></div>', null, 'vpn_users') +
      card('teal', 'users', 'VPN address pools', '<div class="card-body form-grid">' +
        '<label>Ranges, one per line<textarea name="pools" rows="3" class="mono" spellcheck="false" placeholder="192.0.2.100-192.0.2.200&#10;198.51.100.0/24"' + lock + '>' +
        esc(v.pools.join('\n')) + '</textarea><span class="hint">The addresses the firewall gives VPN users. Devices there are named by the person who had ' +
        'the tunnel at the time ("VPN: pat"), or "VPN user" when nobody is known, never after the firewall. Activity, reports and alerts follow the person, ' +
        'so a reused address is not mixed up with someone else.</span></label>' + sugg + '</div>', null, null) +
      '</div>' + saveRow('vpn-save') + '</form>' +
      card('purple', 'clock', 'VPN tunnels, last 7 days', rows ? '<div class="table-wrap"><table><thead><tr><th>User</th><th>Tunnel address</th><th>From</th><th>To</th>' +
        '</tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="card-body"><p class="muted">None yet.</p></div>', null, null);
    const f = document.getElementById('st-vpn');
    const sb = document.getElementById('vpn-sug');
    if (sb) sb.addEventListener('click', function () {
      const have = f.pools.value.split(/[\s,]+/).filter(Boolean);
      f.pools.value = have.concat([v.suggest]).join('\n'); sb.remove();
    });
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('vpn-save-msg');
      const lines = function (x) { return x.split(/[\s,]+/).filter(Boolean); };
      try {
        await api('/api/vpnusers', { method: 'PUT', body: { senders: lines(f.senders.value), pools: lines(f.pools.value), port: Number(f.port.value) } });
        await drawVpn(body);
        const m = document.getElementById('vpn-save-msg'); m.className = 'save-msg ok'; m.textContent = 'Saved.';
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  // the PC behind a domain controller's lookup, from an Elk node's DNS question log (elkdns.py)
  async function drawElk(body) {
    let v;
    try { v = await api('/api/elkdns'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const st = v.status || {};
    const state = !v.enabled ? '<span class="badge b-plain">Off</span>' : st.error ? '<span class="badge b-bad">Not working</span> <span class="muted">' + esc(st.error) + '</span>' :
      st.ok_at ? '<span class="badge b-ok">On</span> <span class="muted">last answer ' + esc(ago(st.ok_at).toLowerCase()) + '</span>' : '<span class="badge b-ok">On</span> <span class="muted">no questions asked yet</span>';
    const relRows = (v.relays || []).map(function (r) { return r.ip + (r.label ? ' ' + r.label : ''); }).join('\n');
    body.innerHTML = '<form id="st-elk"><div class="grid two">' +
      card('blue', 'server', 'Elk DNS log', '<div class="card-body form-grid"><div>' + state + '</div>' +
        '<label class="check-row"><input type="checkbox" name="enabled"' + (v.enabled ? ' checked' : '') + '> Name the PC behind a domain controller\'s lookup from the DNS log</label>' +
        '<label>Elasticsearch address<input name="url" class="mono" placeholder="https://elk.example.com:9200" value="' + esc(v.url) + '" spellcheck="false"></label>' +
        '<label>API key (the encoded value)<input name="key" type="password" class="mono" autocomplete="off" spellcheck="false" placeholder="' +
          (v.key_set ? 'Saved: leave empty to keep it' : 'Paste the key') + '"><span class="hint">A key that can only read the DNS log index. It is never shown again.</span></label>' +
        '<label>Index or pattern<input name="index" class="mono" value="' + esc(v.index) + '" spellcheck="false"></label>' +
        '<label>The node\'s CA certificate (PEM), if it uses its own<textarea name="ca" rows="4" class="mono" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----">' +
          esc(v.ca) + '</textarea><span class="hint">The connection is always verified. With this, the box also trusts that CA, for this connection only.</span></label></div>', null, 'elkdns') +
      card('teal', 'network', 'DNS relays that are not PCs', '<div class="card-body form-grid">' +
        '<label>One per line: address, then a name<textarea name="relays" rows="3" class="mono" spellcheck="false" placeholder="192.0.2.20 Warehouse relay">' +
          esc(relRows) + '</textarea><span class="hint">Something that asks the domain controller for other devices (a small office router, a NAS). ' +
          'When the log says it asked, the alert shows this name and address, not a PC.</span></label>' +
        '<div class="btn-row"><input id="elk-tname" class="mono" placeholder="fonts.gstatic.com" aria-label="A name to look up">' +
        '<button type="button" class="btn ghost" id="elk-test">' + icon('play') + 'Test</button></div><div id="elk-out"></div>' +
        '<p class="hint">Test asks the node how many DNS questions it has from the last 5 minutes and, with a name, which addresses asked for it.</p></div>', null, null) +
      '</div>' + saveRow('elk-save') + '</form>';
    const f = document.getElementById('st-elk');
    document.getElementById('elk-test').addEventListener('click', async function () {
      const out = document.getElementById('elk-out');
      out.innerHTML = '<p class="muted">Asking…</p>';
      let r;
      try { r = await api('/api/elkdns/test', { method: 'POST', body: { name: document.getElementById('elk-tname').value.trim() } }); }
      catch (e) { out.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
      if (!r.ok) { out.innerHTML = '<p class="form-error">' + esc(r.error) + '</p>'; return; }
      out.innerHTML = '<p class="form-ok">' + icon('check') + esc(num(r.questions)) + ' questions in the last 5 minutes' + (r.dcs.length ? ', from ' +
        esc(r.dcs.map(function (d) { return d.ip + ' (' + num(d.count) + ')'; }).join(', ')) : '') + '.</p>' + (r.name ? '<p>' + esc(r.name.name) + ': ' +
        (r.name.ips.length ? esc(r.name.ips.slice(0, 8).map(function (x) { return x[0] + ' (' + x[1] + ')'; }).join(', ')) + (r.name.total > 8 ? ' and ' + esc(r.name.total - 8) + ' more' : '')
          : '<span class="muted">nobody asked for it in the last few minutes</span>') + '</p>' : '');
    });
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('elk-save-msg');
      const relays = f.relays.value.split('\n').map(function (l) { return l.trim(); }).filter(Boolean).map(function (l) {
        const i = l.search(/\s/); return i < 0 ? { ip: l, label: '' } : { ip: l.slice(0, i), label: l.slice(i).trim() };
      });
      try {
        await api('/api/elkdns', { method: 'PUT', body: { enabled: f.enabled.checked, url: f.url.value.trim(), key: f.key.value.trim() || null,
          index: f.index.value.trim(), ca: f.ca.value, relays: relays } });
        await drawElk(body);
        const m = document.getElementById('elk-save-msg'); m.className = 'save-msg ok'; m.textContent = 'Saved.';
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  async function drawUpdates(body) {
    clearTimeout(updTimer);
    let u, bk;
    try { u = await api('/api/update?fresh=1'); bk = await api('/api/backup'); } catch (e) {
      body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return;
    }
    updatePill(u);
    const b = u.build || {};
    const short = function (c) { return c ? '<span class="mono small">' + esc(c.slice(0, 7)) + '</span>' : ''; };
    const installed = b.installed ? esc(when(Date.parse(b.installed) / 1000)) + (b.branch ? ' <span class="muted small">(' +
      esc(b.branch) + ')</span>' : '') + ' ' + short(b.commit) : '<span class="muted">Unknown</span>';
    const L = u.latest || {};
    let status;
    if (u.running) {
      status = UPD_RUNNING;
    } else if (u.state === 'available') {
      const notes = (L.notes || []).map(function (n) { return '<li>' + esc(n.text) + '</li>'; }).join('');
      status = '<p><span class="badge b-info">Update ready</span> A new version' + (L.t ? ' from ' + esc(when(L.t)) : '') + ' ' +
        short(L.commit) + (L.count ? ', ' + esc(num(L.count)) + (L.count === 1 ? ' change' : ' changes') : '') + '.</p>' +
        (notes ? '<details' + ((L.notes || []).length <= 8 ? ' open' : '') + '><summary>What\'s new</summary><ul class="upd-notes">' +
          notes + '</ul></details>' : '') +
        (admin ? '<div class="btn-row"><button type="button" class="btn" id="upd-run" data-commit="' + esc(L.commit) + '">' +
          icon('download') + 'Update now</button></div>' : '');
    } else if (u.state === 'testing') {
      status = '<p><span class="badge b-plain">Being tested</span> A newer version is going through its checks. It is offered ' +
        'here once they pass (usually within half an hour).</p>';
    } else if (u.state === 'up_to_date') {
      status = '<p><span class="badge b-ok">Up to date</span> This is the newest tested version.</p>';
    } else {
      status = '<p class="muted">Not checked yet.</p>';
    }
    const last = u.last ? '<p class="' + (u.last.ok ? 'form-ok' : 'form-error') + '">' + esc(u.last.text) + ' ' +
      '<span class="muted small">' + esc(when(u.last.t)) + '</span></p>' : '';
    const log = u.log ? '<details' + (u.running || (u.last && !u.last.ok) ? ' open' : '') + '><summary>Log of the last update</summary>' +
      '<pre class="mono code upd-log" id="upd-log">' + esc(u.log) + '</pre></details>' : '';
    const versions = bk.versions.length ? '<div class="table-wrap"><table><thead><tr><th>Version installed</th><th>Replaced</th><th></th>' +
      '</tr></thead><tbody>' + bk.versions.map(function (v) {
        const vb = v.build || {};
        return '<tr><td>' + (vb.installed ? esc(when(Date.parse(vb.installed) / 1000)) + (vb.branch ? ' <span class="muted small">(' +
          esc(vb.branch) + ')</span>' : '') + ' ' + short(vb.commit) : '<span class="muted">Unknown</span>') + '</td><td>' +
          esc(when(v.created)) + '</td><td class="actions">' + (admin ? '<button type="button" class="btn ghost small-btn" ' +
          'data-rollback="' + esc(v.id) + '">' + icon('undo') + 'Go back to this</button>' : '') + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="muted pad">None yet. Each update keeps the version it replaces (the last three).</p>';
    body.innerHTML = '<div class="stack">' +
      card('amber', 'download', 'Updates', '<div class="card-body"><dl class="kv"><dt>Installed</dt><dd>' + installed + '</dd>' +
        '<dt>Last checked</dt><dd>' + (u.checked ? esc(ago(u.checked)) : '<span class="muted">Never</span>') +
        (admin && !u.running ? ' <button type="button" class="link-btn" id="upd-check">Check now</button>' : '') + '</dd></dl>' +
        '<div id="upd-status">' + status + '</div>' + (u.error ? '<p class="form-error">' + esc(u.error) + '</p>' : '') + last + log +
        '<p class="form-error" id="upd-err" hidden></p>' +
        (admin ? '<label class="id-switch"><span>Check for updates every 6 hours and tell me</span><input type="checkbox" ' +
          'class="switch" id="upd-check-on"' + (u.check ? ' checked' : '') + (u.auto ? ' disabled' : '') + '></label><p class="hint">Told ' +
          'in the top bar, and by email or webhook when those are set up on the <a href="#/alerts">Alerts</a> page.</p>' +
          '<label class="id-switch"><span>Install updates automatically</span><input type="checkbox" class="switch" id="upd-auto"' +
          (u.auto ? ' checked' : '') + '></label>' + updNight(u) : '') +
        '<p class="hint">Before it changes anything, an update keeps the installed version. If the new version does not start, ' +
        'the box goes back to it by itself' + (u.auto ? ', and waits for you before trying that version again.</p>' :
          '. With automatic updates off, nothing is installed until you press Update now.</p>') +
        '<details><summary>From the command line instead</summary><p class="hint">On the box, as root:</p>' +
        '<pre class="mono code">wget -qO- https://raw.githubusercontent.com/RusTus/cairnstone-webfilter/main/get.sh | sudo bash</pre></details></div>',
        null, 'updates') +
      card('purple', 'undo', 'Earlier versions', versions + '<p class="form-error pad" id="upd-v-err" hidden></p>', null, 'rollback') + '</div>';
    const err = function (id, m) { const e = document.getElementById(id); if (e) { e.textContent = m || ''; e.hidden = !m; } };
    const on = function (id, ev, fn) { const el = document.getElementById(id); if (el) el.addEventListener(ev, fn); };
    on('upd-check', 'click', async function (ev) {
      ev.target.disabled = true; ev.target.textContent = 'Checking…';
      try { await api('/api/update/check', { method: 'POST' }); } catch (e) { err('upd-err', e.message); return; }
      drawUpdates(body);
    });
    on('upd-check-on', 'change', async function (ev) {
      try { await api('/api/update/settings', { method: 'PUT', body: { check: ev.target.checked } }); }
      catch (e) { err('upd-err', e.message); ev.target.checked = !ev.target.checked; }
    });
    on('upd-auto', 'change', async function (ev) {
      if (ev.target.checked && !confirm('Install tested updates by themselves at night? Filtering pauses for a few seconds while ' +
        'the services restart. If a new version does not start, the box goes back by itself.')) { ev.target.checked = false; return; }
      try { await api('/api/update/settings', { method: 'PUT', body: { check: true, auto: ev.target.checked } }); }
      catch (e) { err('upd-err', e.message); ev.target.checked = !ev.target.checked; return; }
      drawUpdates(body);
    });
    on('upd-run', 'click', async function (ev) {
      if (!confirm('Install the new version now? Filtering pauses for a few seconds while the services restart (traffic passes ' +
        'unfiltered meanwhile), and this page reconnects by itself. If it does not start, the box goes back by itself.')) return;
      // the button itself, not the icon inside it that may have been clicked (its commit is on the button)
      const btn = ev.currentTarget || document.getElementById('upd-run');
      btn.disabled = true;
      try { await api('/api/update/run', { method: 'POST', body: { commit: btn.dataset.commit } }); }
      catch (e) { btn.disabled = false; err('upd-err', e.message); return; }
      showRunning(body, '');
      follow(body);
    });
    document.querySelectorAll('[data-rollback]').forEach(function (bt) {
      bt.addEventListener('click', async function () {
        if (!confirm('Go back to this version? Its settings come back too, and the services restart (filtering pauses for a few ' +
          'seconds and the web interface reloads).')) return;
        err('upd-v-err', '');
        try {
          await api('/api/backup/rollback', { method: 'POST', body: { id: bt.dataset.rollback } });
          bt.closest('td').innerHTML = '<span class="badge b-info">Going back…</span>';
          setTimeout(function () { location.reload(); }, 12000);
        } catch (e) { err('upd-v-err', e.message); }
      });
    });
    if (u.running) { showRunning(body, u.log || ''); follow(body); }
  }
  // the update is running: say so in place and show its log (no full redraw: the box is busy and a request can hang)
  function showRunning(body, log) {
    const st = document.getElementById('upd-status');
    if (st && !st.dataset.running) { st.innerHTML = UPD_RUNNING; st.dataset.running = '1'; }
    const ck = document.getElementById('upd-check');
    if (ck) ck.remove();
    let pre = document.getElementById('upd-log');
    if (!pre && st) {
      st.insertAdjacentHTML('afterend', '<details open><summary>Log of this update</summary><pre class="mono code upd-log" id="upd-log">' +
        '</pre></details>');
      pre = document.getElementById('upd-log');
    }
    if (pre) {
      pre.closest('details').open = true;
      if (log) pre.textContent = log;
      pre.scrollTop = pre.scrollHeight;
    }
  }
  // while the update runs: show its log; the web interface restarts near the end, so keep asking until it answers again
  function follow(body) {
    let gone = 0;
    async function tick() {
      if (!document.body.contains(body)) return;
      let u;
      // a request caught by the restart can hang for good: give up on it after 8 seconds and ask again
      const ac = new AbortController(), cut = setTimeout(function () { ac.abort(); }, 8000);
      try { u = await fetch('/api/update', { credentials: 'same-origin', headers: { 'X-WSA': '1' }, signal: ac.signal }).then(function (r) {
        if (!r.ok) throw new Error(r.status); return r.json(); }); } catch (e) {
        // the services are restarting: say so with a timer, then load the page again (the sign-in page, if the session went)
        gone = gone || Date.now();
        const secs = Math.round((Date.now() - gone) / 1000);
        const st = document.getElementById('upd-status');
        if (st) st.innerHTML = '<p><span class="badge b-info">Restarting…</span> The services are restarting with the new version (' +
          secs + ' s). This page loads again by itself when the box answers; you may need to sign in again.</p>';
        if (secs > 180) { location.reload(); return; }
        updTimer = setTimeout(tick, 2000); return;
      }
      finally { clearTimeout(cut); }
      if (u.running) {
        showRunning(body, u.log || '');
        updTimer = setTimeout(tick, 2000);
      } else if (gone) location.reload();  // a new version is running: load its page
      else drawUpdates(body);
    }
    updTimer = setTimeout(tick, 1500);
  }
  async function drawSites(body) {
    let S;
    try { S = await api('/api/sites'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const ad = (S.ad && S.ad.sites) || {};
    const names = Object.keys(ad).sort();
    const siteRows = names.map(function (n) {
      const mine = n === S.site;
      return '<tr><td><b>' + esc(n) + '</b></td><td class="mono small">' + esc((ad[n] || []).join(', ') || '-') + '</td><td>' +
        (!S.site ? '<span class="muted">-</span>' : mine ? '<span class="badge b-ok">This box</span>' :
          '<span class="badge b-plain">Passes through</span>') + '</td></tr>';
    }).join('');
    const siteCard = names.length
      ? '<label>This box is at<select name="site"' + lock + '><option value="">Not chosen (everything is this site\'s)</option>' +
        names.map(function (n) { return '<option' + (n === S.site ? ' selected' : '') + '>' + esc(n) + '</option>'; }).join('') +
        '</select></label><div class="table-wrap"><table><thead><tr><th>Site</th><th>Subnets</th><th></th></tr></thead><tbody>' +
        siteRows + '</tbody></table></div><p class="hint">From Active Directory\'s Sites and Subnets, sent by ' + esc(S.ad.dc || '') +
        ' ' + esc(ago(S.ad.t).toLowerCase()) + '. A new subnet in AD is picked up within the hour.</p>'
      : '<p class="muted">No sites yet. The domain controller script sends them (download it again from <a href="#/users">Logged-on users</a> ' +
        'and run <span class="mono">-Install</span> on each domain controller).</p><input type="hidden" name="site" value="">';
    const tRow = function (x) {
      return '<tr><td><input name="net" class="mono" placeholder="192.0.2.0/24 or 192.0.2.7" value="' + esc(x.net || '') + '"' + lock +
        '></td><td><input name="note" placeholder="Hangar, Backups..." maxlength="64" value="' + esc(x.note || '') + '"' + lock +
        '></td><td class="num">' + (admin ? '<button type="button" class="icon-btn small" data-del title="Remove">' + icon('x') + '</button>' : '') + '</td></tr>';
    };
    const list = S.through.length ? S.through : [{}];
    body.innerHTML = '<form id="st-sites"><div class="grid two">' +
      card('blue', 'server', 'This box\'s site', '<div class="card-body form-grid">' +
        '<p class="muted">With a box at each site, every other site\'s traffic passes through here unfiltered: never blocked or ' +
        'changed, and left out of reports, alerts and Users. Its lookups are still listed in Activity, under ' +
        '<i>Show traffic passing through</i>.</p>' + siteCard + '</div>', null, 'thissite') +
      card('amber', 'lock', 'Don\'t filter these', '<div class="card-body form-grid">' +
        '<p class="muted">Addresses or subnets that pass through the same way: a remote office without its own box, a ' +
        'backup link, a server. The note is shown in Activity.</p><div class="table-wrap"><table class="st-through"><thead><tr>' +
        '<th>Address or subnet</th><th>Note</th><th></th></tr></thead><tbody id="st-through">' + list.map(tRow).join('') +
        '</tbody></table></div>' + (admin ? '<div class="btn-row"><button type="button" class="btn ghost" id="st-through-add">' +
        icon('plus') + 'Add</button></div>' : '') + '</div>', null, 'through') +
      '</div>' + saveRow('st-sites-save') + '</form>';
    const tb = document.getElementById('st-through');
    const wire = function () {
      tb.querySelectorAll('[data-del]').forEach(function (b) { b.onclick = function () { b.closest('tr').remove(); }; });
    };
    wire();
    const add = document.getElementById('st-through-add');
    if (add) add.addEventListener('click', function () { tb.insertAdjacentHTML('beforeend', tRow({})); wire(); });
    document.getElementById('st-sites').addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-sites-save-msg');
      const through = Array.prototype.map.call(tb.querySelectorAll('tr'), function (tr) {
        return { net: tr.querySelector('[name=net]').value.trim(), note: tr.querySelector('[name=note]').value.trim() };
      }).filter(function (x) { return x.net; });
      try {
        await api('/api/sites', { method: 'PUT', body: { site: this.site.value, through: through } });
        await drawSites(body);  // (the site column follows the choice)
        const m2 = document.getElementById('st-sites-save-msg');
        m2.className = 'save-msg ok'; m2.textContent = 'Saved. The filter picks it up within a few seconds.';
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }

  async function drawLansweeper(body) {
    let c;
    try { c = await api('/api/lansweeper'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const siteOpt = c.site_id ? '<option value="' + esc(c.site_id) + '" selected>' + esc(c.site_name || c.site_id) + '</option>' : '';
    body.innerHTML = '<div class="grid two">' +
      card('blue', 'link', 'Lansweeper Cloud', '<form class="card-body form-grid" id="ls-form">' +
        '<p class="muted">Look devices and people up in your Lansweeper inventory: the device page shows what Lansweeper knows ' +
        'about it (model, serial, OS, last user, warranty…) with a link to open it in Lansweeper, and the Users page shows the ' +
        'computers each person last logged on to.</p>' +
        '<label>Personal access token<input type="password" name="token" autocomplete="off" placeholder="' +
        (c.has_token ? 'Saved (paste a new one to change)' : 'Paste the token from Lansweeper Cloud') + '"' + lock + '></label>' +
        '<div class="btn-row"><button type="button" class="btn ghost" id="ls-sites"' + lock + '>' + icon('search') + 'Find my sites</button></div>' +
        '<label>Site<select name="site"' + lock + '>' + (siteOpt || '<option value="">Find your sites first</option>') + '</select></label>' +
        '<label class="check-row"><input type="checkbox" name="enabled"' + (c.enabled ? ' checked' : '') + lock + '> Look devices and people up in Lansweeper</label>' +
        '<p class="form-error" id="ls-err" hidden></p><p class="save-msg" id="ls-msg"></p>' +
        (admin ? '<div class="btn-row"><button class="btn" type="submit">' + icon('check') + 'Save</button>' +
          '<button type="button" class="btn ghost" id="ls-test"' + (c.has_token && c.site_id ? '' : ' disabled') + '>' + icon('refresh') +
          'Test connection</button>' + (c.has_token ? '<button type="button" class="btn ghost" id="ls-forget">' + icon('x') +
          'Disconnect</button>' : '') + '</div>' : '') +
        '<div id="ls-result"></div>' +
        (c.left_out.length ? '<p class="hint">Lansweeper did not know these fields, so they are left out: ' + esc(c.left_out.join(', ')) + '.</p>' : '') +
        '</form>', c.enabled ? '<span class="badge b-ok">On</span>' : '<span class="badge b-plain">Off</span>', 'lansweeper') +
      card('teal', 'info', 'Making the token', '<div class="card-body"><ol class="steps-list">' +
        '<li>In Lansweeper Cloud, open your site (not Account settings), then the <b>gear</b> at the top right (Site settings).</li>' +
        '<li><b>API client management</b>, <b>Create API client</b>, <b>Personal Access Token (PAT)</b>. If the tab is locked (crown), your plan has no API access.</li>' +
        '<li>Give it a name (for example "Web filter"), an expiry date, and tick the site with your devices. <b>Create</b>.</li>' +
        '<li>Copy the token (Lansweeper shows it only once), paste it here, then <b>Find my sites</b>.</li></ol>' +
        '<p class="hint">Needs a Lansweeper Pro or Enterprise plan. Read only: the filter never changes anything in Lansweeper. ' +
        'The token is kept on this box and never shown again. The box reaches ' + esc(c.api_host) + ' over HTTPS.</p></div>') + '</div>';
    if (!admin) return;
    const f = body.querySelector('#ls-form'), err = body.querySelector('#ls-err'), msg = body.querySelector('#ls-msg');
    const fail = function (e) { err.textContent = e.message; err.hidden = false; msg.textContent = ''; };
    body.querySelector('#ls-sites').addEventListener('click', async function (ev) {
      const b = ev.currentTarget; b.disabled = true; err.hidden = true;
      try {
        const r = await api('/api/lansweeper/sites', { method: 'POST', body: { token: f.token.value.trim() } });
        if (!r.sites.length) throw new Error('The token gives access to no site: tick one when making it.');
        f.site.innerHTML = r.sites.map(function (x) {
          return '<option value="' + esc(x.id) + '"' + (x.id === c.site_id || r.sites.length === 1 ? ' selected' : '') + '>' + esc(x.name) + '</option>';
        }).join('');
        msg.textContent = r.sites.length === 1 ? 'Found your site.' : 'Found ' + r.sites.length + ' sites: choose one.';
        msg.className = 'save-msg ok';
        f.enabled.checked = true;
      } catch (e) { fail(e); }
      b.disabled = false;
    });
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault(); err.hidden = true;
      const o = f.site.selectedOptions[0];
      try {
        await api('/api/lansweeper', { method: 'PUT', body: { enabled: f.enabled.checked, token: f.token.value.trim(),
          site_id: f.site.value, site_name: o ? o.textContent : '' } });
        await drawLansweeper(body);
        const m = body.querySelector('#ls-msg'); m.textContent = 'Saved.'; m.className = 'save-msg ok';
      } catch (e) { fail(e); }
    });
    const fg = body.querySelector('#ls-forget');
    if (fg) fg.addEventListener('click', async function () {
      if (!confirm('Disconnect Lansweeper? The token and site are wiped from this box. The token still works in ' +
        'Lansweeper until you delete its API client there (open your site, the gear at the top right, API client management).')) return;
      try {
        await api('/api/lansweeper', { method: 'DELETE' });
        await drawLansweeper(body);
        const m = body.querySelector('#ls-msg'); m.textContent = 'Disconnected: the token is wiped from this box.'; m.className = 'save-msg ok';
      } catch (e) { fail(e); }
    });
    const t = body.querySelector('#ls-test');
    if (t) t.addEventListener('click', async function () {
      t.disabled = true; err.hidden = true;
      const out = body.querySelector('#ls-result');
      out.innerHTML = '<p class="muted">Asking Lansweeper…</p>';
      try {
        const r = await api('/api/lansweeper/test', { method: 'POST' });
        const a = r.sample[0];
        out.innerHTML = '<p class="notice">' + icon('check') + '<span>Connected to <b>' + esc(r.site) + '</b>: ' + esc(num(r.assets)) +
          ' assets.' + (a ? ' For example <b>' + esc(a.name || a.key) + '</b>' + (a.ip ? ' (' + esc(a.ip) + ')' : '') + '.' : '') +
          (a && !a.url ? ' Lansweeper gave no link for it, so Open in Lansweeper will not show.' : '') + '</span></p>' +
          (r.left_out.length ? '<p class="hint">Left out (Lansweeper does not know them): ' + esc(r.left_out.join(', ')) + '.</p>' : '') +
          ((r.notes || []).length ? '<p class="form-error">' + r.notes.map(esc).join('<br>') + '</p>' : '') +
          (!r.assets && !(r.notes || []).length ? '<p class="hint">Lansweeper says this site has no assets the token can see. ' +
            'In Lansweeper Cloud, check that Assets shows devices on this site (a newly linked installation can take a while to send them), ' +
            'and that the token\u2019s account may see assets on it.</p>' : '');
      } catch (e) { out.innerHTML = ''; fail(e); }
      t.disabled = false;
    });
  }

  async function drawLang(body) {
    let L;
    try { L = await api('/api/settings/language'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const opts = function (list, cur) {
      return list.map(function (x) { return '<option value="' + esc(x.code) + '"' + (x.code === cur ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('');
    };
    const auto = L.people === 'auto';
    body.innerHTML = '<form id="st-lang"><div class="grid two">' +
      card('red', 'shieldx', 'What people on the network see', '<div class="card-body form-grid">' +
        '<p class="muted">The block page, the warning page (a category set to Warn) and the access request form.</p>' +
        '<label class="radio-row"><input type="radio" name="mode" value="auto"' + (auto ? ' checked' : '') + lock + '> Each visitor\u2019s own: their browser\u2019s language <span class="badge b-ok">Recommended</span></label>' +
        '<label class="st-indent">When their language is not in the list<select name="fallback"' + lock + '>' + opts(L.languages, L.fallback) + '</select></label>' +
        '<label class="radio-row"><input type="radio" name="mode" value="one"' + (auto ? '' : ' checked') + lock + '> One language for everyone</label>' +
        '<label class="st-indent">Language<select name="people"' + lock + '>' + opts(L.languages, auto ? L.fallback : L.people) + '</select></label>' +
        '<span class="hint">Your own texts from <a href="#/branding">Branding</a> are shown as they are, in every language.</span></div>', null, 'language_people') +
      card('blue', 'clock', 'Dates and times', '<div class="card-body form-grid">' +
        '<label>Format<select name="region"' + lock + '>' + opts(L.regions, L.region) + '</select></label>' +
        '<label>Clock<select name="clock"' + lock + '><option value=""' + (L.clock ? '' : ' selected') + '>As the format says</option>' +
        '<option value="12"' + (L.clock === '12' ? ' selected' : '') + '>12-hour (2:05 PM)</option><option value="24"' +
        (L.clock === '24' ? ' selected' : '') + '>24-hour (14:05)</option></select></label>' +
        '<div class="st-sample"><span class="muted">Looks like</span><b id="st-lang-sample"></b></div>' +
        '<span class="hint">For this web interface, the wall screen, the block page and the emails. The web interface itself stays in English.</span></div>',
        null, 'language_formats') +
      '</div>' + saveRow('st-lang-save') + '</form>' +
      '<div class="grid one">' + card('purple', 'search', 'Preview', '<div class="card-body bd-preview st-lang-prev">' +
        '<div class="st-prev-bar"><select id="st-prev-lang">' + opts(L.languages, auto ? L.fallback : L.people) + '</select>' +
        '<div class="seg text" id="st-prev-kind"><button type="button" data-k="block" class="on">Block page</button><button type="button" data-k="warn">Warning page</button></div></div>' +
        '<iframe id="st-lang-frame" title="Preview" sandbox referrerpolicy="no-referrer"></iframe>' +
        '<p class="hint">With your saved branding (sample site and device). The time on it uses the saved format.</p></div>', null, null) + '</div>';
    const f = document.getElementById('st-lang');
    const sample = function () {
      const d = new Date(2026, 11, 3, 14, 5);
      const o = { year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit' };
      if (f.clock.value) o.hour12 = f.clock.value === '12';
      document.getElementById('st-lang-sample').textContent = d.toLocaleString(f.region.value || undefined, o) +
        ' · ' + d.toLocaleDateString(f.region.value || undefined, { weekday: 'short', day: 'numeric', month: 'short' });
    };
    const sync2 = function () {
      const a = f.mode.value === 'auto';
      f.people.disabled = !admin || a; f.fallback.disabled = !admin || !a;
    };
    f.querySelectorAll('[name=mode]').forEach(function (r) { r.addEventListener('change', sync2); });
    f.region.addEventListener('change', sample); f.clock.addEventListener('change', sample);
    sync2(); sample();
    let kind = 'block';
    const frame = function () {
      document.getElementById('st-lang-frame').src = '/api/settings/language/preview?lang=' + encodeURIComponent(document.getElementById('st-prev-lang').value) + '&kind=' + kind;
    };
    document.getElementById('st-prev-lang').addEventListener('change', frame);
    document.querySelectorAll('#st-prev-kind button').forEach(function (b) {
      b.addEventListener('click', function () {
        kind = b.dataset.k;
        document.querySelectorAll('#st-prev-kind button').forEach(function (x) { x.classList.toggle('on', x === b); });
        frame();
      });
    });
    f.people.addEventListener('change', function () { document.getElementById('st-prev-lang').value = f.people.value; frame(); });
    frame();
    if (admin) f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-lang-save-msg');
      msg.className = 'save-msg'; msg.textContent = 'Saving…';
      try {
        await api('/api/settings/language', { method: 'PUT', body: { people: f.mode.value === 'auto' ? 'auto' : f.people.value,
          fallback: f.fallback.value, region: f.region.value, clock: f.clock.value } });
        FMT.region = f.region.value; FMT.clock = f.clock.value;
        await drawLang(body);
        const m2 = document.getElementById('st-lang-save-msg'); m2.className = 'save-msg ok'; m2.textContent = 'Saved.';
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  async function drawProxy(body) {
    let P;
    try { P = await api('/api/settings/proxy'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const state = !P.enabled ? '<span class="badge b-plain">Off</span>' : P.running ? '<span class="badge b-ok">Running</span>'
      : '<span class="badge b-warn">Starting (or not answering)</span>';
    const sw = function (name, on, title, text) {
      return '<label class="switch-row"><span><b>' + title + '</b><small class="muted">' + text + '</small></span><input type="checkbox" class="switch" name="' +
        name + '"' + (on ? ' checked' : '') + lock + '></label>';
    };
    const step = function (title, text) { return '<li>' + icon('check') + '<span><b>' + title + '</b> ' + text + '</span></li>'; };
    body.innerHTML = '<form id="st-proxy"><div class="grid three">' +
      card('blue', 'globe', 'Proxy mode', '<div class="card-body form-grid"><p class="st-cur">' + state +
        (P.enabled ? ' <span class="muted">on port ' + esc(P.port) + '</span>' : '') + '</p>' +
        sw('enabled', P.enabled, 'Proxy mode on', 'For browsers set to use a proxy. Bridge filtering carries on as before.') +
        '<label>Port<input name="port" type="number" min="1024" max="65535" class="mono" value="' + esc(P.port) + '"' + lock +
        '><span class="hint">3128 and 8080 are the usual ones.</span></label></div>', null, 'proxy_mode') +
      card('purple', 'lock', 'Who may use it', '<div class="card-body form-grid">' +
        '<label>Networks or addresses, one per line<textarea name="allow" rows="4" class="mono" placeholder="192.168.10.0/24"' + lock + '>' +
        esc(P.allow.join('\n')) + '</textarea><span class="hint">Your own networks only: anyone else gets a refusal. ' +
        'The private ranges are listed to start with.</span></label></div>', null, 'proxy_access') +
      card('teal', 'monitor', 'Browser setup file', '<div class="card-body form-grid">' +
        '<p class="muted st-cur">Address: <span class="mono">' + esc(P.pac_url) + '</span></p>' +
        '<label>Address browsers use for the proxy<input name="address" class="mono" placeholder="This box’s address" value="' +
        esc(P.address) + '"' + lock + '><span class="hint">Leave empty for the address the browser fetched the file from, or ' +
        'give a name such as proxy.example.org.</span></label>' +
        sw('direct_local', P.direct_local, 'Local addresses direct', 'Plain names (intranet), .local and private addresses skip the proxy.') +
        sw('fail_open', P.fail_open, 'Go direct if the proxy is down', 'Browsers keep working unfiltered instead of stopping.') +
        '<label>Sites that skip the proxy, one per line<textarea name="direct" rows="3" class="mono" placeholder="intranet.example.org"' + lock + '>' +
        esc(P.direct.join('\n')) + '</textarea><span class="hint">Each with everything under it.</span></label>' +
        '<div class="btn-row"><button type="button" class="btn ghost" id="st-pac-show">' + icon('search') + 'Show the file</button></div></div>', null, 'proxy_pac') +
      '</div>' + saveRow('st-proxy-save') + '</form>' +
      '<div class="grid one" id="st-pac-wrap" hidden>' + card('teal', 'list', 'Browser setup file (proxy.pac)',
        '<div class="card-body"><pre class="st-pac mono" id="st-pac"></pre></div>', null, null) + '</div>' +
      '<div class="grid two">' +
      card('amber', 'settings', 'Pointing browsers at it', '<div class="card-body"><ul class="st-steps">' +
        step('Group Policy (Windows, Edge, Chrome):', 'set the proxy script (automatic configuration script) to <span class="mono">' + esc(P.pac_url) + '</span>.') +
        step('WPAD (automatic):', 'a DNS name <span class="mono">wpad</span> in your domain pointing to this box; browsers set to ' +
          '"detect settings automatically" fetch <span class="mono">' + esc(P.wpad_url) + '</span>. Or DHCP option 252 with the address above.') +
        step('One computer:', 'proxy <span class="mono">' + esc(P.box) + '</span> port <span class="mono">' + esc(P.port) + '</span> for HTTP and HTTPS, ' +
          'or the setup file address.') +
        '</ul></div>', null, 'proxy_setup') +
      card('red', 'shieldx', 'What people see', '<div class="card-body"><ul class="st-steps">' +
        step('Same policy:', 'groups, categories, allow and block lists, SafeSearch, Warn and Audit work as on the bridge, by the device’s address.') +
        step('HTTPS:', 'checked by site name, in the request and in the encrypted connection’s own handshake. Nothing is decrypted. ' +
          'A blocked HTTPS site shows the browser’s own “proxy refused” page (a browser shows no other page for it).') +
        step('Plain HTTP:', 'a blocked site shows the block page, with Continue for a category set to Warn.') +
        step('Activity:', 'proxy connections appear on the timeline like any other, marked PROXY or HTTP.') +
        '</ul></div>', null, null) + '</div>';
    const f = document.getElementById('st-proxy');
    document.getElementById('st-pac-show').addEventListener('click', async function () {
      const pre = document.getElementById('st-pac'), wrap = document.getElementById('st-pac-wrap');
      if (!wrap.hidden) { wrap.hidden = true; return; }
      try {
        const r = await fetch('/api/settings/proxy/pac', { credentials: 'same-origin' });
        pre.textContent = await r.text();
      } catch (e) { pre.textContent = e.message; }
      wrap.hidden = false;
    });
    if (admin) f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-proxy-save-msg');
      const lines = function (t) { return t.split(/[\s,]+/).filter(Boolean); };
      msg.className = 'save-msg'; msg.textContent = 'Saving…';
      try {
        await api('/api/settings/proxy', { method: 'PUT', body: { enabled: f.enabled.checked, port: Number(f.port.value), allow: lines(f.allow.value),
          address: f.address.value.trim(), direct: lines(f.direct.value), direct_local: f.direct_local.checked, fail_open: f.fail_open.checked } });
        await drawProxy(body);
        const m2 = document.getElementById('st-proxy-save-msg'); m2.className = 'save-msg ok';
        m2.textContent = 'Saved. The filter picks it up within a few seconds.';
        if (f.enabled.checked) setTimeout(function () { if (document.getElementById('st-proxy')) drawProxy(body); }, 6000);
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  async function drawInspect(body) {
    let I;
    try { I = await api('/api/settings/inspection'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const lock = admin ? '' : ' disabled';
    const where = [I.proxy_on ? 'proxy' : '', I.bridge && I.bridge_on ? 'bridge' : ''].filter(Boolean);
    const state = !I.enabled ? '<span class="badge b-plain">Off</span>'
      : !where.length ? '<span class="badge b-warn">On, but neither the proxy nor the bridge is used</span>'
      : '<span class="badge b-ok">On</span> <span class="muted">for ' + esc(I.groups.join(', ')) + ' (' + where.join(' and ') + ')</span>';
    const sw = function (name, on, title, text) {
      return '<label class="switch-row"><span><b>' + title + '</b><small class="muted">' + text + '</small></span><input type="checkbox" class="switch" name="' +
        name + '"' + (on ? ' checked' : '') + lock + '></label>';
    };
    const step = function (title, text) { return '<li>' + icon('check') + '<span><b>' + title + '</b> ' + text + '</span></li>'; };
    function tenantCard() {
      const on = (I.m365_tenants.length && I.m365_context) || I.m365_policy;
      const badge = !on ? '<span class="badge b-plain">Off</span>'
        : I.enabled ? '<span class="badge b-ok">On</span>' : '<span class="badge b-warn">Set, but inspection is off</span>';
      return '<div class="grid one">' + card('blue', 'lock', 'Microsoft 365 tenant restriction', '<div class="card-body form-grid">' +
        '<p class="st-cur">' + badge + ' <span class="muted">Only your organisation’s Microsoft 365 (and any partners you list) can be ' +
        'signed in to from inspected devices: personal and other organisations’ accounts are refused by Microsoft.</span></p>' +
        '<div class="grid two"><label>Tenants people may sign in to, one per line<textarea name="m365_tenants" rows="3" class="mono" ' +
        'placeholder="contoso.onmicrosoft.com&#10;contoso.com"' + lock + '>' + esc(I.m365_tenants.join('\n')) + '</textarea>' +
        '<span class="hint">Domains or tenant IDs. Your own first.</span></label>' +
        '<div class="form-grid"><label>Your directory (tenant) ID<input name="m365_context" class="mono" maxlength="80" ' +
        'placeholder="00000000-0000-0000-0000-000000000000" value="' + esc(I.m365_context) + '"' + lock + '>' +
        '<span class="hint">Entra admin center, Overview. Its sign-in logs show what was refused.</span></label>' +
        '<label>Tenant restrictions v2 policy (optional)<input name="m365_policy" class="mono" maxlength="160" ' +
        'placeholder="TENANT-ID:POLICY-ID" value="' + esc(I.m365_policy) + '"' + lock + '>' +
        '<span class="hint">From Entra, Cross-tenant access settings, Tenant restrictions.</span></label></div></div>' +
        '<p class="hint">Works for the inspected groups only (their devices trust the CA): Microsoft’s sign-in pages are then inspected ' +
        'to add the restriction. Empty: off.</p></div>', null, 'm365_tenants') + '</div>';
    }
    let ca;
    if (I.ca) {
      ca = '<dl class="kv about st-cert"><dt>Name</dt><dd class="mono">' + esc(I.ca.subject) + '</dd>' +
        (I.ca.kind === 'subordinate' ? '<dt>Signed by</dt><dd class="mono">' + esc(I.ca.issuer) + '</dd>' : '<dt>Kind</dt><dd>This box’s own CA</dd>') +
        '<dt>Expires</dt><dd>' + esc(I.ca.expires) + '</dd><dt>SHA-256</dt><dd class="mono st-fp">' + esc(I.ca.sha256) + '</dd></dl>' +
        '<div class="btn-row"><a class="btn ghost" href="/api/settings/inspection/ca.crt" download>' + icon('download') + 'Download the certificate</a>' +
        (admin ? '<button type="button" class="btn ghost" id="st-ca-remove"' + (I.enabled ? ' disabled title="Turn inspection off first"' : '') + '>' +
          icon('x') + 'Remove</button>' : '') + '</div>' +
        '<p class="hint">Only the certificate is downloaded. The private key was made on this box and never leaves it.</p>';
    } else if (I.pending) {
      ca = '<p>Have this request signed by your organisation’s CA (Certificate Services, <b>Subordinate Certification Authority</b> template), ' +
        'then paste the certificate it issues.</p><textarea class="mono" rows="5" readonly>' + esc(I.csr) + '</textarea>' +
        '<div class="btn-row"><a class="btn ghost" href="/api/settings/inspection/ca.csr" download>' + icon('download') + 'Download the request</a></div>' +
        (admin ? '<label>The signed certificate (Base-64, with the chain if you have it)<textarea id="st-ca-signed" class="mono" rows="4" ' +
          'placeholder="-----BEGIN CERTIFICATE-----"></textarea></label><div class="btn-row"><button type="button" class="btn" id="st-ca-add">Add the certificate</button>' +
          '<button type="button" class="btn ghost" id="st-ca-remove">Start again</button><span class="save-msg" id="st-ca-msg"></span></div>' : '');
    } else {
      ca = '<p class="muted">Devices only accept inspected sites from a CA they trust. Choose one:</p>' +
        (admin ? '<label>Name shown on it<input id="st-ca-name" placeholder="Your organisation" maxlength="60"></label>' +
          '<div class="st-ca-choice"><button type="button" class="btn" id="st-ca-own">' + icon('plus') + 'Make this box’s own CA</button>' +
          '<span class="hint">Then put its certificate on the devices (Group Policy).</span></div>' +
          '<div class="st-ca-choice"><button type="button" class="btn ghost" id="st-ca-req">' + icon('send') + 'Request one from your organisation’s CA</button>' +
          '<span class="hint">With Active Directory Certificate Services: domain computers trust it already, nothing to deploy.</span></div>' +
          '<span class="save-msg" id="st-ca-msg"></span>' : '<p class="hint">An administrator sets this up.</p>');
    }
    body.innerHTML = '<form id="st-insp"><div class="grid three">' +
      card('blue', 'lock', 'HTTPS inspection', '<div class="card-body form-grid"><p class="st-cur">' + state + '</p>' +
        sw('enabled', I.enabled, 'Inspect HTTPS', 'For devices that trust the CA. Off: names only, as now.') +
        '<div class="st-groups"><b>Groups inspected</b>' + (I.available_groups.length ? I.available_groups.map(function (g) {
          return '<label class="check-row"><input type="checkbox" name="grp" value="' + esc(g) + '"' + (I.groups.indexOf(g) >= 0 ? ' checked' : '') + lock + '> ' + esc(g) + '</label>';
        }).join('') : '<p class="muted">No groups yet (Policy page).</p>') +
        '<span class="hint">Only groups of managed devices that trust the CA. Others would see certificate warnings.</span></div>' +
        sw('bridge', I.bridge, 'On the bridge too', 'Devices that do not use the proxy: their HTTPS (IPv4) is inspected as it crosses ' +
          'the bridge. Their QUIC and IPv6 HTTPS are stopped, so browsers use IPv4 HTTPS.') +
        sw('log_paths', I.log_paths, 'Log whole addresses', 'The pages people open, with their path, on the timeline.') +
        sw('log_searches', I.log_searches, 'Log searches', 'What people search for on Google, Bing, YouTube and others, ' +
          'on the device page and in Reports. Worrying ones raise alerts.') +
        (I.proxy_on || (I.bridge && I.bridge_on) ? '' : '<p class="form-warn">' + icon('alert') + '<span>' +
          (I.bridge ? 'The bridge is not set up on this box. ' : '') + 'Inspection works through <a href="#/settings?tab=proxy">proxy mode</a>' +
          (I.bridge_on ? ' or on the bridge (switch above)' : '') + '.</span></p>') +
        (I.enabled && I.groups.length ? inspBlockpages(I.blockpages) : '') +
        '</div>', null, 'inspect_on') +
      card('purple', 'shield', 'Inspection CA', '<div class="card-body form-grid">' + ca + '</div>', null, 'inspect_ca') +
      card('teal', 'ban', 'Never inspected', '<div class="card-body form-grid">' +
        sw('built_in', I.built_in, 'Built-in exceptions', 'System updates, sign-in, calls and apps that refuse a substituted certificate.') +
        '<details class="st-builtin"><summary>The list (' + I.built_in_list.length + ')</summary><p class="mono">' + esc(I.built_in_list.join(', ')) + '</p></details>' +
        '<p class="st-cur">' + (I.banking_sites ? '<span class="badge b-ok">Banks</span> <span class="muted">' + esc(num(I.banking_sites)) + ' sites (the Banking list)</span>'
          : '<span class="badge b-warn">Banks</span> <span class="muted">the Banking list is not downloaded yet (<a href="#/lists">Lists</a>)</span>') + '</p>' +
        '<label>Your own, one per line<textarea name="exempt" rows="4" class="mono" placeholder="healthportal.example"' + lock + '>' +
        esc(I.exempt.join('\n')) + '</textarea><span class="hint">Each with everything under it. Health, HR or legal sites, for example.</span></label></div>',
        null, 'inspect_exempt') +
      '</div>' + tenantCard() + saveRow('st-insp-save') + '</form>' +
      '<div class="grid two">' +
      card('amber', 'settings', 'Putting the CA on devices', '<div class="card-body"><ul class="st-steps">' +
        step('Group Policy:', 'Computer Configuration, Policies, Windows Settings, Security Settings, Public Key Policies, ' +
          '<b>Trusted Root Certification Authorities</b>: import the downloaded certificate. (Not needed for a CA signed by your own AD CA.)') +
        step('Firefox:', 'policy <span class="mono">Certificates, ImportEnterpriseRoots</span> on, so it uses the Windows store.') +
        step('Mac, iPad, phones:', 'a profile from your device management. Many phone apps never accept an added CA: leave phones in groups that are not inspected.') +
        '</ul></div>', null, null) +
      card('red', 'search', 'What it adds', '<div class="card-body"><ul class="st-steps">' +
        step('Page addresses:', 'allow and block entries like <span class="mono">youtube.com/shorts</span> on the Policy page.') +
        step('Block page for HTTPS:', 'blocked sites show the block page (and the warning page with Continue) instead of a browser error.') +
        step('Pages on the timeline:', 'each page opened, with its address (not every picture and script).') +
        step('Sites are still checked:', 'a site with an invalid certificate is refused with the reason, never passed on.') +
        '</ul></div>', null, null) + '</div><div id="st-agentca"></div><div id="st-rej"></div>';
    agentCaCard(document.getElementById('st-agentca'));
    rejectionsCard(document.getElementById('st-rej'), admin, function () { drawInspect(body); });
    const f = document.getElementById('st-insp');
    const msg2 = function (t, ok) { const m = document.getElementById('st-ca-msg'); if (m) { m.className = 'save-msg ' + (ok ? 'ok' : 'bad'); m.textContent = t; } };
    const caCall = async function (path, opts, confirmText) {
      if (confirmText && !confirm(confirmText)) return;
      try { await api(path, opts); await drawInspect(body); } catch (e) { msg2(e.message, false); }
    };
    const nameOf = function () { const n = document.getElementById('st-ca-name'); return n ? n.value.trim() : ''; };
    const own = document.getElementById('st-ca-own');
    if (own) own.addEventListener('click', function () { caCall('/api/settings/inspection/ca', { method: 'POST', body: { mode: 'own', name: nameOf() } }); });
    const req = document.getElementById('st-ca-req');
    if (req) req.addEventListener('click', function () { caCall('/api/settings/inspection/ca', { method: 'POST', body: { mode: 'request', name: nameOf() } }); });
    const add = document.getElementById('st-ca-add');
    if (add) add.addEventListener('click', function () {
      caCall('/api/settings/inspection/ca/signed', { method: 'POST', body: { pem: document.getElementById('st-ca-signed').value } });
    });
    const rm = document.getElementById('st-ca-remove');
    if (rm) rm.addEventListener('click', function () {
      caCall('/api/settings/inspection/ca', { method: 'DELETE' }, 'Remove the inspection CA and its key?\n\nDevices that trust it would need the new one.');
    });
    if (admin) f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const msg = document.getElementById('st-insp-save-msg');
      msg.className = 'save-msg'; msg.textContent = 'Saving…';
      try {
        await api('/api/settings/inspection', { method: 'PUT', body: { enabled: f.enabled.checked,
          groups: Array.prototype.map.call(f.querySelectorAll('[name=grp]:checked'), function (x) { return x.value; }),
          exempt: f.exempt.value.split(/[\s,]+/).filter(Boolean), built_in: f.built_in.checked, log_paths: f.log_paths.checked,
          log_searches: f.log_searches.checked, bridge: f.bridge.checked,
          m365_tenants: f.m365_tenants.value.split(/[\s,]+/).filter(Boolean), m365_context: f.m365_context.value,
          m365_policy: f.m365_policy.value } });
        await drawInspect(body);
        const m2 = document.getElementById('st-insp-save-msg'); m2.className = 'save-msg ok';
        m2.textContent = 'Saved. The filter picks it up within a few seconds.';
      } catch (e) { msg.className = 'save-msg bad'; msg.textContent = e.message; }
    });
  }
  // Browser extension (extension.py): built and signed by the box, put on the PCs by Group Policy
  // Settings, Agent: the Cairnstone Agent for Windows (agent.py): on/off, address, token, program, startup script, PCs
  async function drawAgent(body) {
    let x;
    try { x = await api('/api/agent'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const sends = '<div class="grid two ex-what"><div><h3>' + icon('check') + 'Sent</h3><ul><li>Which program is in front, minute by minute</li>' +
      '<li>Time at the keyboard, idle time and locked time</li><li>Window titles (unless turned off below)</li>' +
      '<li>The signed-in Windows user and the computer\'s name</li></ul></div><div><h3>' + icon('x') + 'Never sent</h3><ul><li>Keystrokes or anything typed</li>' +
      '<li>The clipboard, files or documents</li><li>The camera or the microphone</li><li>Screenshots (a later, separate setting; off unless turned on)</li></ul></div></div>';
    const prog = x.programs.amd64 || x.programs.arm64;
    const form = '<form class="form-grid" id="ag-f"><label class="check-row wide"><input type="checkbox" name="enabled"' + (x.enabled ? ' checked' : '') +
      '> Accept reports from the agent</label>' +
      '<label>Address PCs use for this box<input name="box" value="' + esc(x.box || x.suggested_box) + '" placeholder="https://filter.example.com" required></label>' +
      '<label>Agent silent after<select name="silent_days">' + [1, 2, 3, 5, 7, 14].map(function (n) {
        return '<option value="' + n + '"' + (x.silent_days === n ? ' selected' : '') + '>' + n + (n === 1 ? ' day' : ' days') + ' without a report</option>';
      }).join('') + '</select></label>' +
      '<label class="check-row wide"><input type="checkbox" name="titles"' + (x.titles ? ' checked' : '') + '> Keep window titles <span class="muted small">' +
      '(which document, spreadsheet or page: far more useful, but they can hold private things such as an email subject)</span></label>' +
      '<label class="check-row wide"><input type="checkbox" name="auto_update"' + (x.auto_update ? ' checked' : '') + '> Update PCs by themselves <span class="muted small">' +
      '(when this box has a newer agent; needs a code-signing certificate below: PCs take only a program signed by the same publisher)</span></label>' +
      '<div class="btn-row wide"><button class="btn" type="submit">' + icon('check') + 'Save</button></div><p class="form-error wide" id="ag-err" hidden></p></form>';
    let steps = '';
    if (x.enabled && x.token) {
      steps = '<dl class="kv ex-kv"><dt>Enrolment token</dt><dd><span class="mono ex-token">' + esc(x.token) + '</span> <button type="button" class="link-btn" id="ag-newtok">New token</button>' +
        '<div class="sub">A new token stops new PCs joining with the old one; PCs already joined keep working.</div></dd>' +
        '<dt>Program</dt><dd>' + (prog ? 'Version ' + esc(prog.version || '?') + ' ' + (prog.signed ? '<span class="badge b-ok">Signed</span>' : x.signing ?
          '<span class="badge b-plain">Signing…</span>' : '<span class="badge b-warn">Not signed</span>') : '<span class="badge b-warn">Not on this box yet</span> <span class="muted small">update the box (Settings, Updates)</span>') + '</dd></dl>' +
        '<ol class="ex-steps">' + [
          ['Put the program on a share', (x.programs.amd64 ? '<a class="btn ghost small-btn" href="/api/agent/download/amd64" download>' + icon('download') + 'wsa-agent.exe (64-bit)</a> ' : '') +
            (x.programs.arm64 ? '<a class="link-btn" href="/api/agent/download/arm64" download>ARM64 version</a> ' : '') +
            '<a class="btn ghost small-btn" href="/api/agent/startup.cmd" download>' + icon('download') + 'Startup script</a> Put both in one folder on a share the computers can read, ' +
            'for example the GPO\'s own Scripts folder.'],
          ['Run it at startup by Group Policy', 'A GPO linked to the computers: Computer Configuration, Policies, Windows Settings, Scripts, <b>Startup</b>: add ' +
            '<span class="mono">cairnstone-agent.cmd</span>. It runs as the computer (SYSTEM), installs the agent as a service, and does nothing when it is already up to date.'],
          ['Check one PC', 'Restart it (or run the script as an administrator). It shows in the list below within two minutes. Services lists it as <b>Cairnstone Agent</b>.'],
        ].map(function (st, i) { return '<li><span class="ex-n">' + (i + 1) + '</span><div><b>' + st[0] + '</b><p>' + st[1] + '</p></div></li>'; }).join('') + '</ol>' +
        (x.programs.amd64 ? '<div class="ag-msi"><a class="btn ghost small-btn" href="/api/agent/msi" download>' + icon('download') + 'cairnstone-agent.msi</a> ' +
          '<span>Or deploy an .msi instead of the script: Group Policy Software Installation (Computer Configuration, Policies, Software Settings, ' +
          'assigned, from a share) or Intune (Windows app, line-of-business). It holds this box\'s address and the enrolment token' +
          (x.signing ? ' and is signed with your certificate' : '') + '; after a new token, download it again and redeploy. 64-bit Intel/AMD PCs; ' +
          'updates still come from this box by themselves.</span></div>' : '') +
        '<p class="hint">The PCs must trust this box\'s certificate (as for the browser extension). The agent always checks it.</p>';
    }
    const pcs = x.pcs.length ? '<div class="table-wrap"><table><thead><tr><th>Computer</th><th>Last user</th><th>Address</th><th>Version</th><th>Last report</th><th></th></tr></thead><tbody>' +
      x.pcs.map(function (p) {
        const state = p.off ? '<span class="badge b-plain">Off</span>' : p.silent ? '<span class="badge b-warn">Agent silent</span>' : '<span class="badge b-ok">Reporting</span>';
        return '<tr><td>' + esc(p.computer || p.id.slice(0, 8)) + ' ' + (p.os === 'mac' ? '<span class="badge b-plain">Mac</span> ' : '') + state +
          (p.screen_off && p.screen_off.length ? ' <span class="badge b-warn" title="No window titles or screenshots from ' + esc(p.screen_off.join(', ')) +
            ' until they turn on Screen Recording for wsa-agent (System Settings, Privacy &amp; Security)">Screen Recording off</span>' : '') + '</td><td>' + esc(p.user || '-') +
          (p.shots && !p.off ? '<div class="muted small" title="The policy group this box puts the PC\'s address in, and whether screenshots are on for it (Screenshots, below)">' +
            (p.shots.sgroup ? esc(p.shots.sgroup) + ' (screenshot group): screenshots on' : esc(p.shots.group || 'no group') + ': screenshots ' + (p.shots.on ? 'on' : 'off')) + '</div>' : '') + '</td><td>' + (p.ip ? devLink(p.ip) : '-') + '</td><td>' + esc(p.version || '-') + (p.behind && !p.off ? ' <span class="badge b-plain" title="This box has ' + esc(x.latest) + '">Older</span>' : '') +
          '</td><td>' + esc(p.last ? ago(p.last) : '-') + '</td><td class="actions"><button type="button" class="btn ghost small" data-agoff="' + esc(p.id) + '" data-off="' + (p.off ? '0' : '1') + '">' +
          (p.off ? 'Turn on' : 'Turn off') + '</button><button type="button" class="btn ghost small" data-agforget="' + esc(p.id) + '">Forget</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="empty">No PCs yet.</p>';
    const silent = x.pcs.filter(function (p) { return p.silent; }).length;
    body.innerHTML = '<div class="stack">' + card('teal', 'monitor', 'Cairnstone Agent for Windows', '<div class="card-body"><p>The browser extension sees only the browser. ' +
      'The agent sees every program: Excel, the ERP, a CAD program, a game. It runs as a service on each Windows PC and reports here once a minute; laptops keep ' +
      'their reports until they are back.</p>' + sends + form + steps + '</div>', null, 'agent') +
      card('blue', 'list', 'PCs', '<div class="card-body flush">' + pcs + '</div>', x.pcs.length ? esc(num(x.pcs.length)) + ' PCs' + (silent ? ' · <span class="badge b-warn">' + silent + ' silent</span>' : '') : null) + '<div id="ag-mac"></div><div id="ag-sign"></div><div id="ag-cat"></div><div id="ag-shots"></div></div>';
    drawAgentMac(document.getElementById('ag-mac'), x, function () { drawAgent(body); });
    drawAgentSigning(document.getElementById('ag-sign'), x, function () { drawAgent(body); });
    drawShotSettings(document.getElementById('ag-shots')).catch(function (e) { document.getElementById('ag-shots').textContent = e.message; });
    drawAppCat(document.getElementById('ag-cat')).catch(function (e) { document.getElementById('ag-cat').textContent = e.message; });
    const f = document.getElementById('ag-f');
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const e = document.getElementById('ag-err'); e.hidden = true;
      try {
        await api('/api/agent', { method: 'PUT', body: { enabled: f.enabled.checked, box: f.box.value.trim(), titles: f.titles.checked, silent_days: Number(f.silent_days.value), auto_update: f.auto_update.checked } });
        drawAgent(body);
      } catch (x2) { e.textContent = x2.message; e.hidden = false; }
    });
    const nt = document.getElementById('ag-newtok');
    if (nt) nt.addEventListener('click', async function () {
      if (!confirm('Make a new enrolment token? Update the startup script on the share afterwards.')) return;
      try { await api('/api/agent/token', { method: 'POST' }); drawAgent(body); } catch (e) { alert(e.message); }
    });
    body.querySelectorAll('[data-agoff]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await api('/api/agent/pcs/' + b.dataset.agoff, { method: 'PUT', body: { off: b.dataset.off === '1' } }); drawAgent(body); } catch (e) { alert(e.message); }
      });
    });
    body.querySelectorAll('[data-agforget]').forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!confirm('Forget this PC? If it still runs the agent, it joins again by itself.')) return;
        try { await api('/api/agent/pcs/' + b.dataset.agforget, { method: 'DELETE' }); drawAgent(body); } catch (e) { alert(e.message); }
      });
    });
    linkDevices(body);
  }
  // What reached the box from the PCs in the last days, and why some were not kept (so "no screenshots" has an answer)
  function shotTally(t) {
    if (!t) return '';
    const head = '<b>Last ' + t.days + ' days:</b> ';
    if (!t.arrived) return '<div class="sh-tally">' + head + 'none arrived from the PCs. If screenshots are on for their group, check a PC: ' +
      'C:\\ProgramData\\Cairnstone\\Agent\\agent.log, and run <span class="mono">wsa-agent.exe shot test.jpg</span> as the person (Settings, Agent help).</div>';
    return '<div class="sh-tally">' + head + esc(num(t.arrived)) + ' arrived, ' + esc(num(t.kept)) + ' kept' +
      (t.not_kept.length ? '. Not kept: <ul>' + t.not_kept.map(function (n) { return '<li><b>' + esc(num(n.count)) + '</b> ' + esc(n.text) + '</li>'; }).join('') + '</ul>' : '.') + '</div>';
  }
  // Macs (agentmac.py): the Terminal install command, and Same person as (a Mac's own account joined to the domain name)
  function drawAgentMac(slot, x, redraw) {
    if (!x.enabled || !x.token) { slot.innerHTML = ''; return; }
    const cmd = 'curl -fsSL ' + x.box + '/api/agent/mac/install | sudo sh -s ';
    const install = x.mac ? '<p>For Macs nobody manages: run this once in Terminal on each Mac, as an administrator (it asks for the Mac\'s password). ' +
      'The Mac needs to reach this box at ' + esc(x.box) + '.</p>' +
      '<div class="ag-cmd"><code class="mono">' + esc(cmd) + '<span class="ex-token">' + esc(x.token) + '</span></code>' +
      '<button type="button" class="btn ghost small-btn" id="ag-mac-copy">' + icon('copy') + 'Copy</button></div>' +
      '<dl class="kv ex-kv"><dt>Program</dt><dd>Version ' + esc(x.mac.version || '?') + ' ' + (x.mac.signed === 'certificate' ? '<span class="badge b-ok">Signed</span>' :
        '<span class="badge b-warn" title="Built without the Mac signing certificate: Macs keep working, but do not update themselves and ask for Screen Recording again after a new install">Not signed</span>') +
        ' <span class="muted small">one file for Apple silicon and Intel, macOS 13 or later; Macs update themselves from this box</span></dd>' +
      '<dt>What it sends</dt><dd>The app in front, time at the keyboard, idle and locked time, the Mac\'s account name. Window titles and screenshots (when on for the group) ' +
      'need the Mac\'s <b>Screen Recording</b> permission: the Mac asks the person once, and the list above shows a Mac where it is off.</dd>' +
      '<dt>Remove</dt><dd><span class="mono">sudo /Library/Cairnstone/Agent/wsa-agent uninstall</span>, then Forget the Mac in the list.</dd></dl>'
      : '<p><span class="badge b-warn">Not on this box yet</span> <span class="muted small">update the box (Settings, Updates) to get the Mac agent.</span></p>';
    const rows = x.same.length ? '<div class="table-wrap"><table><thead><tr><th>Mac account</th><th>Same person as</th><th></th></tr></thead><tbody>' +
      x.same.map(function (m) {
        return '<tr><td class="mono">' + esc(m.user) + '</td><td>' + esc(m.person) + '</td><td class="actions"><button type="button" class="btn ghost small" data-agsame="' +
          esc(m.user) + '">Undo</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '';
    const same = '<h3 class="ag-h3">' + icon('users') + 'Same person as</h3><p class="muted small">A Mac\'s own account is not a domain name. Join it to the person so ' +
      'Usage for a person and the work score count the Mac too. Names that differ only before the backslash (MAC-07\\pat and EXAMPLE\\pat) are joined already.</p>' +
      rows + '<form class="ag-same" id="ag-same-f"><input name="user" list="ag-mac-users" placeholder="Mac account, e.g. MAC-07\\patsmith" required maxlength="100">' +
      '<datalist id="ag-mac-users">' + x.mac_users.map(function (u) { return '<option value="' + esc(u) + '">'; }).join('') + '</datalist>' +
      '<input name="person" placeholder="EXAMPLE\\psmith" required maxlength="100"><button class="btn small-btn" type="submit">' + icon('plus') + 'Join</button></form>' +
      '<p class="form-error" id="ag-same-err" hidden></p>';
    slot.innerHTML = card('green', 'terminal', 'Macs', '<div class="card-body">' + install + same + '</div>', x.mac_users.length ? esc(num(x.mac_users.length)) + ' to join' : null, 'agentmac');
    const cp = document.getElementById('ag-mac-copy');
    if (cp) cp.addEventListener('click', function () {
      (navigator.clipboard ? navigator.clipboard.writeText(cmd + x.token) : Promise.reject()).catch(function () { prompt('Copy:', cmd + x.token); });
      cp.innerHTML = icon('check') + 'Copied';
    });
    const f = document.getElementById('ag-same-f');
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const e = document.getElementById('ag-same-err'); e.hidden = true;
      try { await api('/api/agent/same', { method: 'PUT', body: { user: f.user.value.trim(), person: f.person.value.trim() } }); redraw(); }
      catch (x2) { e.textContent = x2.message; e.hidden = false; }
    });
    slot.querySelectorAll('[data-agsame]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await api('/api/agent/same', { method: 'PUT', body: { user: b.dataset.agsame, person: '' } }); redraw(); } catch (e) { alert(e.message); }
      });
    });
  }
  // Code signing for the agent (agentsign.py): the box signs wsa-agent.exe with the organisation's certificate
  function drawAgentSigning(slot, x, redraw) {
    const g = x.signing;
    const when = function (t) { return t ? new Date(t * 1000).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : '-'; };
    let now = '';
    if (g) {
      const st = g.expired ? '<span class="badge b-bad">Expired</span>' : g.expires_soon ? '<span class="badge b-warn">Expires soon</span>' : '<span class="badge b-ok">In use</span>';
      now = '<dl class="kv ex-kv"><dt>Certificate</dt><dd>' + esc(g.subject) + ' ' + st + '</dd><dt>Issued by</dt><dd>' + esc(g.issuer) + '</dd>' +
        '<dt>Valid until</dt><dd>' + esc(when(g.not_after)) + '</dd><dt>Thumbprint</dt><dd class="mono small">' + esc(g.thumbprint) + '</dd>' +
        '<dt>Timestamp server</dt><dd>' + (g.timestamp ? esc(g.timestamp) : '<span class="muted">None</span>') + '</dd></dl>' +
        (g.last_error ? '<p class="form-warn">' + icon('alert') + '<span>' + esc(g.last_error) + '</span></p>' : '');
    }
    const form = '<form class="form-grid" id="sg-f"><label>Certificate with its private key (.pfx)<input type="file" name="pfx" accept=".pfx,.p12" required></label>' +
      '<label>Its password<input type="password" name="password" autocomplete="new-password"></label>' +
      '<label class="wide">Timestamp server <span class="muted small">(keeps the signature good after the certificate expires; empty for none)</span>' +
      '<input name="timestamp" value="' + esc(g ? g.timestamp : 'http://timestamp.digicert.com') + '"></label>' +
      '<div class="btn-row wide"><button class="btn" type="submit">' + icon('upload') + (g ? 'Replace certificate' : 'Use this certificate') + '</button>' +
      (g ? '<button class="btn ghost" type="button" id="sg-del">' + icon('trash') + 'Remove</button>' : '') + '</div><p class="form-error wide" id="sg-err" hidden></p></form>';
    slot.innerHTML = card('purple', 'shield', 'Code signing', '<div class="card-body"><p>The box signs the agent with your organisation\'s code-signing certificate ' +
      '(for example from your Active Directory Certificate Services, "Code Signing" template). Signed, it is trusted by name in antivirus and ' +
      'application control rules, and PCs update themselves: an agent takes a new version only when it is signed by the same publisher as itself.</p>' +
      '<p class="hint">The private key stays on this box (readable by root only) and is never in a backup. Without a certificate, update PCs by putting the new ' +
      'program on the share.</p>' + now + form + '</div>', g ? (g.expired ? '<span class="badge b-bad">Expired</span>' : '<span class="badge b-ok">Signed</span>') :
      '<span class="badge b-plain">Not set up</span>', 'agentsign');
    const f = document.getElementById('sg-f');
    f.addEventListener('submit', function (ev) {
      ev.preventDefault();
      const e = document.getElementById('sg-err'); e.hidden = true;
      const file = f.pfx.files[0];
      if (!file) return;
      if (file.size > 64 * 1024) { e.textContent = 'That file is too big for a certificate.'; e.hidden = false; return; }
      const rd = new FileReader();
      rd.onload = async function () {
        try {
          await api('/api/agent/signing', { method: 'PUT', body: { pfx: String(rd.result).split(',')[1] || '', password: f.password.value, timestamp: f.timestamp.value.trim() } });
          redraw();
        } catch (x2) { e.textContent = x2.message; e.hidden = false; }
      };
      rd.readAsDataURL(file);
    });
    const del = document.getElementById('sg-del');
    if (del) del.addEventListener('click', async function () {
      if (!confirm('Remove the code-signing certificate? New downloads are not signed and PCs stop updating by themselves.')) return;
      try { await api('/api/agent/signing', { method: 'DELETE' }); redraw(); } catch (e) { alert(e.message); }
    });
  }
  const SG_BLANK = { name: '', pcs: [], users: [], ad: [], every: 10, keep: 14, notice: true, switch: false, switch_after: 30, switch_cap: 12, first_not: false, stay: 0, words: false };
  async function drawShotSettings(slot, kept) {
    const x = kept || await api('/api/shots/settings');
    const wt = kept ? kept.wt : await api('/api/worktime');
    x.wt = wt;
    if (!x.saved) x.saved = { groups: JSON.parse(JSON.stringify(x.groups)), sgroups: x.sgroups.map(function (g) { return g.name; }) };
    const groups = Object.keys(x.groups);
    // the settings cells (How often to Staff are told), the same for a policy group and a screenshot group
    const cells = function (k, s, label) {
      return '<td><select name="every:' + esc(k) + '" aria-label="How often for ' + esc(label) + '">' + x.every_choices.map(function (m) {
          return '<option value="' + m + '"' + (m === s.every ? ' selected' : '') + '>Every ' + m + ' min</option>';
        }).join('') + '</select></td><td><input type="number" min="1" max="90" name="keep:' + esc(k) + '" value="' + s.keep + '" aria-label="Days kept for ' + esc(label) + '" class="num-in"> days</td>' +
        '<td><label class="check-row"><input type="checkbox" name="switch:' + esc(k) + '"' + (s.switch ? ' checked' : '') + '> On</label>' +
        '<span class="sh-sw"><select name="swafter:' + esc(k) + '" aria-label="Seconds on the new program first, ' + esc(label) + '">' + x.switch_after_choices.map(function (n) {
          return '<option value="' + n + '"' + (n === s.switch_after ? ' selected' : '') + '>after ' + n + ' s</option>';
        }).join('') + '</select><select name="swcap:' + esc(k) + '" aria-label="At most an hour, ' + esc(label) + '">' + x.switch_cap_choices.map(function (n) {
          return '<option value="' + n + '"' + (n === s.switch_cap ? ' selected' : '') + '>up to ' + n + ' an hour</option>';
        }).join('') + '</select></span></td>' +
        '<td><span class="sh-what"><label class="check-row"><input type="checkbox" name="first:' + esc(k) + '"' + (s.first_not ? ' checked' : '') + '> First Not work of the day</label>' +
        '<select name="stay:' + esc(k) + '" aria-label="Not work in front for a long time, ' + esc(label) + '">' + x.stay_choices.map(function (n) {
          return '<option value="' + n + '"' + (n === s.stay ? ' selected' : '') + '>' + (n ? 'Not work for ' + n + ' min, and each ' + n + ' min after' : 'Long Not work: off') + '</option>';
        }).join('') + '</select>' +
        '<label class="check-row"><input type="checkbox" name="words:' + esc(k) + '"' + (s.words ? ' checked' : '') + '> A watched word in a title</label></span></td>' +
        '<td><label class="check-row"><input type="checkbox" name="notice:' + esc(k) + '"' + (s.notice ? ' checked' : '') + '> Notice at sign-in</label></td>';
    };
    const sgRows = x.sgroups.map(function (g, i) {
      const k = 'sg' + i, label = g.name || 'the new screenshot group';
      return '<tr class="sg-row"><td><input name="sgname:' + k + '" value="' + esc(g.name) + '" maxlength="60" placeholder="Name, e.g. Under review" aria-label="Screenshot group name" required></td>' +
        '<td><span class="badge b-warn">On</span><span class="sg-move">' +
        (i ? '<button type="button" class="btn ghost small" data-sgup="' + i + '" title="Move up: the higher group wins">' + icon('chevron-up') + 'Up</button>' : '') +
        '<button type="button" class="btn ghost small" data-sgdel="' + i + '">' + icon('x') + 'Remove</button></span></td>' + cells(k, g, label) + '</tr>' +
        '<tr class="sg-who"><td colspan="7"><div class="sg-who-grid">' +
        '<label>PCs by name<textarea name="sgpcs:' + k + '" rows="2" placeholder="PC-0123, LAB-*">' + esc(g.pcs.join('\n')) + '</textarea></label>' +
        '<label>People by user name<textarea name="sgusers:' + k + '" rows="2" placeholder="jsmith">' + esc(g.users.join('\n')) + '</textarea></label>' +
        '<label>AD groups<textarea name="sgad:' + k + '" rows="2" placeholder="Screenshot review">' + esc(g.ad.join('\n')) + '</textarea></label>' +
        '</div></td></tr>';
    }).join('');
    const rows = groups.map(function (g) {
      const s = x.groups[g];
      return '<tr><td>' + esc(g) + '</td><td><label class="check-row"><input type="checkbox" name="on:' + esc(g) + '"' + (s.on ? ' checked' : '') + '> On</label></td>' + cells(g, s, g) + '</tr>';
    }).join('');
    const on = groups.filter(function (g) { return x.groups[g].on; }).length + x.sgroups.length;
    const head = '<thead><tr><th>Group</th><th>Screenshots</th><th>How often</th><th>Kept</th><th>On a switch</th><th>What is on screen</th><th>Staff are told</th></tr></thead>';
    slot.innerHTML = card('red', 'monitor', 'Screenshots', '<div class="card-body"><p>Off unless turned on for a policy group, or for particular PCs or people in a screenshot group. When on, the agent takes one at a random moment in ' +
      'each period, only while the person is at the keyboard. This box keeps it only when the program in front is not excluded and, with a browser in front, ' +
      'the browser extension reported a page that is not excluded and not in a private window: with no page known, nothing is kept. They are seen only by ' +
      'administrators, in Usage for a person, with a reason written to the Admin log, and deleted by themselves after the days below.</p>' +
      '<p><b>On a switch</b> also takes one when the person moves to another program or browser tab and stays there a while (at most one per program or tab ' +
      'in 15 minutes, and so many an hour), so the pictures follow what they do. Say so in the notice.</p>' +
      '<p><b>What is on screen</b> takes one when a program or site that counts as Not work for the group (Usage for a person, What counts as work) is in front for ' +
      'the first time that day, when one stays in front for the minutes chosen (and again each time as long), or when a window title holds a word from the Search ' +
      'terms list. The agent takes it within a minute or two, only if the same program is still in front.</p>' +
      '<p class="form-warn">' + icon('alert') + '<span>Tell staff first. Several US states require written notice of electronic monitoring (for example New York, Connecticut and Delaware); ' +
      'the notice text below is a start, and checking it is yours (or your lawyer\'s).</span></p></div>' +
      '<form id="sh-f"><div class="card-body sg-intro"><p><b>Screenshot groups</b> turn screenshots on for particular PCs (by name; * matches any characters) or people ' +
      '(by user name, or by AD group), on any PC they use, without a policy group of their own. When a PC or the person on it is in one, its settings apply; ' +
      'in several, the higher one wins. Everyone else follows their policy group\'s row.</p>' +
      '<button type="button" class="btn ghost" id="sg-add">' + icon('plus') + 'Add screenshot group</button></div>' +
      '<div class="table-wrap"><table>' + head + '<tbody>' +
      (sgRows ? sgRows + '<tr class="sg-sep"><td colspan="7">Policy groups: for everyone not in a screenshot group</td></tr>' : '') + rows + '</tbody></table></div>' +
      '<div class="card-body form-grid">' +
      '<label class="wide">Notice shown at sign-in<textarea name="notice_text" rows="3" maxlength="1500">' + esc(x.notice_text) + '</textarea></label>' +
      '<label>Programs never kept (one per line)<textarea name="exclude_apps" rows="5">' + esc(x.exclude_apps.join('\n')) + '</textarea></label>' +
      '<label>Sites never kept (personal email, health portals; the names under each too)<textarea name="exclude_sites" rows="5">' + esc(x.exclude_sites.join('\n')) + '</textarea></label>' +
      '<fieldset class="wide"><legend>Site categories never kept</legend><div class="check-grid">' + wt.categories.filter(Boolean).map(function (c) {
        return '<label class="check-row"><input type="checkbox" name="cat" value="' + esc(c) + '"' + (x.exclude_cats.indexOf(c) >= 0 ? ' checked' : '') + '> ' + esc(catName(c)) + '</label>';
      }).join('') + '</div></fieldset>' +
      '<label>Disk space for screenshots (MB)<input type="number" name="cap_mb" min="100" value="' + x.cap_mb + '"></label>' +
      '<p class="muted small">Now: ' + esc(num(x.count)) + ' screenshots, ' + esc(num(x.used_mb)) + ' MB. When full, the oldest go first. This box\'s own pages are never kept.</p>' +
      shotTally(x.tally) +
      '<div class="btn-row wide"><button class="btn" type="submit">' + icon('check') + 'Save</button></div><p class="form-error wide" id="sh-err" hidden></p></div></form>',
      on ? '<span class="badge b-warn">On for ' + on + (on === 1 ? ' group' : ' groups') + '</span>' : '<span class="badge b-plain">Off</span>', 'shots');
    const f = document.getElementById('sh-f');
    const lines = function (t) { return t.split(/[\n,]+/).map(function (v) { return v.trim(); }).filter(Boolean); };
    const settingsOf = function (k) {
      return { every: Number(f.elements['every:' + k].value), keep: Number(f.elements['keep:' + k].value), notice: f.elements['notice:' + k].checked,
        switch: f.elements['switch:' + k].checked, switch_after: Number(f.elements['swafter:' + k].value), switch_cap: Number(f.elements['swcap:' + k].value),
        first_not: f.elements['first:' + k].checked, stay: Number(f.elements['stay:' + k].value), words: f.elements['words:' + k].checked };
    };
    const read = function () {   // what the form says now (kept when a screenshot group is added, moved or removed)
      const g = {};
      groups.forEach(function (n) { g[n] = Object.assign({ on: f.elements['on:' + n].checked }, settingsOf(n)); });
      const sg = x.sgroups.map(function (_, i) {
        const k = 'sg' + i;
        return Object.assign({ name: f.elements['sgname:' + k].value.trim(), pcs: lines(f.elements['sgpcs:' + k].value),
          users: lines(f.elements['sgusers:' + k].value), ad: f.elements['sgad:' + k].value.split('\n').map(function (v) { return v.trim(); }).filter(Boolean) }, settingsOf(k));
      });
      return { groups: g, sgroups: sg };
    };
    const redrawWith = function (change) {
      const now = read();
      change(now.sgroups);
      x.groups = now.groups; x.sgroups = now.sgroups;
      x.notice_text = f.notice_text.value; x.exclude_apps = lines(f.exclude_apps.value); x.exclude_sites = lines(f.exclude_sites.value);
      x.exclude_cats = Array.from(f.querySelectorAll('[name=cat]:checked')).map(function (c) { return c.value; }); x.cap_mb = Number(f.cap_mb.value);
      drawShotSettings(slot, x);
    };
    if (ME.role !== 'admin') f.querySelectorAll('input, select, textarea, button').forEach(function (el) { el.disabled = true; });
    else {
      document.getElementById('sg-add').addEventListener('click', function () {
        redrawWith(function (sg) { sg.unshift(JSON.parse(JSON.stringify(SG_BLANK))); });
        const first = f.querySelector('[name="sgname:sg0"]'); if (first) first.focus();
      });
      f.querySelectorAll('[data-sgup]').forEach(function (b) {
        b.addEventListener('click', function () {
          const i = Number(b.dataset.sgup);
          redrawWith(function (sg) { const t = sg[i - 1]; sg[i - 1] = sg[i]; sg[i] = t; });
        });
      });
      f.querySelectorAll('[data-sgdel]').forEach(function (b) {
        b.addEventListener('click', function () { const i = Number(b.dataset.sgdel); redrawWith(function (sg) { sg.splice(i, 1); }); });
      });
    }
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const err = document.getElementById('sh-err'); err.hidden = true;
      const now = read();
      const turning = groups.filter(function (n) { return now.groups[n].on && !x.saved.groups[n].on; })
        .concat(now.sgroups.filter(function (g) { return x.saved.sgroups.indexOf(g.name) < 0; }).map(function (g) { return g.name + ' (screenshot group)'; }));
      if (turning.length && !confirm('Turn screenshots on for ' + turning.join(', ') + '? Make sure staff have been told.')) return;
      try {
        await api('/api/shots/settings', { method: 'PUT', body: { groups: now.groups, sgroups: now.sgroups, notice_text: f.notice_text.value, exclude_apps: lines(f.exclude_apps.value),
          exclude_sites: lines(f.exclude_sites.value), exclude_cats: Array.from(f.querySelectorAll('[name=cat]:checked')).map(function (c) { return c.value; }), cap_mb: Number(f.cap_mb.value) } });
        await drawShotSettings(slot);
      } catch (e) { err.textContent = e.message; err.hidden = false; }
    });
  }
  async function drawAppCat(slot) {
    const x = await api('/api/appcat');
    const names = {};
    x.categories.forEach(function (c) { names[c.id] = c.name; });
    const sel = function (app, cur) {
      return '<select data-appcat="' + esc(app) + '" aria-label="Kind of program for ' + esc(app) + '"><option value=""' + (cur ? '' : ' selected') + '>Not in the catalogue</option>' +
        x.categories.map(function (c) { return '<option value="' + c.id + '"' + (c.id === cur ? ' selected' : '') + '>' + esc(c.name) + '</option>'; }).join('') + '</select>';
    };
    const src = { yours: '<span class="badge b-info">Yours</span>', 'built-in': '<span class="muted small">Built in</span>', '': '<span class="badge b-warn">Unknown</span>' };
    const rows = x.apps.map(function (a) {
      return '<tr><td class="mono">' + esc(a.app) + '</td><td>' + (a.active ? esc(duration(a.active)) : '<span class="muted">-</span>') + '</td><td>' + esc(num(a.pcs)) +
        '</td><td>' + sel(a.app, a.category) + '</td><td>' + src[a.source] + (a.source === 'yours' ? ' <button type="button" class="link-btn" data-appreset="' + esc(a.app) + '">Built-in kind</button>' : '') + '</td></tr>';
    }).join('');
    const unknown = x.apps.filter(function (a) { return !a.category; }).length;
    slot.innerHTML = card('purple', 'tag', 'App catalogue', '<div class="card-body"><p class="muted small">Which kind of program each one is. Each policy group marks the kinds as Work, ' +
      'Neutral or Not work (Usage for a person, What counts as work). ' + esc(num(x.builtin)) + ' programs are built in; your entries win.</p>' +
      '<form class="fix-form" id="appcat-add"><label>Program<input name="app" placeholder="erp.exe" required maxlength="100"></label><label>Kind' + sel('', 'business').replace(' data-appcat=""', ' name="cat"') +
      '</label><button class="btn ghost" type="submit">' + icon('plus') + 'Add</button></form><p class="form-error" id="appcat-err" hidden></p></div>' +
      (rows ? '<div class="table-wrap"><table><thead><tr><th>Program</th><th>In front, 14 days</th><th>PCs</th><th>Kind</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<div class="card-body"><p class="empty">No programs reported yet.</p></div>'),
      unknown ? '<span class="badge b-warn">' + esc(num(unknown)) + ' unknown</span>' : null, 'appcat');
    const err = document.getElementById('appcat-err');
    const put = async function (app, category) {
      err.hidden = true;
      try { await api('/api/appcat', { method: 'PUT', body: { app: app, category: category } }); await drawAppCat(slot); } catch (e) { err.textContent = e.message; err.hidden = false; }
    };
    if (ME.role !== 'admin') slot.querySelectorAll('select, button, input').forEach(function (el) { el.disabled = true; });
    slot.querySelectorAll('[data-appcat]').forEach(function (s2) { s2.addEventListener('change', function () { put(s2.dataset.appcat, s2.value); }); });
    slot.querySelectorAll('[data-appreset]').forEach(function (b) { b.addEventListener('click', function () { put(b.dataset.appreset, ''); }); });
    const f = document.getElementById('appcat-add');
    f.addEventListener('submit', function (ev) { ev.preventDefault(); put(f.app.value.trim(), f.cat.value); });
  }
  async function drawExtension(body) {
    let x, pg;
    try { x = await api('/api/ext'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    try { pg = x.enabled ? await api('/api/ext/pages?hours=24') : null; } catch (e) { pg = null; }
    const hero = '<div class="ex-hero"><div class="ex-browser"><div class="ex-tabs"><span class="ex-dot"></span><span class="ex-dot"></span><span class="ex-dot"></span>' +
      '<span class="ex-tab on">Quarterly report</span><span class="ex-tab">Supplier portal</span></div><div class="ex-bar">' + icon('lock') + '<span>example.com/reports/q3</span></div>' +
      '<div class="ex-page"><span class="ex-line w60"></span><span class="ex-line w80"></span><span class="ex-line w40"></span><span class="ex-click"></span></div></div>' +
      '<div class="ex-flow"><span class="ex-pulse"></span><span class="ex-pulse d2"></span><span class="ex-pulse d3"></span></div>' +
      '<div class="ex-box">' + icon('shield') + '<b>This box</b><span>Page · how it was opened · time in front</span></div></div>';
    const sends = '<div class="grid two ex-what"><div><h3>' + icon('check') + 'Sent</h3><ul><li>Each page opened in a tab, with its title</li>' +
      '<li>How: a clicked link, typed address, bookmark, search, back/forward, reload</li><li>How long it was in front, with someone at the keyboard</li>' +
      '<li>Words searched for on Google, Bing, YouTube and other search sites (unless turned off below)</li>' +
      '<li>The Windows user and computer names (with the optional step 3)</li><li>Which browser (Chrome or Edge)</li></ul></div><div><h3>' + icon('x') + 'Never sent</h3><ul><li>What is on the page</li><li>Anything typed into pages, passwords, cookies</li>' +
      '<li>Background loads, ads and trackers</li><li>The part of the address after "?" (unless turned on below)</li></ul></div></div>';
    const cert = x.cert.self_signed ? '<p class="form-warn">' + icon('alert') + '<span>This box uses its own certificate, which the PCs do not trust, so the browsers ' +
      'will not download the extension or send it anything. Give the box a trusted certificate first (<a href="#/status">Status, Certificate</a>: ' +
      'Let\'s Encrypt, or one from your own certificate authority).</span></p>' : '';
    let on = '';
    if (x.enabled && x.id) {
      const steps = [
        ['Download the policy', 'The settings for Chrome and Edge as a registry file: <a class="btn ghost small-btn" href="/api/ext/policy.reg?browser=both" download>' + icon('download') +
          'Chrome and Edge</a> <a class="link-btn" href="/api/ext/policy.reg?browser=chrome" download>Chrome only</a> · <a class="link-btn" href="/api/ext/policy.reg?browser=edge" download>Edge only</a>'],
        ['Put it in a Group Policy', 'Group Policy Management: a GPO linked to the computers, Computer Configuration, Preferences, Windows Settings, Registry: ' +
          'add the keys from the file (or, with the Chrome and Edge templates: "Configure the list of force-installed apps and extensions" = <span class="mono">' +
          esc(x.id + ';' + x.update_url) + '</span>, and the token under the extension\'s own policy).'],
        ['Optional: user and computer names', 'In the same GPO, add two more Registry <i>preferences</i> so each PC fills in its own names ' +
          '(the file\'s last lines list them): Computer Configuration, value <span class="mono">computer</span> = <span class="mono">%ComputerName%</span>; ' +
          'User Configuration (a GPO linked to the users), value <span class="mono">user</span> = <span class="mono">%LogonUser%</span>, under ' +
          '<span class="mono">…\\3rdparty\\extensions\\' + esc(x.id) + '\\policy</span>. These names are shown; policy groups still come from the domain controller.'],
        ['Check one PC', 'Run <span class="mono">gpupdate /force</span>, restart the browser, then open <span class="mono">chrome://policy</span> or ' +
          '<span class="mono">edge://policy</span> and <span class="mono">chrome://extensions</span>. It shows in the list below within a couple of minutes.'],
      ];
      on = '<dl class="kv ex-kv"><dt>Extension</dt><dd><span class="mono">' + esc(x.id) + '</span> <span class="muted small">version ' + esc(x.version) + '</span></dd>' +
        '<dt>Downloads from</dt><dd class="mono">' + esc(x.update_url) + '</dd><dt>Key for reports</dt><dd><span class="mono ex-token">' + esc(x.token) + '</span> ' +
        '<button type="button" class="link-btn" id="ex-newkey">New key</button></dd></dl>' + cert +
        '<ol class="ex-steps">' + steps.map(function (s, i) { return '<li><span class="ex-n">' + (i + 1) + '</span><div><b>' + s[0] + '</b><p>' + s[1] + '</p></div></li>'; }).join('') + '</ol>' +
        '<p class="hint">Changed a tick above? Save, then download the policy again and update the GPO: the ticks are part of the file.</p>';
      const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
      on += '<div class="ex-away"><h3>' + icon('globe') + 'Away from the office' + helpTip('away') + '</h3>' +
        '<p>Laptops block and report from anywhere. Reports go to the box\'s public name: inside, that name leads to this box; outside, the firewall forwards one port ' +
        'to this box\'s port <b>' + esc(String(x.away_port)) + '</b>, where only the extension is answered (never this web interface).</p>' +
        '<div class="ex-form"><label class="check"><input type="checkbox" id="ex-block"' + (x.away_block ? ' checked' : '') + '> Block while away: ' +
          'the extension blocks in the browser, with this box\'s block page <span class="muted small">(in the office it does nothing: the box filters)</span></label>' +
          (x.away_block ? '<label>What it blocks away<select id="ex-scope"><option value="group">Everything the laptop\'s group blocks</option>' +
            '<option value="security"' + (x.away_scope === 'security' ? ' selected' : '') + '>Only security threats (malware, phishing, cryptojacking)</option></select></label>' : '') +
          (x.away_block && x.away_filter ? '<p class="muted small ex-filter">' + (x.away_filter.filter_error ? '<span class="bad">' + esc(x.away_filter.filter_error) + '</span>'
            : x.away_filter.filter_t ? 'Copy of the category lists for laptops: ' + esc(num(x.away_filter.filter_names)) + ' sites, ' + esc(bytes(x.away_filter.filter_bytes)) +
              ', made ' + esc(ago(x.away_filter.filter_t)) + '. Laptops fetch it again only when it changes.'
            : 'Making the copy of the category lists for laptops (a few minutes)...') + '</p>' : '') +
        '<label>Away address <span class="muted small">(empty: not used)</span><input id="ex-away" value="' + esc(x.away || '') + '" placeholder="https://filter.example.com:' + esc(String(x.away_port)) + '"></label>' +
        '<label>Reports while away<select id="ex-ar"><option value="always">All the time</option><option value="work">Only in working hours</option>' +
        '<option value="off">Never (keep them on the laptop until it is back)</option></select></label>' +
        '<div class="ex-hours" id="ex-hours"><span class="ex-days">' + DAYS.map(function (n, i) {
          return '<label class="check"><input type="checkbox" data-day="' + i + '"' + (x.work_days.indexOf(i) >= 0 ? ' checked' : '') + '> ' + n + '</label>';
        }).join('') + '</span><label>From<input type="time" id="ex-from" value="' + esc(x.work_from) + '"></label><label>To<input type="time" id="ex-to" value="' + esc(x.work_to) + '"></label>' +
        '<span class="muted small">the box\'s time zone</span></div>' +
        '<button type="button" class="btn ghost" id="ex-save2">Save</button></div>' +
        (x.away ? '<ol class="ex-steps"><li><span class="ex-n">1</span><div><b>Firewall</b><p>Forward TCP <span class="mono">' + esc(awayPort(x.away)) +
          '</span> from the internet to this box\'s port <span class="mono">' + esc(String(x.away_port)) + '</span>, with source NAT off, so the box sees where reports come from.</p></div></li>' +
          '<li><span class="ex-n">2</span><div><b>Name and certificate</b><p>Public DNS for <span class="mono">' + esc(awayHost(x.away)) + '</span> points to the firewall, inside DNS to this box; ' +
          'the box\'s certificate must cover that name (Status, Certificate).</p></div></li>' +
          '<li><span class="ex-n">3</span><div><b>Policy</b><p>Download the policy again and update the GPO: browsers now fetch updates from the away address, ' +
          'so a laptop that stays away keeps getting new versions. Each laptop picks it up the next time it is in the office or on the VPN; ' +
          'one that never comes back cannot be reached until it does.</p></div></li></ol>' : '') + '</div>';
    }
    const admin = ME.role === 'admin';
    const devs = x.devices.length ? '<div class="table-wrap"><table><thead><tr><th>Computer</th><th>Signed in</th><th>Browser</th><th>Last report</th>' +
      '<th>Away</th><th class="num">Pages</th><th class="num">Searches</th><th class="num">In front</th>' + (admin ? '<th></th>' : '') + '</tr></thead><tbody>' + x.devices.map(function (d) {
        const nm = d.computer || d.name;
        const away = d.off ? '<span class="badge b-bad" title="Its key is turned off: nothing it sends is taken">Turned off</span>'
          : d.away_last ? '<span class="badge b-info" title="Last report from outside the office">' + icon('globe') + esc(ago(d.away_last)) + '</span>' : '<span class="muted">–</span>';
        const btn = !admin || !d.install || !(d.keyed || d.off) ? '' : '<button type="button" class="btn ghost small-btn" data-ex-off="' + esc(d.install) + '" data-off="' + (d.off ? '0' : '1') + '"' +
          ' data-name="' + esc(nm || d.ip || 'this browser') + '">' + (d.off ? 'Turn on' : 'Turn off') + '</button>';
        return '<tr><td>' + (d.ip ? '<a href="#/device?ip=' + encodeURIComponent(d.ip) + '">' + esc(nm || d.ip) + '</a>' : esc(nm || 'Not seen in the office yet')) +
          (nm && d.ip ? ' <span class="muted small mono">' + esc(d.ip) + '</span>' : '') +
          '</td><td>' + esc(d.said_user || d.user || '–') + (d.said_user ? '' : (d.user ? ' <span class="muted small" title="From the domain controller sign-ins">(DC)</span>' : '')) + '</td><td>' + esc(d.browser || '') + ' <span class="muted small">' + esc(d.version || '') + '</span></td><td>' + esc(ago(d.last)) +
          '</td><td>' + away + '</td><td class="num">' + esc(num(d.pages)) + '</td><td class="num">' + esc(num(d.searches || 0)) + '</td><td class="num">' + esc(duration(d.secs)) + '</td>' +
          (admin ? '<td class="actions">' + btn + '</td>' : '') + '</tr>';
      }).join('') + '</tbody></table></div>' : (x.enabled ? '<p class="muted pad">No browser has reported yet.</p>' : '');
    const pages = pg ? extPagesCard(pg, true, 'Pages opened, last 24 hours') : '';
    body.innerHTML = '<div class="stack">' + card('teal', 'puzzle', 'Browser extension', '<div class="card-body">' + hero +
      '<p>An extension for Chrome and Edge, put on the PCs by Group Policy. The network only sees site names and a lot of background traffic; the browser ' +
      'knows which pages a person actually opened, how, and how long they looked at them.</p>' + sends +
      '<label class="id-switch"><span>Build and offer the extension</span><input type="checkbox" class="switch" id="ex-on"' + (x.enabled ? ' checked' : '') + '></label>' +
      '<div class="ex-form"><label>The address PCs use for this box<input id="ex-box" value="' + esc(x.box || x.suggested_box) + '" placeholder="https://filter.example.org:8443"></label>' +
      '<label class="check"><input type="checkbox" id="ex-s"' + (x.send_searches ? ' checked' : '') + '> Send the words searched for on search sites (Searches page and alerts)</label>' +
      '<label class="check"><input type="checkbox" id="ex-q"' + (x.send_query ? ' checked' : '') + '> Also send the part of every address after "?" (ids, form values)</label>' +
      '<label class="check"><input type="checkbox" id="ex-doh"' + (x.doh_off ? ' checked' : '') + '> Turn off the browsers\' own DNS over HTTPS and Encrypted Client Hello ' +
        '<span class="muted small">(they hide sites from this box)</span></label>' +
      '<label class="check"><input type="checkbox" id="ex-priv"' + (x.private_off ? ' checked' : '') + '> Turn off private windows ' +
        '<span class="muted small">(Incognito, InPrivate: the extension does not run there)</span></label>' +
      (x.enabled ? '<button type="button" class="btn ghost" id="ex-save">Save</button>' : '') + '</div>' + (x.enabled ? on : cert) +
      '<p class="form-error" id="ex-err" hidden></p>' + devs + '</div>', null, 'extension') + pages + '</div>';
    sizeExtBars(body);
    const err = function (m) { const e = document.getElementById('ex-err'); e.textContent = m || ''; e.hidden = !m; };
    const save = async function (enabled) {
      err('');
      const v = function (id, d) { const e = document.getElementById(id); return e ? e.value.trim() : d; };
      const days = Array.prototype.map.call(body.querySelectorAll('[data-day]:checked'), function (c) { return Number(c.dataset.day); });
      try { await api('/api/ext/settings', { method: 'PUT', body: { enabled: enabled, box: document.getElementById('ex-box').value.trim(), send_query: document.getElementById('ex-q').checked,
        send_searches: document.getElementById('ex-s').checked, doh_off: document.getElementById('ex-doh').checked, private_off: document.getElementById('ex-priv').checked,
        away: v('ex-away', x.away || ''), away_report: v('ex-ar', x.away_report), work_days: body.querySelector('[data-day]') ? days : x.work_days,
        work_from: v('ex-from', x.work_from), work_to: v('ex-to', x.work_to),
        away_block: document.getElementById('ex-block') ? document.getElementById('ex-block').checked : x.away_block,
        away_scope: v('ex-scope', x.away_scope || 'group') } }); }
      catch (e) { err(e.message); return false; }
      drawExtension(body); return true;
    };
    document.getElementById('ex-on').addEventListener('change', async function (ev) {
      if (!ev.target.checked && !confirm('Stop offering the extension? Browsers that have it stop reporting.')) { ev.target.checked = true; return; }
      if (!(await save(ev.target.checked))) ev.target.checked = !ev.target.checked;
    });
    const sv = document.getElementById('ex-save'); if (sv) sv.addEventListener('click', function () { save(true); });
    const sv2 = document.getElementById('ex-save2'); if (sv2) sv2.addEventListener('click', function () { save(true); });
    const ar = document.getElementById('ex-ar');
    if (ar) {
      ar.value = x.away_report;
      const hrs = function () { document.getElementById('ex-hours').hidden = ar.value !== 'work'; };
      ar.addEventListener('change', hrs); hrs();
    }
    body.querySelectorAll('[data-ex-off]').forEach(function (b) {
      b.addEventListener('click', async function () {
        const off = b.dataset.off === '1';
        if (off && !confirm('Turn off ' + b.dataset.name + '? Nothing it sends is taken any more, in the office or away. (Turn it on again here.)')) return;
        try { await api('/api/ext/installs/' + encodeURIComponent(b.dataset.exOff), { method: 'PUT', body: { off: off } }); } catch (e) { err(e.message); return; }
        drawExtension(body);
      });
    });
    const nk = document.getElementById('ex-newkey');
    if (nk) nk.addEventListener('click', async function () {
      if (!confirm('Make a new key? Browsers stop reporting until the PCs get the updated policy (download it again).')) return;
      try { await api('/api/ext/token', { method: 'POST' }); } catch (e) { err(e.message); return; }
      drawExtension(body);
    });
  }
  // Phone app (phone.py): administrators' phones get a notification for each new access request and answer it there.
  async function drawPhone(body, pair) {
    let x;
    try { x = await api('/api/phone/phones'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const base = (x.box || location.origin).replace(/\/$/, '');
    const add = pair ? '<div class="ph-pair"><div class="qr-box">' + QR.svg(base + '/phone/#pair=' + pair.code, 208) + '</div><div>' +
      '<ol class="steps"><li>On the phone (Android, with Chrome), connect to the office Wi-Fi or the VPN.</li>' +
      '<li>Scan this code with the phone\'s camera and open the link. Tap <b>Set up</b>, then <b>Turn on</b> notifications.</li>' +
      '<li>In Chrome\'s menu, <b>Add to Home screen</b> (or <b>Install app</b>): it then opens like an app.</li></ol>' +
      '<p class="muted small">The code works once, for 10 minutes, and makes the phone answer requests as <b>' + esc(ME.user) + '</b>. ' +
      'Opens <span class="mono">' + esc(base) + '/phone/</span>: the phone must trust the box\'s certificate (Status, Certificate).</p>' +
      '<button type="button" class="btn ghost" id="ph-done">Done</button></div></div>'
      : '<div class="btn-row"><button type="button" class="btn" id="ph-add">' + icon('plus') + 'Add a phone</button></div>';
    const list = x.phones.length ? '<div class="table-wrap"><table><thead><tr><th>Phone</th><th>Answers as</th><th>Notifications</th><th>Last seen</th><th></th></tr></thead><tbody>' +
      x.phones.map(function (p) {
        return '<tr><td>' + icon('phone') + ' ' + esc(p.name) + '</td><td>' + esc(p.user) + '</td><td>' +
          (p.push ? '<span class="badge b-ok">On</span>' : '<span class="badge b-plain">Not yet</span>') + '</td><td>' + esc(p.last ? ago(p.last) : '') +
          '</td><td class="actions">' + (p.push ? '<button type="button" class="btn ghost small-btn" data-ph-test="' + esc(p.id) + '">' + icon('send') + 'Test</button> ' : '') +
          '<button type="button" class="btn ghost small-btn" data-ph-rm="' + esc(p.id) + '" data-name="' + esc(p.name) + '">' + icon('x') + 'Remove</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="empty">No phones yet.</p>';
    const away = '<div class="ex-form"><label class="check"><input type="checkbox" id="ph-away"' + (x.away ? ' checked' : '') + '> Answer away from the office too, without the VPN, ' +
      'through the away port' + (x.away_address ? ': <span class="mono">' + esc(x.away_address) + '</span>' : '') + '</label>' +
      '<p class="muted small">Off: phones answer only on the office Wi-Fi or the VPN, and the away port refuses them even when the firewall forwards it. ' +
      'On: a phone with its own key may also see the waiting requests and answer them there (nothing else of this web interface). ' +
      (x.away_address ? '' : '<span class="bad">Needs the away address first (Settings, Browser extension).</span>') + '</p></div>';
    const assist = '<div class="ex-form"><label class="check"><input type="checkbox" id="ph-assist"' + (x.assistant ? ' checked' : '') +
      '> Ask the Assistant from the phone</label>' +
      '<p class="muted small">Adds <b>Ask the Assistant</b> to the app, and <b>Ask about this</b> on each request and alert, to look into a person, ' +
      'a device or anything else on the network before deciding. Questions are asked as the phone\u2019s administrator and go in the Admin log, ' +
      'marked with the phone\u2019s name. Only on the office Wi-Fi or the VPN: never through the away port. Uses the ' +
      '<a href="#/assistant">Assistant</a>\u2019s own settings (it must be on).</p></div>';
    body.innerHTML = '<div class="grid">' + card('blue', 'phone', 'Phone app', '<div class="pad">' +
      '<p>Each new access request shows on the phone as a notification with <b>Allow</b> and <b>Decline</b>; the app lists them with Allow for an hour or for today too. ' +
      'Alerts come too (critical ones unless the phone asks for more), with <b>Quarantine</b> (the device waits in the group new devices wait in), <b>Block site</b> (for every group) and <b>Handled</b>. ' +
      'It is this box\'s own page installed as an app: nothing from a store. The notification only says "something new" through the phone\'s push service ' +
      '(Google\'s, on Android): the site and the name come from this box.</p>' + add + '</div>', null, 'phone') +
      card('purple', 'list', 'Phones', '<div class="pad">' + list + '<h3 class="ph-h">' + icon('globe') + 'Away from the office</h3>' + away +
        '<h3 class="ph-h">' + icon('message') + 'Assistant</h3>' + assist +
        '<p class="form-error" id="ph-err" hidden></p></div>') + '</div>';
    const err = function (m) { const e = document.getElementById('ph-err'); e.textContent = m || ''; e.hidden = !m; };
    const a = document.getElementById('ph-add');
    if (a) a.addEventListener('click', async function () {
      try { drawPhone(body, await api('/api/phone/pairs', { method: 'POST' })); } catch (e) { err(e.message); }
    });
    const d = document.getElementById('ph-done'); if (d) d.addEventListener('click', function () { drawPhone(body); });
    document.getElementById('ph-away').addEventListener('change', async function (ev) {
      try { await api('/api/phone/settings', { method: 'PUT', body: { away: ev.target.checked } }); } catch (e) { ev.target.checked = !ev.target.checked; err(e.message); return; }
      drawPhone(body);
    });
    document.getElementById('ph-assist').addEventListener('change', async function (ev) {
      try { await api('/api/phone/settings', { method: 'PUT', body: { assistant: ev.target.checked } }); } catch (e) { ev.target.checked = !ev.target.checked; err(e.message); return; }
      drawPhone(body);
    });
    body.querySelectorAll('[data-ph-test]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { const r = await api('/api/phone/phones/' + encodeURIComponent(b.dataset.phTest) + '/test', { method: 'POST' });
          err(r.result === 'sent' ? '' : r.result === 'gone' ? 'That phone turned notifications off: open the app on it to turn them on again.' : 'The push service did not take it: try again later.');
          if (r.result === 'sent') { b.innerHTML = icon('check') + 'Sent'; } else drawPhone(body);
        } catch (e) { err(e.message); }
      });
    });
    body.querySelectorAll('[data-ph-rm]').forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!confirm('Remove ' + b.dataset.name + '? It stops getting notifications and cannot answer any more (a lost phone: remove it here).')) return;
        try { await api('/api/phone/phones/' + encodeURIComponent(b.dataset.phRm), { method: 'DELETE' }); } catch (e) { err(e.message); return; }
        drawPhone(body);
      });
    });
  }
  // Terminal: a root shell on the box (terminal.py). Off by default; password (and two-step code) every time.
  async function drawTerminal(body) {
    let t;
    try { t = await api('/api/terminal'); } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const guards = [['shield', 'Off until turned on'], ['user', 'Administrators only'], ['lock', 'Password' + (t.twostep ? ' and phone code' : '') + ' every time'],
      ['clock', 'Closes after ' + t.idle_minutes + ' min idle'], ['list', 'Every open and close in the Admin log']];
    const creds = function (id, label) {
      return '<div class="tm-creds"><label>Your password<input type="password" id="' + id + '-pw" autocomplete="current-password"></label>' +
        (t.twostep ? '<label>Code from your phone<input id="' + id + '-code" inputmode="numeric" autocomplete="one-time-code" maxlength="20"></label>' : '') +
        '<button type="button" class="btn" id="' + id + '-go">' + icon('terminal') + label + '</button></div>';
    };
    const shells = t.open.length ? '<div class="table-wrap"><table><thead><tr><th>Open terminals</th><th>From</th><th>Opened</th><th>Idle</th><th></th></tr></thead><tbody>' +
      t.open.map(function (o) {
        return '<tr><td>' + esc(o.user) + (o.mine ? ' <span class="muted small">(you)</span>' : '') + '</td><td class="mono">' + esc(o.ip) + '</td><td>' +
          esc(ago(o.start)) + '</td><td>' + esc(Math.floor(o.idle / 60) + ' min') + '</td><td class="actions"><button type="button" class="btn ghost small-btn" data-tm-close="' +
          esc(o.id) + '">' + icon('x') + 'Close</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '';
    body.innerHTML = '<div class="stack">' + card('purple', 'terminal', 'Web terminal', '<div class="card-body">' +
      '<div class="tm-hero' + (t.enabled ? ' on' : '') + '"><div class="tm-screen"><span class="tm-prompt">root@box:~#</span><span class="tm-cursor"></span></div>' +
      '<div><p>A root shell on this box, in the browser: for the odd job without SSH. Anything typed runs as root, so it is guarded:</p>' +
      '<ul class="tm-guards">' + guards.map(function (g) { return '<li>' + icon(g[0]) + '<span>' + esc(g[1]) + '</span></li>'; }).join('') + '</ul></div></div>' +
      '<label class="id-switch"><span>Allow the web terminal</span><input type="checkbox" class="switch" id="tm-on"' + (t.enabled ? ' checked' : '') + '></label>' +
      (t.enabled && t.by ? '<p class="hint">Turned on by ' + esc(t.by) + ' ' + esc(ago(t.t)) + '. Turn it off when you are done; that also closes open terminals.</p>' : '') +
      '<div id="tm-turn-on" hidden><p class="hint">Turning it on needs your password' + (t.twostep ? ' and phone code' : '') + '.</p>' + creds('tm-en', 'Turn on') + '</div>' +
      (t.enabled ? '<h3 class="tm-h">Open a terminal</h3>' + creds('tm-op', 'Open terminal') +
        '<p class="hint">At most ' + t.max_open + ' at once, each for up to ' + t.max_hours + ' hours. Closing the page closes the shell.</p>' : '') +
      '<p class="form-error" id="tm-err" hidden></p>' + shells + '</div>', null, 'terminal') +
      '<div id="tm-frame-card" hidden></div></div>';
    const err = function (m) { const e = document.getElementById('tm-err'); e.textContent = m || ''; e.hidden = !m; };
    const val = function (id) { const e = document.getElementById(id); return e ? e.value : ''; };
    const needCode = function (e, id) { if (e.status === 428) { const c = document.getElementById(id + '-code'); if (c) c.focus(); } };
    document.getElementById('tm-on').addEventListener('change', async function (ev) {
      err('');
      if (ev.target.checked) { ev.target.checked = false; document.getElementById('tm-turn-on').hidden = false; document.getElementById('tm-en-pw').focus(); return; }
      if (!confirm('Turn the web terminal off? Open terminals close.')) { ev.target.checked = true; return; }
      try { await api('/api/terminal/settings', { method: 'PUT', body: { enabled: false } }); } catch (e) { err(e.message); ev.target.checked = true; return; }
      drawTerminal(body);
    });
    const go = function (id, fn) { const b = document.getElementById(id + '-go'); if (!b) return;
      b.addEventListener('click', fn);
      [id + '-pw', id + '-code'].forEach(function (f) { const el = document.getElementById(f);
        if (el) el.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); fn(); } }); }); };
    go('tm-en', async function () {
      err('');
      try { await api('/api/terminal/settings', { method: 'PUT', body: { enabled: true, password: val('tm-en-pw'), code: val('tm-en-code') } }); }
      catch (e) { err(e.message); needCode(e, 'tm-en'); return; }
      drawTerminal(body);
    });
    go('tm-op', async function () {
      err('');
      let r;
      try { r = await api('/api/terminal/open', { method: 'POST', body: { password: val('tm-op-pw'), code: val('tm-op-code') } }); }
      catch (e) { err(e.message); needCode(e, 'tm-op'); return; }
      document.getElementById('tm-op-pw').value = '';
      const c = document.getElementById('tm-op-code'); if (c) c.value = '';
      const fc = document.getElementById('tm-frame-card');
      fc.hidden = false;
      fc.innerHTML = card('green', 'terminal', 'Terminal', '<iframe class="tm-frame" id="tm-frame" title="Terminal" allow="fullscreen" src="/terminal#t=' +
        encodeURIComponent(r.ticket) + '&idle=' + t.idle_minutes + '"></iframe><div class="btn-row pad"><button type="button" class="btn ghost" id="tm-full">' +
        icon('maximize') + 'Full screen</button><button type="button" class="btn ghost" id="tm-shut">' + icon('x') + 'Close terminal</button></div>', null, null);
      document.getElementById('tm-full').addEventListener('click', function () { const f = document.getElementById('tm-frame'); if (f.requestFullscreen) f.requestFullscreen(); });
      document.getElementById('tm-shut').addEventListener('click', function () { fc.innerHTML = ''; fc.hidden = true; setTimeout(function () { drawTerminal(body); }, 800); });
      fc.scrollIntoView({ behavior: 'smooth', block: 'start' });
      setTimeout(function () { const f = document.getElementById('tm-frame'); if (f) f.focus(); }, 300);
    });
    document.querySelectorAll('[data-tm-close]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await api('/api/terminal/close', { method: 'POST', body: { id: b.dataset.tmClose } }); } catch (e) { err(e.message); return; }
        setTimeout(function () { drawTerminal(body); }, 500);
      });
    });
  }
  async function draw() {
    const body = document.getElementById('st-body');
    if (tab === 'network') await drawNet(body); else if (tab === 'web') await drawWeb(body);
    else if (tab === 'sites') await drawSites(body);
    else if (tab === 'updates') await drawUpdates(body);
    else if (tab === 'terminal') await drawTerminal(body);
    else if (tab === 'extension') await drawExtension(body);
    else if (tab === 'agent') await drawAgent(body);
    else if (tab === 'phone') await drawPhone(body);
    else if (tab === 'directory') await drawDir(body); else if (tab === 'vpn') await drawVpn(body); else if (tab === 'elk') await drawElk(body); else if (tab === 'language') await drawLang(body);
    else if (tab === 'lansweeper') await drawLansweeper(body);
    else if (tab === 'proxy') await drawProxy(body); else if (tab === 'inspection') await drawInspect(body);
    else await drawTime(body);
  }
  await draw();
}
// a network change waiting to be kept: a banner on every page with a countdown
let NET_PENDING = null;
async function netBanner() {
  let pend;
  try { pend = await api('/api/settings/pending', { noRedirect: true }); } catch (e) { return; }
  const p = pend.network || pend.web;
  const kind = pend.network ? 'network' : 'web';
  NET_PENDING = p ? { until: Date.now() + p.left * 1000 } : null;
  let el = document.getElementById('net-banner');
  if (!NET_PENDING) { if (el) el.remove(); clearInterval(netBanner._t); return; }
  if (!el) {
    el = document.createElement('div');
    el.id = 'net-banner';
    el.className = 'net-banner';
    document.body.appendChild(el);
  }
  const admin = ME.role === 'admin';
  const what = kind === 'network'
    ? '<b>New network settings are on trial.</b> ' + esc(p.iface) + ' is now ' + esc(p.now || (p.new && p.new.address) || 'on DHCP') +
      '. Keep them, or the box goes back to ' + esc((p.before && p.before.address || '').split('/')[0] || 'the old settings')
    : '<b>The new web interface port is on trial.</b> It is now ' + esc(p.port) + '. Keep it, or it goes back to ' + esc(p.old);
  el.innerHTML = icon('alert') + '<span>' + what + ' in <b id="net-left"></b>.</span>' +
    (admin ? '<button class="btn" id="net-keep">Keep</button><button class="btn ghost" id="net-undo">Undo now</button>' : '');
  const tick = function () {
    const s = Math.max(0, Math.round((NET_PENDING.until - Date.now()) / 1000));
    const l = document.getElementById('net-left'); if (l) l.textContent = Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
  };
  tick(); clearInterval(netBanner._t); netBanner._t = setInterval(tick, 1000);
  if (admin) {
    const base = kind === 'network' ? '/api/settings/network' : '/api/settings/web';
    document.getElementById('net-keep').addEventListener('click', async function () {
      try { await api(base + '/keep', { method: 'POST' }); clearInterval(netBanner._t); el.remove(); NET_PENDING = null;
        if (location.hash.indexOf('#/settings') === 0) route(); } catch (e) { alert(e.message); }
    });
    document.getElementById('net-undo').addEventListener('click', async function () {
      if (!confirm('Go back to the old settings now? This page will lose its connection.')) return;
      try { await api(base + '/undo', { method: 'POST' }); } catch (e) { alert(e.message); }
    });
  }
}

// ---- "Why?": every step the filter takes for a device and a site ----
function whySummary(e) {
  const a = (ACTIONS[e.action] || [e.action])[0];
  return a + (e.category ? ' · ' + catName(e.category) : '') + (e.group ? ' · policy ' + e.group : '') +
    '. Click for every step.';
}
function whyBtn(client, site, e) {
  return '<button type="button" class="icon-btn small why-btn" data-why-client="' + esc(client) + '" data-why-site="' +
    esc(site) + '"' + (e ? ' data-why-then="' + esc(JSON.stringify({ t: e.t, action: e.action, category: e.category || '',
      group: e.group || '' })) + '" title="' + esc(whySummary(e)) + '"' : ' title="Why?"') + ' aria-label="Why?">' +
    icon('search') + '</button>';
}
function wireWhy(root) {
  root.querySelectorAll('[data-why-client]').forEach(function (b) {
    b.addEventListener('click', function () {
      showWhy(b.dataset.whyClient, b.dataset.whySite, b.dataset.whyThen ? JSON.parse(b.dataset.whyThen) : null);
    });
  });
}
function lineOf(n, what) { return n ? ' (line ' + num(n) + ' of ' + what + ')' : ''; }
function whyStep(cls, title, body) {
  const ic = { pass: 'check', stop: 'ban', off: 'eyeoff', info: 'info', ok: 'check' }[cls] || 'info';
  return '<li class="t-' + cls + '"><span class="t-dot">' + icon(ic) + '</span><div><b>' + esc(title) + '</b>' +
    '<div class="t-body">' + body + '</div></div></li>';
}
function whyHtml(d, then) {
  const site = '<span class="mono">' + esc(d.name) + '</span>';
  const grp = d.group ? '<b>' + esc(d.group) + '</b>' : '';
  const out = [];
  const w = d.who || {};
  // 1. the device
  out.push(whyStep('info', 'Device', esc(d.device ? d.device + ' (' + d.client + ')' : d.client) + '. ' +
    (w.user ? 'Signed in: <b>' + esc(w.user) + '</b>' + (w.user_groups.length ? ' (AD groups: ' +
      esc(w.user_groups.slice(0, 8).join(', ')) + (w.user_groups.length > 8 ? '…' : '') + ')' : '') + '.'
      : 'Not signed in (no domain sign-in seen for this address).') +
    (w.names && w.names.length ? ' Names: ' + esc(w.names.slice(0, 4).join(', ')) + '.' : '')));
  // 2. which policy group, and why
  let g;
  const others = (w.groups || []).filter(function (x) { return x.group !== d.group; }).map(function (x) {
    const why = !x.ad_match.length && !x.name_match
      ? (x.ad_groups.length && !w.user ? 'not signed in' : x.ad_groups.length && !x.device_names.length ? 'not in its AD groups'
        : x.device_names.length && !x.ad_groups.length ? 'no name matching ' + x.device_names.join(', ') : 'no match')
      : !x.within ? 'matches, but the group does not apply on this network'
        : x.chosen ? 'matches; the filter takes this up within 30 seconds' : 'matches, but an earlier group comes first';
    return esc(x.group) + ': ' + esc(why);
  });
  if (d.through) {
    g = whyStep('stop', 'Passing through: ' + d.through, 'This address is ' + (d.through_site ? 'at another site' : 'on the Don\'t filter list') +
      ' (<a href="#/settings?tab=sites">Settings, Sites</a>), so it is never filtered. Its lookups are listed in Activity under ' +
      '<i>Show traffic passing through</i>.');
  } else if (!d.group) {
    g = whyStep('stop', 'Policy group', 'No group covers this address, so it is not filtered.');
  } else if (d.kind === 'iot' || w.iot) {
    g = whyStep('pass', 'Policy group: ' + d.group, 'This device is <b>marked as IoT</b> on the Devices page (by its network card, ' +
      'so it stays marked when its address changes). IoT devices get no content filtering and are never asked to sign in; ' +
      'the security categories stay blocked and everything is logged.');
  } else if (w.waiting && w.waiting === d.group) {
    g = whyStep('pass', 'Policy group: ' + d.group, 'This is a <b>new device waiting to be let in</b> (Devices page, New devices ' +
      'wait), so it is in ' + esc(d.group) + ' whoever signs in at it. Let it in, or say what it is, on its page.');
  } else if (d.how === 'assigned') {
    const c = (w.groups || []).filter(function (x) { return x.group === d.group; })[0];
    const because = c && c.ad_match.length ? 'the signed-in user is in AD group <b>' + esc(c.ad_match[0]) + '</b>'
      : c && c.name_match ? (w.names_by === 'saved' ? 'the saved name' : 'the name in the domain') + ' <span class="mono">' +
        esc(c.name_match[0]) + '</span> matches <span class="mono">' +
        esc(c.name_match[1]) + '</span>' : 'of who it is (the assignment is refreshed every 30 seconds)';
    g = whyStep('pass', 'Policy group: ' + d.group, 'Chosen by who: ' + because + '.' +
      (c && c.limited ? ' The group is limited to some networks, and this address is inside them.' : ''));
  } else {
    const s = d.subnets || [];
    g = whyStep('pass', 'Policy group: ' + d.group, 'By address: <span class="mono">' + esc(s[0] ? s[0].subnet : '') +
      '</span> is the most specific match' + (s.length > 1 ? ' (also inside: ' + s.slice(1, 4).map(function (x) {
        return esc(x.group) + ' <span class="mono">' + esc(x.subnet) + '</span>';
      }).join(', ') + ')' : '') + '.');
  }
  out.push(g);
  if (others.length) out.push(whyStep('off', 'Groups chosen by who, not used', others.join('<br>')));
  // 3. the checks, in the filter's order
  (d.steps || []).forEach(function (st) {
    const at = st.entry && st.entry !== d.name ? ' as <span class="mono">' + esc(st.entry) + '</span>' : '';
    const parent = st.entry && st.entry !== d.name ? ' The entry is a parent domain, so every name under it counts.' : '';
    if (st.step === 'allow') {
      out.push(st.result === 'stop'
        ? whyStep('ok', 'Always allow', 'On this group’s Always allow list' + at + lineOf(st.line, 'the list') +
          '. Allowed; nothing else is checked.' + parent)
        : whyStep('pass', 'Always allow', 'Not on this group’s list.'));
    } else if (st.step === 'deny') {
      out.push(st.result === 'stop'
        ? whyStep('stop', 'Always block', 'On this group’s Always block list' + at + lineOf(st.line, 'the list') + '. Blocked.' + parent)
        : whyStep('pass', 'Always block', 'Not on this group’s list.'));
    } else if (st.step === 'doh') {
      out.push(st.result === 'off' ? whyStep('off', 'Filter bypass (encrypted DNS)', 'Off for ' + grp + '.')
        : st.result === 'stop' ? whyStep('stop', 'Filter bypass (encrypted DNS)', site + ' is an encrypted DNS server' + at +
          (st.source === 'built-in list' ? ' (built-in list)' : lineOf(st.line, 'the Encrypted DNS list')) +
          '. Blocked: devices could use it to go around the filter.')
        : whyStep('pass', 'Filter bypass (encrypted DNS)', 'Not an encrypted DNS server.'));
    } else if (st.step === 'categories') {
      const sec = SECURITY_CATS.indexOf(st.category) >= 0;
      const title = sec ? 'Security check' : 'Content categories';
      const schedNote = (st.schedules || []).length ? ' Schedules on now: <b>' + esc(st.schedules.join(', ')) + '</b>.' : '';
      if (!st.category) {
        out.push(whyStep('pass', 'Security and content categories', st.corrected ? 'In no category: <b>corrected</b> by an administrator (<a href="#/status?fix=' +
          encodeURIComponent(d.name) + '">Category corrections</a>).' : 'Not in any category list.'));
      } else {
        const fix = st.corrected ? ' <b>Corrected</b> by an administrator (<a href="#/status?fix=' + encodeURIComponent(d.name) + '">Category corrections</a>).'
          : (!sec && ME.role === 'admin' ? ' <a href="#/status?fix=' + encodeURIComponent(d.name) + '">Wrong category?</a>' : '');
        const where = (st.corrected ? 'Put in <b>' : 'Listed in <b>') + esc(catName(st.category)) + '</b>' + at + (st.line && !st.corrected ? ', line ' + num(st.line) +
          ' of that list' : '') + (st.sources && st.sources.length && !st.corrected ? ' (from ' + esc(st.sources.join(', ')) + ')' : '') + '.' + parent + fix;
        out.push(st.result === 'stop'
          ? whyStep('stop', title, where + ' ' + grp + ' blocks ' + esc(catName(st.category)) + ': blocked.' + schedNote)
          : whyStep('pass', title, where + ' ' + grp + ' does not block ' + esc(catName(st.category)) + '.' + schedNote));
      }
    } else if (st.step === 'captive') {
      out.push(whyStep('stop', 'Ask devices to sign in', site + ' is a phone or computer\'s online check, and ' + grp +
        ' asks devices to sign in: it goes to the block page, which sends a device nobody is signed in on to the sign-in page.'));
    } else if (st.step === 'allow_only') {
      out.push(st.local ? whyStep('pass', 'Allow list only', site + ' is a name on your own network: not blocked.')
        : whyStep('stop', 'Allow list only', grp + ' allows only the sites on its Always allow list, and ' + site + ' is not on it: blocked.'));
    } else if (st.step === 'limit') {
      const c = String(st.category || '').replace(/^limit:/, '');
      out.push(whyStep('stop', 'Time and data limits', c === 'all'
        ? 'This device has used up its daily allowance for all traffic: blocked until midnight.'
        : 'This device has used up its daily allowance for <b>' + esc(catName(c)) + '</b>: blocked until midnight.'));
    } else if (st.step === 'app') {
      const nm = esc(APP_NAMES[st.app] || st.app);
      out.push(st.result === 'stop'
        ? (st.protected && !/^app:/.test(d.category || '')
          ? whyStep('ok', 'Apps', site + ' belongs to <b>' + nm + '</b>' + at + ', a protected app: category lists do not block it.')
          : whyStep('stop', 'Apps', site + ' belongs to <b>' + nm + '</b>' + at + '. ' + grp + ' blocks this app: blocked.'))
        : whyStep('pass', 'Apps', site + ' belongs to <b>' + nm + '</b>' + at + '; ' + grp + ' does not block it.'));
    } else if (st.step === 'action') {
      const cn = esc(catName(d.category || ''));
      out.push(st.action === 'monitor'
        ? whyStep('ok', 'This category\u2019s own action', grp + ' sets ' + cn + ' to <b>Monitor</b>: allowed, logged as \u201cMonitored\u201d ' +
          'and shown in reports and alerts.')
        : st.action === 'warn'
          ? whyStep('info', 'This category\u2019s setting', grp + ' sets ' + cn + ' to <b>Warn</b>.')
          : whyStep('stop', 'This category\u2019s setting', grp + ' sets ' + cn + ' to <b>Block</b>.'));
    } else if (st.step === 'warn') {
      out.push(whyStep('info', 'Warning page', st.continued ? 'They chose Continue on the warning page, so it is let through for a while.'
          : 'Shows the warning page; they can choose Continue.'));
    }
  });
  const V = { block: ['Blocked', 'b-bad'], warn: ['Warning page', 'b-warn'], passed: ['Allowed (continued)', 'b-serious'],
    allow: ['Allowed', 'b-ok'], allowlisted: ['Allowed (Always allow)', 'b-ok'], monitor: ['Allowed (monitored)', 'b-info'] }[d.verdict] || [d.verdict, 'b-plain'];
  let res = '<span class="badge ' + V[1] + '">' + esc(V[0]) + '</span>' + (d.category ? ' ' + esc(catName(d.category === 'deny-list'
    ? 'Always block' : d.category)) : '');
  if (d.audited) res += '<div class="t-body">Audit only is on: nothing is blocked; it is logged as “Would block”.</div>';
  out.push('<li class="t-result"><span class="t-dot">' + icon('shield') + '</span><div><b>Result</b><div class="t-body">' + res + '</div></div></li>');
  let note = '';
  if (then) {
    const was = then.action === 'block' || then.action === 'warn' || then.action === 'audit';
    const now = d.verdict === 'block' || d.verdict === 'warn';
    if (was !== now || (then.group && then.group !== d.group) || (was && then.category && then.category !== d.category)) {
      note = '<p class="notice">At the time (' + esc(when(then.t)) + ') it was: ' + esc((ACTIONS[then.action] || [then.action])[0]) +
        (then.category ? ', ' + esc(catName(then.category)) : '') + (then.group ? ', policy ' + esc(then.group) : '') +
        '. Settings, lists or the device have changed since; the steps show how it is treated now.</p>';
    }
  }
  const stopped = d.verdict === 'block' || d.verdict === 'warn';
  const stop = (d.steps || []).find(function (x) { return x.result === 'stop'; }) || {};
  const allowBtn = stopped && d.group && ME.role === 'admin' && !/^(limit:|dl:)/.test(d.category || '') ?
    '<div class="btn-row why-allow"><button type="button" class="btn" data-allow-now="' + esc(JSON.stringify({ site: d.name, group: d.group,
      category: d.category || '', entry: stop.entry || '' })) + '">' + icon('check') + 'Allow…</button><span class="hint">Adds it to ' +
      esc(d.group) + '’s Always allow list, after you confirm.</span></div>' : '';
  return '<p class="muted">' + site + ' for ' + esc(d.device || d.client) + ', with today’s settings:</p>' + note +
    '<ol class="trail">' + out.join('') + '</ol>' + allowBtn;
}
// ---- Lansweeper: what the inventory knows about a device ----
function lsAssetHtml(a) {
  const row = function (k, v) { return v ? '<dt>' + esc(k) + '</dt><dd>' + esc(v) + '</dd>' : ''; };
  const day = function (v) { const t = Date.parse(v); return isNaN(t) ? v : new Date(t).toLocaleDateString(...LOC()); };
  const ago2 = function (v) { const t = Date.parse(v); return isNaN(t) ? v : ago(t / 1000); };
  const user = a.user ? (a.user_domain ? a.user_domain + '\\' : '') + a.user : '';
  return '<div class="ls-asset"><div class="ls-head">' + (a.name ? '<a href="' + devSearchHref(a.name) +
    '" title="Find it under Devices"><b>' + esc(a.name) + '</b></a>' : '<b>' + esc(a.key || '?') + '</b>') + (a.type ? ' <span class="badge b-plain">' +
    esc(a.type) + '</span>' : '') + (a.url && /^https:\/\//.test(a.url) ? '<a class="btn ghost small-btn" target="_blank" rel="noopener noreferrer" href="' +
    esc(a.url) + '">' + icon('link') + 'Open in Lansweeper</a>' : '') + '</div><dl class="kv">' +
    row('Make and model', [a.manufacturer, a.model].filter(Boolean).join(' ')) + row('Serial number', a.serial) +
    row('Operating system', [a.os, a.os_version].filter(Boolean).join(' ')) + row('Last user', user) +
    row('Address', [a.ip, a.mac].filter(Boolean).join(' · ')) + row('Domain', a.domain) + row('Description', a.description) +
    row('Location', [a.location, a.department].filter(Boolean).join(' · ')) + row('IP location', a.ip_location) +
    row('Last seen', a.last_seen ? ago2(a.last_seen) : '') + row('Warranty until', a.warranty ? day(a.warranty) : '') + '</dl></div>';
}
// The Devices page, searching for a name (every device, not only those seen lately)
function devSearchHref(name) { return '#/devices?show=&q=' + encodeURIComponent(String(name).split('.')[0]); }
async function lsDeviceCard(slot, ip, mac, name) {
  let r;
  try { r = await api('/api/lansweeper/device?ip=' + encodeURIComponent(ip) + '&mac=' + encodeURIComponent(mac || '') +
    '&name=' + encodeURIComponent(name || '')); } catch (e) { return; }
  if (!r.enabled || !slot.isConnected) return;
  const body = r.error ? '<p class="form-error">' + esc(r.error) + '</p>' : !r.assets.length
    ? '<p class="muted">Lansweeper has no asset with this ' + (mac ? 'network card, ' : '') + 'address' + (name ? ' or name' : '') + '.</p>'
    : r.assets.slice(0, 2).map(lsAssetHtml).join('');
  slot.innerHTML = card('purple', 'link', 'In Lansweeper', '<div class="card-body">' + body + '</div>', null, 'lansweeper');
}
// ---- Check a site for every policy group (Policy page) ----
function siteCheckReason(g, name) {
  const st = (g.steps || []).find(function (x) { return x.result === 'stop'; });
  const at = function (x) { return x.entry && x.entry !== name ? ' as <span class="mono">' + esc(x.entry) + '</span>' : ''; };
  const line = function (x) { return x.line ? ', line ' + num(x.line) : ''; };
  if (st) {
    if (st.step === 'allow') return 'On its Always allow list' + at(st) + line(st);
    if (st.step === 'deny') return 'On its Always block list' + at(st) + line(st);
    if (st.step === 'doh') return 'An encrypted DNS server' + at(st) + ' (a way around the filter)';
    if (st.step === 'app') return (st.protected && !/^app:/.test(g.category || '') ? 'Belongs to a protected app: ' : 'Belongs to a blocked app: ') +
      esc(APP_NAMES[st.app] || st.app);
    if (st.step === 'categories') return 'Listed in <b>' + esc(catName(st.category)) + '</b>' + at(st) + line(st);
    if (st.step === 'allow_only') return 'Allow list only, and it is not on the list';
    if (st.step === 'captive') return 'An online check on a sign-in network';
  }
  const c = (g.steps || []).find(function (x) { return x.step === 'categories' && x.category; });
  if (c) return 'Listed in ' + esc(catName(c.category)) + at(c) + ', which this group does not block';
  return 'Not on any list this group blocks';
}
function siteCheckHtml(r) {
  const V = { block: ['Blocked', 'b-bad'], warn: ['Warning page', 'b-warn'], allow: ['Allowed', 'b-ok'],
    allowlisted: ['Allowed (Always allow)', 'b-ok'], monitor: ['Allowed (monitored)', 'b-info'] };
  const rows = (r.groups || []).map(function (g) {
    const v = V[g.verdict] || [g.verdict, 'b-plain'];
    const stopped = g.verdict === 'block' || g.verdict === 'warn';
    const st = (g.steps || []).find(function (x) { return x.result === 'stop'; }) || {};
    const btn = stopped && ME.role === 'admin' ? '<button type="button" class="btn ghost small-btn" data-allow-now="' +
      esc(JSON.stringify({ site: r.name, group: g.group, category: g.category || '', entry: st.entry || '' })) + '">' + icon('check') +
      'Allow…</button>' : '';
    return '<tr><td><b>' + (g.kind === 'iot' ? icon('plug') + ' ' : '') + esc(g.group) + '</b></td><td><span class="badge ' + v[1] + '">' +
      esc(v[0]) + '</span>' + (g.audited ? ' <span class="muted small">would block (Audit only)</span>' : '') + '</td><td class="wrap">' +
      siteCheckReason(g, r.name) + '</td><td class="num">' + btn + '</td></tr>';
  }).join('');
  return '<div class="table-wrap"><table><thead><tr><th>Group</th><th>Result</th><th>Why</th><th></th></tr></thead><tbody>' + rows +
    '</tbody></table></div><p class="hint pad">For <span class="mono">' + esc(r.name) + '</span> with today’s settings. Time limits ' +
    'and Continue on a warning page depend on the device: check those on the device’s page.</p>';
}
// ---- Allow a blocked site (from "Why?", from a blocked row in Activity, or from the block page's administrator link) ----
const ALLOW_WARN_CATS = ['malware', 'phishing', 'cryptojacking', 'threats'];
function parentOf(site) {
  const p = site.split('.');
  return p.length > 2 ? p.slice(-2).join('.') : '';
}
async function allowPanel(o, done) {
  let groups = [o.group];
  try { groups = (await api('/api/policy')).groups.map(function (g) { return g.name; }); } catch (e) { /* the one we know */ }
  if (o.group && groups.indexOf(o.group) < 0) groups.unshift(o.group);
  const choices = [o.site];
  if (o.entry && choices.indexOf(o.entry) < 0) choices.push(o.entry);
  const par = parentOf(o.site);
  if (par && choices.indexOf(par) < 0) choices.push(par);
  const multi = o.sites && o.sites.length > 1 ? o.sites : null;  // What it needed: allow several at once
  const sec = ALLOW_WARN_CATS.indexOf(o.category) >= 0 || (o.categories || []).some(function (c) { return ALLOW_WARN_CATS.indexOf(c) >= 0; });
  const bg = document.createElement('div');
  bg.id = 'allowpv';
  bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="Allow a site"><div class="card-head">' +
    '<span class="i">' + icon('check') + '</span><h2>Allow a site</h2><button type="button" class="icon-btn why-x" title="Close">' + icon('x') +
    '</button></div><div class="card-body">' +
    (o.category ? '<p class="muted">Blocked as <b>' + esc(catName(o.category === 'deny-list' ? 'Always block' : o.category)) + '</b>' +
      (o.entry ? ', because it matched <span class="mono">' + esc(o.entry) + '</span>' : '') + '.</p>' : '') +
    (sec ? '<p class="notice bad">This is a security category (malware, phishing and the like). Allow it only if you are sure ' +
      'it is a mistake.</p>' : '') +
    (o.category === 'deny-list' ? '<p class="notice">It is on this group’s Always block list: Always allow wins, but you may ' +
      'rather take it off that list on the Policy page.</p>' : '') +
    '<h3 class="sub-head">What to allow</h3>' + (multi ? multi.map(function (c) {
      return '<label class="check-row"><input type="checkbox" data-al-site="' + esc(c) + '" checked> <span class="mono">' + esc(c) + '</span></label>';
    }).join('') : choices.map(function (c, i) {
      return '<label class="check-row"><input type="radio" name="al-site" value="' + esc(c) + '"' + (i === 0 ? ' checked' : '') + '> <span class="mono">' +
        esc(c) + '</span>' + (i === 0 ? ' <span class="muted">(this site and its subdomains)</span>' : c === par ? ' <span class="muted">' +
        '(the whole domain)</span>' : ' <span class="muted">(the entry that matched)</span>') + '</label>';
    }).join('')) +
    '<h3 class="sub-head">For which policy groups</h3>' + groups.map(function (g) {
      return '<label class="check-row"><input type="checkbox" data-al-group="' + esc(g) + '"' + (g === o.group ? ' checked' : '') + '> ' +
        esc(g) + (g === o.group ? ' <span class="muted">(the device’s group)</span>' : '') + '</label>';
    }).join('') +
    '<h3 class="sub-head">For how long' + helpTip('allow_for') + '</h3><label class="al-span">' + spanSelect('id="al-span"') + '</label>' +
    '<p class="hint">It goes on each group’s Always allow list (Policy page) and works within seconds; the person may need to ' +
    'reload the page. A time-limited allow comes off by itself. Logged in the admin log.</p><p class="form-error" id="al-err" hidden></p><p class="save-msg" id="al-msg"></p>' +
    '<div class="btn-row"><button type="button" class="btn" id="al-go">' + icon('check') + 'Allow</button>' +
    '<button type="button" class="btn ghost" id="al-cancel">Cancel</button></div></div></aside>';
  document.body.appendChild(bg);
  const close = function () { bg.remove(); };
  bg.querySelector('.why-back').addEventListener('click', close);
  bg.querySelector('.why-x').addEventListener('click', close);
  bg.querySelector('#al-cancel').addEventListener('click', close);
  bg.querySelector('#al-go').addEventListener('click', async function (ev) {
    const sites = multi ? Array.prototype.filter.call(bg.querySelectorAll('[data-al-site]'), function (c) { return c.checked; })
      .map(function (c) { return c.dataset.alSite; }) : [bg.querySelector('[name="al-site"]:checked').value];
    const site = sites.join(', ');
    const gs = Array.prototype.filter.call(bg.querySelectorAll('[data-al-group]'), function (c) { return c.checked; })
      .map(function (c) { return c.dataset.alGroup; });
    const er = bg.querySelector('#al-err');
    if (!gs.length) { er.textContent = 'Pick at least one group.'; er.hidden = false; return; }
    if (!sites.length) { er.textContent = 'Pick at least one site.'; er.hidden = false; return; }
    if (sec && !confirm('Allow ' + site + ' although it is in a security category?')) return;
    const span = bg.querySelector('#al-span').value;
    const btn = ev.currentTarget;
    btn.disabled = true;
    let r, done_n = 0;
    try {
      for (const one of sites) { r = await api('/api/review/allow', { method: 'POST', body: { site: one, groups: gs, span: span } }); done_n++; }
    } catch (e) {
      er.textContent = (done_n ? 'Allowed ' + sites.slice(0, done_n).join(', ') + '; then: ' : '') + e.message; er.hidden = false;
      btn.disabled = false;
      if (done_n && done) done(site, gs);
      return;
    }
    bg.querySelector('#al-msg').textContent = 'Allowed: ' + site + ' for ' + gs.join(', ') + ', ' + untilText(r.until) + '.' +
      (r.already && r.already.length ? ' It was already allowed for good in ' + r.already.join(', ') + ', so it stays that way there.' : '');
    bg.querySelector('#al-go').hidden = true;
    bg.querySelector('#al-cancel').textContent = 'Close';
    if (done) done(site, gs);
  });
}
// "for good" or when a temporary allow ends
const SPANS = [['', 'For good'], ['1h', 'For 1 hour'], ['today', 'Until the end of today'], ['week', 'For 1 week']];
function untilText(t) {
  if (!t) return 'for good';
  const d = new Date(t * 1000), now = new Date();
  const time = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  if (d.toDateString() === now.toDateString()) return 'until ' + time;
  if (d.getHours() === 0 && d.getMinutes() === 0 && d - now < 86400000 * 1.01) return 'until the end of today';
  return 'until ' + d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' }) + ' ' + time;
}
function spanSelect(attr) {
  return '<select ' + attr + '>' + SPANS.map(function (s) { return '<option value="' + s[0] + '">' + esc(s[1]) + '</option>'; }).join('') + '</select>';
}
// a blocked, warned or would-block row: allow its site straight from Activity
function allowRowBtn(e) {
  if (ME.role !== 'admin' || !e.site || !e.group || e.virus || e.file || ['block', 'warn', 'audit'].indexOf(e.action) < 0 ||
      /^(limit:|dl:)/.test(e.category || '') || /^[0-9.:]+$/.test(e.site)) return '';
  return '<button type="button" class="icon-btn small allow-btn" data-allow-now="' + esc(JSON.stringify({ site: e.site, group: e.group,
    category: e.category || '', entry: '' })) + '" title="Allow ' + esc(e.site) + '…" aria-label="Allow">' + icon('check') + '</button>';
}
function wireAllow(root, done) {
  root.querySelectorAll('[data-allow-now]').forEach(function (b) {
    b.addEventListener('click', function () { allowPanel(JSON.parse(b.dataset.allowNow), done); });
  });
}
// ---- What it needed: other names blocked while a site loaded (its pages asked for them, or right after it on the device) ----
function needsBtn(site, client, group, iconOnly) {
  // hidden until needsReveal finds something to show for it
  if (iconOnly) return '<button type="button" hidden class="icon-btn small needs-btn" data-needs-site="' + esc(site) + '" data-needs-client="' +
    esc(client || '') + '" data-needs-group="' + esc(group || '') + '" title="What it needed: other names blocked while ' + esc(site) +
    ' loaded" aria-label="What it needed">' + icon('puzzle') + '</button>';
  return '<button type="button" hidden class="btn btn-quiet small-btn needs-btn" data-needs-site="' + esc(site) + '" data-needs-client="' +
    esc(client || '') + '" data-needs-group="' + esc(group || '') + '" title="Other names blocked while ' + esc(site) + ' loaded">' +
    icon('puzzle') + 'What it needed</button>';
}
function wireNeeds(root) {
  const bs = Array.prototype.slice.call(root.querySelectorAll('[data-needs-site]'));
  bs.forEach(function (b) {
    b.addEventListener('click', function () { showNeeds(b.dataset.needsSite, b.dataset.needsClient, b.dataset.needsGroup); });
  });
  // shown only where something was blocked while the site loaded
  const pairs = [], seen = {};
  bs.forEach(function (b) {
    const k = b.dataset.needsClient + ' ' + b.dataset.needsSite;
    if (!seen[k] && pairs.length < 500) { seen[k] = 1; pairs.push([b.dataset.needsClient, b.dataset.needsSite]); }
  });
  if (!pairs.length) return;
  api('/api/needs/which', { method: 'POST', body: { pairs: pairs } }).then(function (r) {
    const have = {};
    r.have.forEach(function (k) { have[k] = 1; });
    bs.forEach(function (b) { if (have[b.dataset.needsClient + ' ' + b.dataset.needsSite]) b.hidden = false; });
  }).catch(function () { /* none shown */ });
}
function showNeeds(site, client, group) {
  const old = document.getElementById('needspv');
  if (old) old.remove();
  const bg = document.createElement('div');
  bg.id = 'needspv';
  bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="What it needed"><div class="card-head">' +
    '<span class="i">' + icon('puzzle') + '</span><h2>What ' + esc(site) + ' needed</h2><button type="button" class="icon-btn why-x" title="Close">' +
    icon('x') + '</button></div><div class="card-body"><div class="needs-out"></div></div></aside>';
  document.body.appendChild(bg);
  const close = function () { bg.remove(); };
  bg.querySelector('.why-back').addEventListener('click', close);
  bg.querySelector('.why-x').addEventListener('click', close);
  needsInto(bg.querySelector('.needs-out'), site, client, group, true);
}
function needsRow(p, sure, d, admin, group) {
  const g = p.group || group || '';
  const blocked = (sure ? p.blocked : p.blocked) > 0;
  const of = sure ? p.count : p.visits;
  const when = (sure ? num(p.count) + (p.count === 1 ? ' time' : ' times') : 'after ' + num(p.visits) + ' of ' + num(d.visits) +
    (d.visits === 1 ? ' visit' : ' visits')) + (blocked && p.blocked < of ? ', blocked ' + num(p.blocked) : '') + ', last ' +
    ago(p.last).toLowerCase() + (p.devices > 1 ? ', ' + num(p.devices) + ' devices' : '');
  const why = (d.why || {})[p.host];
  return '<li class="needs-row">' + (admin && blocked ? '<input type="checkbox" data-need="' + esc(p.host) + '" data-need-cat="' + esc(p.category || '') +
    '" data-need-group="' + esc(g) + '"' + (sure ? ' checked' : '') + ' aria-label="Pick ' + esc(p.host) + '">' : '') +
    '<div class="needs-main"><span class="mono">' + esc(p.host) + '</span>' +
    (p.category ? ' <span class="badge b-info">' + esc(catName(p.category === 'deny-list' ? 'Always block' : p.category)) + '</span>' : '') +
    (p.never_inspect ? ' <span class="badge b-plain" title="On the Don\u2019t inspect list">Not inspected</span>' : '') +
    '<div class="muted small">' + esc(when) + '</div>' + (why ? '<div class="muted small needs-why">' + esc(why) + '</div>' : '') + '</div>' +
    (admin ? '<span class="needs-act">' + (blocked ? '<button type="button" class="btn ghost small-btn" data-allow-now="' + esc(JSON.stringify({ site: p.host,
      group: g, category: p.category || '', entry: '' })) + '">' + icon('check') + 'Allow</button>' : '') +
      (p.never_inspect ? '' : '<button type="button" class="btn ghost small-btn" data-need-noinsp="' + esc(p.host) + '" title="Add ' +
        esc(p.host) + ' to Don\u2019t inspect">' + icon('eyeoff') + 'Don\u2019t inspect</button>') + '</span>' : '') + '</li>';
}
// a device's last visit, in order: each name with its result and what decides it
function needsTimeline(d, admin, group) {
  const t0 = d.timeline[0].t;
  return '<ol class="needs-tl">' + d.timeline.map(function (r) {
    const why = (d.why || {})[r.host];
    const g = r.group || group || '';
    return '<li class="' + (r.blocked ? 'blocked' : '') + '"><span class="needs-tl-t mono small">+' + esc(num(r.t - t0)) + ' s</span>' +
      '<span class="needs-tl-dot"></span><div class="needs-main"><span class="mono">' + esc(r.host) + '</span> ' + actionBadge(r.action) +
      (r.own ? ' <span class="muted small">the site</span>' : '') +
      (r.asked ? ' <span class="badge b-plain" title="A page of the site asked for it (Referer/Origin)">asked for by its pages</span>' : '') +
      (r.category ? ' <span class="badge b-info">' + esc(catName(r.category === 'deny-list' ? 'Always block' : r.category)) + '</span>' : '') +
      (why ? '<div class="muted small needs-why">' + esc(why) + '</div>' : '') + '</div>' +
      (admin && r.blocked && !r.own ? '<span class="needs-act"><button type="button" class="btn ghost small-btn" data-allow-now="' +
        esc(JSON.stringify({ site: r.host, group: g, category: r.category || '', entry: '' })) + '">' + icon('check') + 'Allow</button></span>' : '') + '</li>';
  }).join('') + '</ol>';
}
// fills `el` with what `site` called (on `client`, when given); `lead`: a line saying what this is, for a panel of its own
async function needsInto(el, site, client, group, lead) {
  el.innerHTML = '<p class="muted">Looking…</p>';
  let d;
  try { d = await api('/api/needs?site=' + encodeURIComponent(site) + (client ? '&client=' + encodeURIComponent(client) : '')); }
  catch (e) { el.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
  const admin = ME.role === 'admin';
  const again = function () { needsInto(el, site, client, group, lead); };
  const all7 = d.certain.map(function (p) { return [p, true]; }).concat(d.likely.map(function (p) { return [p, false]; }));
  const blockedOnes = all7.filter(function (x) { return x[0].blocked > 0; });
  const fine = all7.filter(function (x) { return !(x[0].blocked > 0); });
  const none = !all7.length && !(d.timeline || []).length;
  const row = function (x) { return needsRow(x[0], x[1], d, admin, group); };
  el.innerHTML = '<div class="needs">' + (lead ? '' : '<h3 class="sub-head">' + icon('puzzle') + 'What it needed' + helpTip('needs') + '</h3>') +
    (lead ? '<p class="hint">The other names ' + esc(site) + ' called while it loaded, allowed or blocked, and what decided each. ' +
      'A page that opens blank or half broken usually needs one of the blocked ones.' + helpTip('needs') + '</p>' : '') +
    (!d.filter ? '<p class="notice">The filter did not answer, so only what Activity saw is shown.</p>' : '') +
    (admin && d.inspecting ? '<div class="needs-self"><span>If <span class="mono">' + esc(site) + '</span> itself shows an error ' +
      '(connection reset, could not be reached), allowing the names below will not help: don\u2019t inspect the site itself.</span>' +
      '<button type="button" class="btn small-btn" data-need-noinsp="' + esc(site) + '">' + icon('eyeoff') + 'Don\u2019t inspect ' + esc(site) +
      '</button></div>' : '') +
    (none ? '<p class="muted">' + esc(site) + ' called no other site' + (client ? ' on this device' : '') + '.' +
      (d.visits ? '' : ' It was not opened' + (client ? ' on this device' : '') + ' lately, so there is nothing to go by.') + '</p>' : '') +
    ((d.timeline || []).length > 1 ? '<p class="needs-kind"><b>Last visit</b> <span class="muted small">(' +
      esc(new Date(d.timeline[0].t * 1000).toLocaleString(...LOC({ weekday: 'short', hour: 'numeric', minute: '2-digit', second: '2-digit' }))) +
      '; each name the first time it came up, and what decides it today)</span></p>' + needsTimeline(d, admin, group) : '') +
    (blockedOnes.length ? '<p class="needs-kind"><b>Blocked while it loaded</b> <span class="muted small">(last 7 days; ticked: its pages ' +
      'asked for it, unticked: blocked within ' + esc(num(d.secs)) + ' s of opening it, may be something else on the PC)</span></p>' +
      '<ul class="needs-list">' + blockedOnes.map(row).join('') + '</ul>' : '') +
    (fine.length ? '<details class="needs-fine"><summary><b>Let through</b> <span class="muted small">(' + esc(num(fine.length)) +
      (fine.length === 1 ? ' name' : ' names') + ', last 7 days)</span></summary><ul class="needs-list">' + fine.map(row).join('') + '</ul></details>' : '') +
    (admin && blockedOnes.length ? '<div class="btn-row"><button type="button" class="btn small-btn" data-need-all>' + icon('check') + 'Allow the ticked…</button>' +
      '<button type="button" class="btn ghost small-btn" data-need-noinsp-all>' + icon('eyeoff') + 'Don\u2019t inspect the ticked…</button></div>' : '') +
    '<p class="form-error needs-err" hidden></p></div>';
  wireAllow(el, again);
  const err = el.querySelector('.needs-err');
  const ticked = function () { return Array.prototype.filter.call(el.querySelectorAll('[data-need]'), function (c) { return c.checked; }); };
  const noInspect = async function (names) {
    const why = prompt('Don\u2019t inspect ' + names.join(', ') + ' (and everything under ' + (names.length === 1 ? 'it' : 'them') + ')?\n\n' +
      'Why? (goes to the Admin log)', 'Needed by ' + site);
    if (why === null) return;
    try {
      for (const n of names) await api('/api/inspection/rejections/exempt', { method: 'POST', body: { site: n, reason: why } });
    } catch (e) { err.textContent = e.message; err.hidden = false; return; }
    again();
  };
  el.querySelectorAll('[data-need-noinsp]').forEach(function (b) {
    b.addEventListener('click', function () { noInspect([b.dataset.needNoinsp]); });
  });
  const all = el.querySelector('[data-need-all]');
  if (all) all.addEventListener('click', function () {
    const t = ticked();
    if (!t.length) { err.textContent = 'Tick the names to allow first.'; err.hidden = false; return; }
    err.hidden = true;
    const gs = t.map(function (c) { return c.dataset.needGroup; }).filter(Boolean);
    allowPanel({ site: t[0].dataset.need, sites: t.map(function (c) { return c.dataset.need; }), group: group || gs[0] || '',
      category: t.length === 1 ? t[0].dataset.needCat : '', categories: t.map(function (c) { return c.dataset.needCat; }), entry: '' }, again);
  });
  const nall = el.querySelector('[data-need-noinsp-all]');
  if (nall) nall.addEventListener('click', function () {
    const t = ticked().filter(function (c) { return !c.closest('li').querySelector('.b-plain'); }).map(function (c) { return c.dataset.need; });
    if (!t.length) { err.textContent = 'Tick names that are still inspected first.'; err.hidden = false; return; }
    err.hidden = true;
    noInspect(t);
  });
}
// #/allow?site=&group=&category=: the block page's "Administrator: allow this site" link
function allowPage(main) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  const site = (q.get('site') || '').toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 253);
  main.innerHTML = '<div class="page-head"><h1>Allow a site</h1></div><div class="card"><div class="card-body">' +
    (site ? '<p>A blocked page sent you here for <span class="mono">' + esc(site) + '</span>' + (q.get('group') ? ', policy group <b>' +
      esc(q.get('group')) + '</b>' : '') + '.</p><div class="btn-row"><button type="button" class="btn" id="al-open">' + icon('check') +
      'Allow…</button><a class="btn ghost" href="#/activity?site=' + encodeURIComponent(site) + '">Show it in Activity</a></div>' :
      '<p class="muted">No site given.</p>') + '</div></div>';
  if (!site) return;
  if (ME.role !== 'admin') {
    main.querySelector('.card-body').insertAdjacentHTML('beforeend', '<p class="notice">Only administrators can allow sites.</p>');
    main.querySelector('#al-open').disabled = true;
    return;
  }
  const o = { site: site, group: q.get('group') || '', category: q.get('category') || '', entry: '' };
  main.querySelector('#al-open').addEventListener('click', function () { allowPanel(o); });
  allowPanel(o);
}
async function showWhy(client, site, then) {
  let el = document.getElementById('why');
  if (!el) {
    el = document.createElement('div');
    el.id = 'why';
    el.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="Why"><div class="card-head">' +
      '<span class="i">' + icon('search') + '</span><h2>Why?</h2><button type="button" class="icon-btn why-x" title="Close">' +
      icon('x') + '</button></div><div class="card-body" id="why-body"></div></aside>';
    document.body.appendChild(el);
    const close = function () { el.hidden = true; };
    el.querySelector('.why-back').addEventListener('click', close);
    el.querySelector('.why-x').addEventListener('click', close);
    document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') close(); });
  }
  el.hidden = false;
  const body = document.getElementById('why-body');
  body.innerHTML = '<p class="muted">Asking the filter…</p>';
  try {
    const d = await api('/api/explain?client=' + encodeURIComponent(client) + '&name=' + encodeURIComponent(site));
    body.innerHTML = whyHtml(d, then) + '<div class="why-needs"></div>';
    wireAllow(body, function () { showWhy(client, site, then); });
    needsInto(body.querySelector('.why-needs'), site, client, d.group);
  } catch (e) { body.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; }
}

// ---- devices ----
// "What it is": the same choice on the Devices page and the Users page, stored once per device
const ROLES = [['normal', 'Normal'], ['iot', 'IoT (not filtered)'], ['server', 'Server (shared sign-ins)']];
const ROLE_SAY = {
  iot: 'IoT: it goes to the IoT policy group. No content filtering, never asked to sign in, no warnings or limits. Malware, ' +
    'phishing, crypto mining and security threats stay blocked, and everything it does is still logged.',
  server: 'Server: many people sign in through it (mail, remote desktop, a VPN check). Their sign-ins are listed there, but ' +
    'none of them becomes the person at it, so it never takes their policy. It is still filtered.',
  normal: 'Normal: filtered by the policy group of whoever is signed in at it, or by its address.' };
function roleSelect(ip, role, hasMac) {
  if (ME.role !== 'admin') return role && role !== 'normal' ? '<span class="badge b-info">' + esc(role === 'iot' ? 'IoT' : 'Server') + '</span>' : '';
  return '<label class="role-pick"><span class="muted">What it is</span><select data-role-ip="' + esc(ip) + '">' + ROLES.map(function (r) {
    return '<option value="' + r[0] + '"' + (r[0] === (role || 'normal') ? ' selected' : '') + (r[0] === 'iot' && !hasMac ? ' disabled' : '') + '>' +
      esc(r[1]) + '</option>';
  }).join('') + '</select>' + helpTip('what_it_is') + '</label>';
}
function wireRoles(root, after) {
  root.querySelectorAll('[data-role-ip]').forEach(function (sel) {
    const was = sel.value;
    sel.addEventListener('click', function (ev) { ev.stopPropagation(); });
    sel.addEventListener('change', async function () {
      const v = sel.value, ip = sel.dataset.roleIp;
      if (!confirm('Change what ' + ip + ' is?\n\n' + ROLE_SAY[v] + '\n\nThe same setting shows on the Devices page and the Users page.')) {
        sel.value = was; return;
      }
      sel.disabled = true;
      try { await api('/api/devices/' + encodeURIComponent(ip) + '/role', { method: 'PUT', body: { role: v } }); }
      catch (e) { alert(e.message); }
      after();
    });
  });
}
// Mark as IoT (by MAC): the device goes to the IoT policy group, made the first time
async function markIot(ip, on, after) {
  if (on && !confirm('Mark ' + ip + ' as IoT?\n\nIt goes to the IoT policy group: no content filtering, never asked to sign in, ' +
    'no warnings or limits. Malware, phishing, crypto mining and security threats stay blocked, and everything it does is ' +
    'still logged. It is followed by its network card, so it stays marked when its address changes.')) return;
  try {
    await api('/api/devices/' + encodeURIComponent(ip) + '/iot', { method: 'PUT', body: { on: on } });
  } catch (e) { alert(e.message); return; }
  after();
}
function editName(ip, after) {
  const name = prompt('Name for ' + ip + ' (leave empty to remove the name):', NAMES[ip] || AUTO[ip] || '');
  if (name === null) return;
  api('/api/devices/' + encodeURIComponent(ip), { method: 'PUT', body: { name: name } })
    .then(function () { return loadNames(); }).then(after)
    .catch(function (e) { alert(e.message); });
}

const UNNAMED_WHY = {
  this_box: 'The filter box itself',
  gateway: 'This network\u2019s gateway (router); routers rarely announce a name',
  private: 'Uses a private (random) hardware address, like phones do; they often keep their name private too',
  quiet: 'Has not used the internet through the filter: likely network equipment (router, DHCP server, switch, access point)',
  identify_off: 'Not asked: Identify new devices is off',
  no_mac: 'Known only by its address: it is behind another router, or the device detector has not heard it yet',
  silent: 'Has not announced a name yet',
};
function unnamedWhy(d) {
  const w = (d.unnamed_why || []).map(function (c) { return UNNAMED_WHY[c]; }).filter(Boolean);
  return w.length ? '<div class="sub" title="' + esc(w.join('. ') + '.') + '">' + esc(w[0]) + '</div>' : '';
}
// which side of the filter the detector heard a device on (WAN: outside, its traffic does not go through the box)
function sideBadge(d) {
  if (d.this_box || !d.side) return '';
  return d.side === 'wan'
    ? ' <span class="badge b-warn side-tag" title="Heard on the WAN side, outside the filter: ' +
      (d.gateway ? 'your router' : 'its traffic does not go through the box') + '.">WAN' + (d.gateway ? ' · router' : '') + '</span>'
    : ' <span class="badge b-plain side-tag" title="Heard on the LAN side, behind the filter.">LAN</span>';
}
const DEVICE_SIDES = [['', 'Both sides'], ['lan', 'LAN side'], ['wan', 'WAN side']];
const DEVICE_CA = [['', 'Any'], ['missing', 'Missing or incomplete'], ['yes', 'Installed'], ['old', 'Not checked since it changed']];
const DEVICE_VIEWS = [
  ['within=1', 'Seen in the last day'], ['within=7', 'Seen in the last 7 days'], ['within=30', 'Seen in the last 30 days'],
  ['away=30', 'Not seen for 30 days'], ['away=90', 'Not seen for 90 days'], ['away=365', 'Not seen for a year'],
  ['', 'All devices'],
];
async function devicesPage(main) {
  let view = new URLSearchParams(location.hash.split('?')[1] || '').get('show');
  if (view === null) { try { view = localStorage.getItem('wsa-devices-view'); } catch (e) { /* ignore */ } }
  if (view === null || !DEVICE_VIEWS.some(function (v) { return v[0] === view; })) view = 'within=7';
  let side = new URLSearchParams(location.hash.split('?')[1] || '').get('side') || '';
  let q = new URLSearchParams(location.hash.split('?')[1] || '').get('q') || '';
  let caf = new URLSearchParams(location.hash.split('?')[1] || '').get('ca') || '';
  if (!DEVICE_CA.some(function (v) { return v[0] === caf; })) caf = '';
  let cache = null;   // {view, list, idset}: typing in the search box filters it without asking the box again
  const hex = function (s) { return String(s || '').toLowerCase().replace(/[^0-9a-f]/g, ''); };
  const matches = function (d, words) {
    const text = [d.name, d.auto_name, d.ip, d.mac, d.user, d.kind, d.os, d.maker, d.group].filter(Boolean).join(' ').toLowerCase();
    return words.every(function (w) { return text.indexOf(w) >= 0 || (hex(w).length >= 4 && hex(w) === w.replace(/[:.-]/g, '') && hex(d.mac).indexOf(hex(w)) >= 0); });
  };
  async function draw(keep) {
    let list, idset = { enabled: false };
    if (keep && cache && cache.view === view && cache.caf === caf) { list = cache.list.slice(); idset = cache.idset; } else {
      try { list = await api('/api/devices?hours=168' + (view ? '&' + view : '') + (caf ? '&ca=' + caf : '')); } catch (e) { return; }
      try { idset = await api('/api/devices/identify/settings'); } catch (e) { /* shown as off */ }
      cache = { view: view, caf: caf, list: list.slice(), idset: idset };
    }
    const wanCount = list.filter(function (d) { return d.side === 'wan' && !d.this_box; }).length;
    if (side) list = list.filter(function (d) { return d.side === side; });
    const total = list.length;
    const words = q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length) list = list.filter(function (d) { return matches(d, words); });
    const rows = list.map(function (d) {
      const href = '#/device?ip=' + encodeURIComponent(d.ip);
      const name = d.name ? '<a href="' + href + '">' + esc(d.name) + '</a>'
        : d.auto_name ? '<a href="' + href + '">' + esc(d.auto_name) + '</a> <span class="muted small">detected</span>' + helpTip('detected')
        : '<a class="unnamed" href="' + href + '">Unnamed</a>' + helpTip('unnamed') + unnamedWhy(d);
      const self = d.this_box ? ' <span class="badge b-info" title="The filter box\u2019s own management address">This box</span>' : '';
      const iot = d.iot ? ' <span class="badge b-info" title="Marked as IoT: no content filtering, never asked to sign in, security ' +
        'categories still blocked, everything logged">' + icon('plug') + 'IoT</span>' : d.iot_hint && ME.role === 'admin' ?
        '<div class="sub iot-hint">' + esc(d.iot_hint) + ' · <button type="button" class="link-btn" data-iot="' + esc(d.ip) +
        '">Mark as IoT</button></div>' : '';
      const wait = d.waiting ? ' <span class="badge b-warn" title="New device, waiting to be let in (New devices wait)">' + icon('clock') +
        'Waiting</span>' : '';
      const srvb = d.role === 'server' ? ' <span class="badge b-info" title="Server: many people sign in through it; none of them ' +
        'becomes the person at it">' + icon('server') + 'Server</span>' : '';
      const cab = d.ca === 'no' || d.ca === 'incomplete' ? ' <span class="badge ' + (d.ca === 'no' ? 'b-bad' : 'b-warn') +
        '" title="The agent on this PC checked the HTTPS inspection CA">' + icon('lock') + (d.ca === 'no' ? 'No inspection CA' : 'CA chain incomplete') + '</span>' : '';
      const who = d.user ? '<div class="sub user-line">' + icon('user') + esc(d.user) + '</div>' : '';
      const what = [d.kind, d.os && d.os !== d.kind ? d.os : null].filter(Boolean).join(' · ');
      return '<tr><td>' + name + self + iot + srvb + wait + cab + who + '</td><td><span class="mono">' + esc(d.ip) + '</span>' + sideBadge(d) +
        (d.mac ? '<div class="sub mono">' + esc(d.mac) + '</div>' : '') + '</td><td>' + esc(what) +
        (d.maker ? '<div class="sub">' + esc(d.maker) + '</div>' : '') + '</td><td>' + esc(d.group || '') + '</td><td>' +
        esc(ago(d.last)) + '</td><td class="num">' + esc(num(d.lookups)) + '</td><td class="num">' +
        (d.blocks ? '<span class="badge b-bad">' + esc(num(d.blocks)) + '</span>' : '0') + '</td><td class="num">' +
        esc(bytes(d.bytes)) + '</td><td class="num"><button class="icon-btn small" data-name="' + esc(d.ip) +
        '" title="Name this device">' + icon('pencil') + '</button></td></tr>';
    }).join('');
    const sel = '<label class="view-pick"><span class="muted">Show</span><select id="dev-view">' + DEVICE_VIEWS.map(function (v) {
      return '<option value="' + v[0] + '"' + (v[0] === view ? ' selected' : '') + '>' + esc(v[1]) + '</option>';
    }).join('') + '</select></label>' +
      '<label class="view-pick"><span class="muted">Side' + helpTip('device_side') + '</span><select id="dev-side">' + DEVICE_SIDES.map(function (v) {
        return '<option value="' + v[0] + '"' + (v[0] === side ? ' selected' : '') + '>' + esc(v[1]) +
          (v[0] === 'wan' && wanCount ? ' (' + num(wanCount) + ')' : '') + '</option>';
      }).join('') + '</select></label>' +
      '<label class="view-pick"><span class="muted">Inspection CA' + helpTip('agent_ca') + '</span><select id="dev-ca">' + DEVICE_CA.map(function (v) {
        return '<option value="' + v[0] + '"' + (v[0] === caf ? ' selected' : '') + '>' + esc(v[1]) + '</option>';
      }).join('') + '</select></label>';
    main.innerHTML = '<div class="page-head"><h1>Devices' + helpTip('devices') + '</h1><div class="head-actions">' +
      '<label class="id-switch"><span>Identify new devices' + helpTip('identify') + '</span><input type="checkbox" class="switch" ' +
      'id="identify-on"' + (idset.enabled ? ' checked' : '') + '></label>' +
      '<span class="muted">' + (words.length ? esc(num(list.length)) + ' of ' + esc(num(total)) : esc(num(list.length))) + (total === 1 ? ' device' : ' devices') + '</span>' + sel + '</div></div>' +
      '<div class="dev-search">' + icon('search') + '<input id="dev-q" type="search" placeholder="Search by name, address, network card, user, maker…" value="' + esc(q) + '" aria-label="Search devices"></div>' +
      '<div id="qbar"></div><div id="dnsvia"></div><section class="card accent-green">' + (list.length ? '<div class="table-wrap"><table class="devices"><thead><tr>' +
      '<th>Name</th><th>Address</th><th>What it is</th><th>Policy</th><th>Last seen</th><th class="num">Lookups</th>' +
      '<th class="num">Blocked</th><th class="num">Data</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
      : '<p class="empty">No devices match' + (words.length ? ' \u201c' + esc(q.trim()) + '\u201d' + (view ? ' (<button type="button" class="link-btn" id="dev-all">search all devices</button>)' : '') : '') + '.</p>') + '</section>' +
      '<p class="hint">Lookups, blocked and data cover the last 7 days. Last seen also counts what the device ' +
      'detector heard (devices it has learned about are remembered for good).</p>';
    document.getElementById('identify-on').addEventListener('change', async function (ev) {
      const cb = ev.target;
      if (cb.checked && !confirm('Identify new devices?\n\nThe first time a device is seen, the box asks it once who it is: ' +
        'reverse DNS, NetBIOS name, mDNS, UPnP description, SNMP (community "public") and an SMB hello (Windows version ' +
        'and domain; no password is sent). These are ordinary questions computers ask each other; there are no port scans. ' +
        'Some security tools may still notice them.')) { cb.checked = false; return; }
      try { await api('/api/devices/identify/settings', { method: 'PUT', body: { enabled: cb.checked } }); }
      catch (e) { alert(e.message); cb.checked = !cb.checked; }
    });
    document.getElementById('dev-side').addEventListener('change', function (ev) { side = ev.target.value; draw(true); });
    document.getElementById('dev-ca').addEventListener('change', function (ev) { caf = ev.target.value; draw(); });
    const qi = document.getElementById('dev-q');
    let qt;
    qi.addEventListener('input', function () {
      clearTimeout(qt);
      qt = setTimeout(function () {
        q = qi.value;
        history.replaceState(null, '', '#/devices' + (q ? '?q=' + encodeURIComponent(q) + (view !== 'within=7' ? '&show=' + encodeURIComponent(view) : '') : ''));
        draw(true).then(function () { const n = document.getElementById('dev-q'); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } });
      }, 200);
    });
    const all = document.getElementById('dev-all');
    if (all) all.addEventListener('click', function () { view = ''; document.getElementById('dev-view').value = ''; draw(); });
    document.getElementById('dev-view').addEventListener('change', function (ev) {
      view = ev.target.value;
      try { localStorage.setItem('wsa-devices-view', view); } catch (e) { /* ignore */ }
      draw();
    });
    main.querySelectorAll('[data-name]').forEach(function (b) {
      b.addEventListener('click', function () { editName(b.dataset.name, draw); });
    });
    main.querySelectorAll('[data-iot]').forEach(function (b) {
      b.addEventListener('click', function () { markIot(b.dataset.iot, true, draw); });
    });
    drawDnsVia();
    drawWait();
  }
  // New devices wait: a new device goes to a chosen group until an admin lets it in
  async function drawWait() {
    let q, groups = [];
    try { q = await api('/api/quarantine'); groups = (await api('/api/policy')).groups.filter(function (g) { return g.kind !== 'iot'; }); }
    catch (e) { return; }
    const el = document.getElementById('qbar');
    if (!el) return;
    const admin = ME.role === 'admin';
    const opts = groups.map(function (g) { return '<option' + (g.name === q.group ? ' selected' : '') + '>' + esc(g.name) + '</option>'; }).join('');
    el.innerHTML = '<section class="card qbar"><div class="qbar-row"><label class="id-switch"><span><b>New devices wait</b>' + helpTip('new_wait') +
      '</span><input type="checkbox" class="switch" id="q-on"' + (q.enabled ? ' checked' : '') + (admin ? '' : ' disabled') + '></label>' +
      '<label class="view-pick"><span class="muted">in</span><select id="q-group"' + (admin ? '' : ' disabled') + '>' +
      (q.group ? '' : '<option value="">Choose a group…</option>') + opts + '</select></label>' +
      '<span class="muted">' + (q.enabled ? (q.waiting.length ? esc(num(q.waiting.length)) + ' waiting' : 'Nobody waiting') +
        ' · new since ' + esc(when(q.since)) : 'Off: new devices are filtered like any other' +
        (q.waiting.length ? ' · ' + esc(num(q.waiting.length)) + ' quarantined by hand' : '')) + '</span>' +
      (q.waiting.length && admin ? '<button type="button" class="btn ghost small-btn" id="q-all">' + icon('check') +
        'Let all in</button>' : '') + '<span class="form-error" id="q-err" hidden></span></div></section>';
    const err = function (m) { const e = document.getElementById('q-err'); e.textContent = m; e.hidden = !m; };
    const save = async function () {
      const on = document.getElementById('q-on').checked, g = document.getElementById('q-group').value;
      if (on && !g) { err('Choose the group new devices wait in.'); document.getElementById('q-on').checked = false; return; }
      try { await api('/api/quarantine', { method: 'PUT', body: { enabled: on, group: g } }); draw(); }
      catch (e) { err(e.message); document.getElementById('q-on').checked = q.enabled; }
    };
    if (!admin) return;
    document.getElementById('q-on').addEventListener('change', save);
    document.getElementById('q-group').addEventListener('change', save);   // (kept when off too: devices quarantined by hand wait there)
    const all = document.getElementById('q-all');
    if (all) all.addEventListener('click', async function () {
      if (!confirm('Let all ' + q.waiting.length + ' waiting devices in?')) return;
      try { await api('/api/quarantine/let-in', { method: 'POST', body: { all: true } }); draw(); } catch (e) { err(e.message); }
    });
  }
  let dvAll = false;
  async function drawDnsVia() {
    let d;
    try { d = await api('/api/dnsvia?hours=24'); } catch (e) { return; }
    const el = document.getElementById('dnsvia');
    if (!el || !d.count || !d.servers.length) { if (el) el.innerHTML = ''; return; }
    const srv = d.servers[0];
    const node = function (cls, ic, big, small) {
      return '<div class="dv-node ' + cls + '">' + icon(ic) + '<b>' + big + '</b><small>' + small + '</small></div>';
    };
    const flow = '<div class="dv-flow">' +
      node('dv-pcs', 'monitor', esc(num(d.count)) + (d.count === 1 ? ' device' : ' devices'), 'ask it for names') +
      '<div class="dv-link"><span>names</span></div>' +
      node('dv-dc', 'server', esc(srv.name || srv.ip), esc(num(srv.lookups)) + ' lookups' + (d.servers.length > 1 ? ' · +' + (d.servers.length - 1) + ' more' : '')) +
      '<div class="dv-link"><span>its lookups</span></div>' +
      node('dv-box', 'shield', 'This box', 'filters them under ' + esc(srv.name || srv.ip) + '\'s group') +
      '<div class="dv-link"><span></span></div>' + node('dv-net', 'globe', 'Internet', '') + '</div>';
    const shown = dvAll ? d.devices : d.devices.slice(0, 8);
    const rows = shown.map(function (x) {
      return '<tr><td><a href="#/device?ip=' + encodeURIComponent(x.ip) + '">' + esc(x.name || x.ip) + '</a>' +
        (x.name ? ' <span class="muted small mono">' + esc(x.ip) + '</span>' : '') + '</td><td>' + (x.user ? esc(x.user) : '<span class="muted">-</span>') +
        '</td><td class="num">' + esc(num(x.connections)) + '</td><td>' + esc(x.last ? ago(x.last) : '') + '</td></tr>';
    }).join('');
    el.innerHTML = card('teal', 'server', 'DNS through a server',
      '<div class="card-body">' + flow + '<p class="dv-why">These devices ask <b>' + esc(d.servers.map(function (x) { return x.name || x.ip; }).join(', ')) +
      '</b> for names (normal on a Windows domain), and it asks the internet. So their <b>lookups</b> are filtered under that ' +
      'server\'s policy group, and show under it in Activity. Their <b>HTTPS connections</b> are still checked one by one, under ' +
      'their own group (by the site name in the connection), so per-person rules still apply there.</p>' +
      '<p class="dv-tip">' + icon('info') + '<span>Tip: put the server in a group of its own that blocks only security categories ' +
      '(malware, phishing...). Everything else then follows each person\'s own group, instead of the server\'s rules applying to ' +
      'everyone who asks it.</span></p></div>' +
      '<div class="table-wrap"><table class="fixed"><thead><tr><th>Device (no lookups of its own, last 24 h)</th><th>Signed in</th>' +
      '<th class="num w-n">Connections</th><th class="w-ago">Last</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
      (d.devices.length > 8 ? '<div class="card-body"><button type="button" class="link-btn" id="dv-all">' +
        (dvAll ? 'Show fewer' : 'Show all ' + num(d.devices.length)) + '</button></div>' : ''),
      '<span class="muted small">' + esc(num(d.direct)) + ' devices look up names through the box directly</span>', 'dnsvia');
    const b = document.getElementById('dv-all');
    if (b) b.addEventListener('click', function () { dvAll = !dvAll; drawDnsVia(); });
  }
  main.innerHTML = '<div class="page-head"><h1>Devices</h1></div><p class="muted">Loading…</p>';
  await draw();
  timer = setInterval(draw, 30000);
}

function hourChart(d) {
  const max = Math.max.apply(null, d.hours.map(function (b) { return b.lookups; })) || 1;
  const step = d.bucket_secs;
  const fmt = function (t) {
    const x = new Date(t * 1000);
    return step >= 86400 ? x.toLocaleDateString(...LOC({ month: 'short', day: 'numeric' }))
      : step >= 3600 * 6 ? x.toLocaleDateString(...LOC({ weekday: 'short' })) + ' ' + x.toLocaleTimeString(...LOC({ hour: 'numeric' }))
      : x.toLocaleTimeString(...LOC({ hour: 'numeric' }));
  };
  const every = Math.max(1, Math.round(d.hours.length / 8));
  const bars = d.hours.map(function (b, i) {
    const allowed = b.lookups - b.blocks;
    const tip = fmt(b.t) + ': ' + num(b.lookups) + ' lookups' + (b.blocks ? ', ' + num(b.blocks) + ' blocked' : '');
    return '<div class="hbar" title="' + esc(tip) + '"><div class="hstack" data-h="' + (100 * b.lookups / max).toFixed(1) + '">' +
      (allowed > 0 ? '<div class="seg-ok" data-f="' + allowed + '"></div>' : '') +
      (b.blocks ? '<div class="seg-bad" data-f="' + b.blocks + '"></div>' : '') + '</div>' +
      '<span class="hlabel">' + (i % every === 0 ? esc(fmt(b.t)) : '') + '</span></div>';
  }).join('');
  return '<div class="card-body"><div class="legend"><span><i class="key ok"></i>Allowed lookups</span>' +
    '<span><i class="key bad"></i>Blocked</span></div><div class="hchart">' + bars + '</div></div>';
}
function sizeChart(root) {
  root.querySelectorAll('.hstack[data-h]').forEach(function (el) {
    el.style.height = el.dataset.h + '%';
    el.querySelectorAll('[data-f]').forEach(function (s) { s.style.flexGrow = s.dataset.f; });
  });
}

// "Copy of" a policy group: all it does, deep-copied; who it is for starts empty (the whole network), and the markers
// of the one special group (IoT, sign-in network) stay with the original
function groupCopy(g) {
  const ng = JSON.parse(JSON.stringify(g));
  ng.name = 'New group';
  ng.subnets = ['0.0.0.0/0', '::/0'];
  ng.ad_groups = []; ng.device_names = [];
  ng.kind = ''; ng.captive = false;
  return ng;
}

// Where this device's policy group comes from (devices._group_now, users.why_assigned): it follows the device
// (its network card, or the VPN tunnel), not the address
const HOW_PC = { here: 'from this address', moved: 'with this network card at its previous address', vpn: 'during this VPN tunnel',
  agent: 'said by the agent on the PC' };
const NOT_USED = { old: 'no sign-in from it in the last day', other: 'another device (network card) is at this address now',
  vpn_ended: 'the VPN tunnel it signed in on has ended', saved: 'the saved name is used instead',
  agent_nobody: 'the agent on the PC says nobody is signed in now' };
function groupFrom(d) {
  const f = d.group_from;
  if (!d.group) return '';
  const g = '<b>' + esc(d.group) + '</b>' + (d.group_live ? '' : ' <span class="muted small">(on its last request: the filter is not answering)</span>');
  if (!f) return g;
  const when = function (t) { return t ? ', ' + esc(ago(t).toLowerCase()) : ''; };
  let why;
  if (f.iot) why = 'marked IoT';
  else if (f.waiting) why = 'a new device, waiting to be let in';
  else if (f.how === 'assigned' && f.name_match && f.saved_name) why = 'its saved name <b>' + esc(f.saved_name) + '</b>';
  else if (f.how === 'assigned' && f.name_match && f.pc && f.pc_how === 'agent') why = 'the agent on <b>' + esc(f.pc) + '</b>' + when(f.pc_t);
  else if (f.how === 'assigned' && f.name_match && f.pc) why = 'domain sign-in by <b>' + esc(f.pc) + '</b> ' + esc(HOW_PC[f.pc_how] || '') + when(f.pc_t);
  else if (f.how === 'assigned' && f.ad_match && f.ad_match.length && f.user) why = 'signed-in user <b>' + esc(f.user) + '</b> (AD group ' +
    esc(f.ad_match[0]) + ') ' + esc(HOW_PC[f.user_how] || '') + when(f.user_t);
  else why = 'its address (no group chosen by who matched)';
  const notes = [];
  if (NOT_USED[f.pc_how] && d.domain_pc && f.pc_how !== 'saved') notes.push('The name in the domain (' + esc(d.domain_pc.name) + ') is not used: ' + NOT_USED[f.pc_how] + '.');
  if (f.pc_how === 'saved' && d.domain_pc) notes.push('Groups by device name use the saved name, not the name in the domain (' + esc(d.domain_pc.name) + ').');
  if (NOT_USED[f.user_how] && d.user_logon) notes.push('The person who signed in here (' + esc(d.user_logon.user) + ') is not used: ' + NOT_USED[f.user_how] + '.');
  return g + ' <span class="muted">from ' + why + '</span>' + (notes.length ? '<div class="muted small">' + notes.join(' ') + '</div>' : '');
}

function aboutHtml(d) {
  const a = d.about, rows = [];
  const row = function (k, v) { if (v) rows.push('<dt>' + esc(k) + '</dt><dd>' + v + '</dd>'); };
  const day = function (t) { return new Date(t * 1000).toLocaleDateString(...LOC()); };
  const pc = d.domain_pc;
  row('Group from', groupFrom(d));
  const ai = d.agent_ident;
  if (ai) {
    // the agent's word on who this PC is (agentident.py): it comes before the domain sign-ins
    row('Agent', '<b>' + esc(ai.computer) + '</b> <span class="muted">' + esc(ago(ai.t).toLowerCase()) + '</span>' +
      '<div class="muted small">' + (ai.users && ai.users.length ? 'Signed in: ' + ai.users.map(esc).join(', ') : 'Nobody signed in') +
      (ai.macs && ai.macs.length ? ' · <span class="mono">' + ai.macs.map(esc).join(', ') + '</span>' : '') + '</div>');
  }
  const ac = d.agent_ca;
  if (ac) {
    const CAB = { yes: ['b-ok', 'Installed'], no: ['b-bad', 'Not installed'], incomplete: ['b-warn', 'Chain incomplete'],
      old: ['b-plain', 'Not checked since the CA changed'] }[ac.result] || ['b-plain', ac.result];
    row('Inspection CA', '<span class="badge ' + CAB[0] + '">' + esc(CAB[1]) + '</span>' + helpTip('agent_ca') +
      ' <span class="muted small">checked by the agent' + (ac.t ? ' ' + esc(ago(ac.t).toLowerCase()) : '') + '</span>' +
      (ac.why ? '<div class="muted small">' + esc(ac.why) + '</div>' : ''));
  }
  const cr = d.cert_rejects;
  if (cr) {
    // it turned down the inspection certificate (certreject.py), with what it did
    row('Inspection certificate', '<span class="badge b-warn">Rejected ' + esc(num(cr.count)) + (cr.count === 1 ? ' time' : ' times') +
      ' in the last day</span>' + (cr.many ? '<div class="small">This device may not have the inspection CA (Group Policy not applied yet?). ' +
      'See Settings, HTTPS inspection.</div>' : '') + '<div class="muted small">' + cr.sites.map(function (x) {
        return '<span class="mono">' + esc(x.site) + '</span>: ' + esc(x.evidence || '') + (x.sure ? '' : ' (likely)') + ' · ' + esc(num(x.count)) + '×';
      }).join('<br>') + '</div>');
  }
  const sc = d.scanner;
  if (sc || ME.role === 'admin') {
    // a trusted vulnerability scanner: its scans of the inside raise no intrusion alerts (scanners.py)
    row('Intrusion alerts', (sc ? '<span class="badge b-info">' + icon('search') + 'Trusted scanner</span> ' +
      esc(sc.window_text === 'always' ? 'always on' : 'on ' + sc.window_text) +
      (sc.windows && sc.windows.length ? ' <span class="muted small">(' + (sc.active ? 'on now' : 'off now') + ')</span>' : '') +
      '<div class="muted small">Its scans of inside addresses raise no alert; to the internet they still do. Set by ' +
      esc(sc.by || '') + ': ' + esc(sc.reason || '') + '</div>'
      : '<span class="muted">Raised as usual.</span>') +
      (ME.role === 'admin' ? ' <button type="button" class="btn ghost small-btn" id="scanner-edit">' +
        (sc ? 'Change' : 'Trusted scanner…') + '</button>' : ''));
  }
  if (pc) {
    // the computer's own account signing in to the domain, as the domain controllers saw it
    row('Name in the domain', '<b>' + esc(pc.name) + '</b> <span class="muted small">(signed in ' + esc(ago(pc.t).toLowerCase()) +
      (pc.dc ? ', reported by ' + esc(pc.dc) : '') + ')</span>');
    row('Earlier names', (pc.earlier || []).map(function (x) {
      return esc(x.name) + ' <span class="muted small">(' + esc(day(x.first) === day(x.last) ? day(x.last) : day(x.first) + ' – ' + day(x.last)) + ')</span>';
    }).join('<br>'));
  }
  if (a) {
    row('Type', esc(a.kind || ''));
    row('System', esc(a.os || ''));
    row('Maker', esc(a.maker || (a.private_mac ? 'Hidden (private address)' : '')));
    if (a.side) row('Side', a.side === 'wan' ? '<span class="badge b-warn">WAN</span> Outside the filter: its own traffic does not go through the box.'
      : '<span class="badge b-plain">LAN</span> Behind the filter.');
    row('MAC address', '<span class="mono">' + esc(a.mac) + '</span>' + (a.private_mac ?
      ' <span class="badge b-info">Private address</span>' + helpTip('private_mac') : ''));
    const names = Object.keys(a.names || {});
    row('Names seen', names.map(function (n) {
      return esc(n) + ' <span class="muted small">(' + esc(a.names[n].join(', ')) + ')</span>';
    }).join('<br>'));
    const t = a.mdns_txt || {};
    row('Model', esc([t.model, t.md, t.am, t.rpmd, t.ty, t.usb_mdl].filter(Boolean).join(' · ')));
    row('Workgroup', esc(a.workgroup || ''));
    row('Services', esc((a.services || []).join(', ')));
    row('DHCP tag', a.dhcp_vendor ? '<span class="mono">' + esc(a.dhcp_vendor) + '</span>' : '');
    row('Network boot', a.pxe ? '<span class="mono">' + esc(a.pxe) + '</span>' : '');
    row('Product', esc((a.ssdp || []).join('; ')));
    const idf = a.identified || {};
    row('Domain', esc(idf.domain || ''));
    row('Full name', idf.dns_name ? '<span class="mono">' + esc(idf.dns_name) + '</span>' : '');
    row('Windows build', esc(idf.version || ''));
    row('Make and model', esc(idf.model || ''));
    row('Description', esc(idf.snmp || ''));
    row('Signed-in user', esc(idf.user || ''));
    row('Addresses', esc(Object.keys(a.ips || {}).join(', ')));
    row('First seen', esc(a.first ? new Date(a.first * 1000).toLocaleString(...LOC()) : ''));
    row('Last seen', esc(a.last ? new Date(a.last * 1000).toLocaleString(...LOC()) + ' (' + ago(a.last).toLowerCase() + ')' : ''));
    const ANSWER = { dns: 'DNS', netbios: 'NetBIOS', mdns: 'mDNS', upnp: 'UPnP', snmp: 'SNMP', smb: 'SMB' };
    row('Identified', idf.t ? esc(ago(idf.t)) + (idf.found ? ' <span class="muted small">(answered: ' +
      esc(idf.answered.map(function (k) { return ANSWER[k] || k; }).join(', ')) + ')</span>' :
      ' <span class="muted small">(it did not answer)</span>') + helpTip('identify') : '');
  }
  let html = '<div class="card-body">' + (rows.length ? '<dl class="kv about">' + rows.join('') + '</dl>' :
    '<p class="muted">Not identified yet. The device detector learns about a device when it joins the network or ' +
    'renews its address, usually within an hour or two.</p>');
  if (d.dns_for_others) {
    html += '<h3 class="sub-head clue-head">Clues from its lookups</h3><p class="muted small">None: this ' +
      (d.dns_for_others === 'dc' ? 'domain controller' : 'device') + ' looks names up for other devices (it is their DNS server), ' +
      'so its lookups say what they are, not what it is. See <a href="#/devices">Devices</a>, whose DNS goes through it.</p>';
  } else if (d.clues && d.clues.length) {
    html += '<h3 class="sub-head clue-head">Clues from its lookups</h3><ul class="clues">' + d.clues.map(function (c) {
      return '<li>' + esc(c.what) + ' <span class="muted small">(looks up ' + esc(c.seen) + ')</span></li>';
    }).join('') + '</ul>';
  }
  return html + '</div>';
}

// A search someone made (seen with HTTPS inspection); worrying ones stand out, with the topic.
function searchChip(x) {
  return '<span class="search-chip' + (x.concern ? ' worry' : '') + '"' + (x.concern ? ' title="' + esc(x.concern) + '"' : '') + '>' +
    icon(x.concern ? 'alert' : 'search') + esc(x.search) + '</span>';
}

function searchList(rows, showWho) {
  if (!rows.length) return '<p class="empty">No searches seen. Searches show with HTTPS inspection or the browser extension on.</p>';
  return '<ul class="search-list">' + rows.map(function (r) {
    return '<li><span class="sl-when muted">' + esc(ago(r.t)) + '</span>' +
      searchChip({ search: r.search, concern: r.concern_label }) +
      (r.concern_label ? ' <span class="badge b-serious">' + esc(r.concern_label) + '</span>' : '') +
      (showWho ? ' <a class="muted" href="#/device?ip=' + encodeURIComponent(r.client) + '">' +
        esc(r.name || r.user || r.client) + '</a>' + (r.said_user && !r.name ? ' <span class="muted small" title="The name the PC sent, not a domain controller sign-in">(said by the PC)</span>' : '') : '') + ' <span class="muted">' + esc(r.site) + '</span>' +
      (r.via === 'browser' ? ' <span class="badge b-plain" title="Reported by the browser extension">' + icon('puzzle') + 'Browser</span>' : '') + '</li>';
  }).join('') + '</ul>';
}

function timelineHtml(all, shown, ip) {
  if (!all.length) return '<p class="empty">No activity in this time range.</p>';
  const visits = all.slice(0, shown);
  let day = '', out = '<ol class="timeline">';
  const t2 = function (t) { return new Date(t * 1000).toLocaleTimeString(...LOC({ hour: 'numeric', minute: '2-digit' })); };
  visits.forEach(function (v) {
    const dd = new Date(v.start * 1000).toLocaleDateString(...LOC({ weekday: 'long', month: 'long', day: 'numeric' }));
    if (dd !== day) { day = dd; out += '<li class="tl-day">' + esc(dd) + '</li>'; }
    const len = v.end - v.start;
    const span = len >= 60 ? t2(v.start) + ' – ' + t2(v.end) : t2(v.start);
    const others = v.hosts.filter(function (h) { return h !== v.site; });
    const bits = [];
    if (len >= 60) bits.push(duration(len));
    if (v.bytes) bits.push(bytes(v.bytes));
    if (v.lookups) bits.push(num(v.lookups) + (v.lookups === 1 ? ' lookup' : ' lookups'));
    out += '<li class="tl-item' + (v.blocked ? ' blocked' + (v.stop === 'block' ? '' : ' would') : '') + '"><span class="tl-time">' + esc(span) + '</span>' +
      '<span class="tl-dot"></span><div class="tl-body"><div class="tl-site"><a href="#/activity?site=' +
      encodeURIComponent(v.site) + '">' + esc(v.site) + '</a>' +
      (v.blocked ? (v.stop === 'audit' ? ' <span class="badge b-warn" title="Audit only: logged, not stopped">Would block'
        : v.stop === 'warn' ? ' <span class="badge b-warn">Warned' : ' <span class="badge b-bad">Blocked') +
        (v.category ? ' · ' + esc(catName(v.category)) : '') + '</span>' : '') +
      (v.actions.indexOf('safesearch') >= 0 ? ' <span class="badge b-info">SafeSearch</span>' : '') +
      '</div>' + (others.length ? '<div class="tl-hosts">' + esc(others.join(', ')) + '</div>' : '') +
      ((v.searches || []).length ? '<div class="tl-searches">' + v.searches.map(searchChip).join('') + '</div>' : '') +
      '<div class="tl-meta">' + esc(bits.join(' · ')) + (ip && !/^[0-9.:]+$/.test(v.site) ? ' ' + needsBtn(v.site, ip, '') : '') + '</div></div></li>';
  });
  return out + '</ol>' + (all.length > shown ? '<button type="button" class="btn btn-quiet" id="more">Show more (' +
    num(all.length - shown) + ' earlier)</button>' : '');
}

// Trusted vulnerability scanner (device page): on or off, any weekly time windows (none: always), a reason for the Admin log
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
function scannerForm(slot, ip, sc, after) {
  let wins = ((sc && sc.windows) || []).map(function (w) { return Object.assign({}, w); });
  const daySel = function (name, v) {
    return '<select name="' + name + '">' + WEEKDAYS.map(function (n, i) {
      return '<option value="' + i + '"' + (i === v ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select>';
  };
  function draw() {
    slot.innerHTML = card('blue', 'search', 'Trusted vulnerability scanner', '<form class="card-body scan-form" id="scan-form">' +
      '<label class="check-row"><input type="checkbox" name="on"' + ' checked' + '> ' +
      'This device is a trusted vulnerability scanner</label>' +
      '<p class="hint">Intrusion alerts on connections it opens to inside addresses (and their replies) go on no wall, email, ' +
      'webhook or phone; the Intrusions page still lists them, marked Trusted scanner. What it sends to the internet still ' +
      'raises an alert, and so does traffic other devices start to it. Kept by its network card when known, else by this address.</p>' +
      '<div class="scan-wins"><b>When</b> <span class="muted small">' + (wins.length ? 'only in these times (this box\u2019s time)' :
        'always (add a time window to limit it to the scan times)') + '</span>' +
      wins.map(function (w, i) {
        return '<div class="scan-win" data-i="' + i + '">From ' + daySel('fd', w.from_day) + '<input type="time" name="ft" value="' +
          esc(w.from_time) + '" required> to ' + daySel('td', w.to_day) + '<input type="time" name="tt" value="' + esc(w.to_time) +
          '" required><button type="button" class="icon-btn" data-del="' + i + '" title="Remove this time window">' + icon('x') + '</button></div>';
      }).join('') + '<button type="button" class="btn ghost small-btn" id="scan-add">' + icon('plus') + 'Add time window</button></div>' +
      '<label class="wide">Why<input name="reason" required minlength="10" maxlength="300" placeholder="For example: weekly ' +
      'vulnerability scan of all sites"></label><p class="muted small">Goes to the Admin log with your name.</p>' +
      '<div class="actions"><button class="btn" type="submit">Save</button> <button type="button" class="btn ghost" id="scan-cancel">' +
      'Cancel</button></div><p class="form-error" id="scan-err"></p></form>', null, 'trusted_scanner');
    const f = document.getElementById('scan-form');
    const read = function () {
      f.querySelectorAll('.scan-win').forEach(function (r) {
        const w = wins[Number(r.dataset.i)];
        w.from_day = Number(r.querySelector('[name=fd]').value); w.from_time = r.querySelector('[name=ft]').value;
        w.to_day = Number(r.querySelector('[name=td]').value); w.to_time = r.querySelector('[name=tt]').value;
      });
    };
    document.getElementById('scan-add').addEventListener('click', function () {
      read(); wins.push({ from_day: 5, from_time: '20:00', to_day: 0, to_time: '05:00' }); const r = f.reason.value; draw();
      document.getElementById('scan-form').reason.value = r;
    });
    f.querySelectorAll('[data-del]').forEach(function (b) {
      b.addEventListener('click', function () { read(); wins.splice(Number(b.dataset.del), 1); const r = f.reason.value; draw();
        document.getElementById('scan-form').reason.value = r; });
    });
    document.getElementById('scan-cancel').addEventListener('click', function () { slot.innerHTML = ''; });
    f.addEventListener('submit', async function (ev) {
      ev.preventDefault(); read();
      try {
        await api('/api/ids/scanners', { method: 'PUT', body: { ip: ip, on: f.on.checked, windows: wins, reason: f.reason.value } });
        slot.innerHTML = ''; after();
      } catch (e) { document.getElementById('scan-err').textContent = e.message; }
    });
    f.reason.focus();
  }
  draw();
  slot.scrollIntoView({ block: 'nearest' });
}

async function devicePage(main) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  const ip = q.get('ip') || '';
  let hours = Number(q.get('hours')) || 24, tlPage = 0, tlUntil = 0, tlNewest = 0;
  async function draw() {
    let d;
    try { d = await api('/api/devices/' + encodeURIComponent(ip) + '?hours=' + hours + (tlPage ? '&tl_page=' + tlPage + '&tl_until=' + tlUntil : '')); } catch (e) {
      main.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return;
    }
    const range = '<div class="seg text" id="range">' + [[24, '24 hours'], [168, '7 days'], [720, '30 days']].map(function (r) {
      return '<button type="button" data-h="' + r[0] + '"' + (r[0] === hours ? ' class="on"' : '') + '>' + r[1] + '</button>';
    }).join('') + '</div>';
    main.innerHTML = '<a class="back" href="#/devices">' + icon('back') + 'Devices</a>' +
      '<div class="page-head"><div class="dev-title"><h1>' + esc(d.name || d.auto_name || d.ip) + '</h1>' +
      (!d.name && d.auto_name ? '<span class="badge b-plain" title="Name the device gave itself">Detected</span>' + helpTip('detected') : '') +
      '<button class="icon-btn" id="rename" title="Name this device">' + icon('pencil') + '</button>' +
      (d.iot ? '<span class="badge b-info" title="No content filtering, never asked to sign in, security categories still blocked">' +
        icon('plug') + 'IoT</span>' : '') +
      roleSelect(ip, d.role, !!(d.about || {}).mac) +
      '<span class="muted">' + (d.name || d.auto_name ? esc(d.ip) + ' · ' : '') + (d.group ? 'Policy: ' + esc(d.group) + ' · ' : '') +
      (d.user ? 'Signed in: ' + esc(d.user) + ' · ' : '') + 'Last seen ' + esc(ago(d.last).toLowerCase()) + '</span></div>' + range + '</div>' +
      (d.waiting ? '<p class="notice wait-note">' + icon('clock') + '<span><b>New device, waiting to be let in.</b> It is in ' +
        esc(typeof d.waiting === 'string' ? d.waiting : d.group || 'the waiting group') + ' until you let it in or say what it is.' + helpTip('new_wait') + '</span>' +
        (ME.role === 'admin' ? '<button type="button" class="btn small-btn" id="let-in">' + icon('check') + 'Let it in</button>' : '') +
        '</p>' : '') +
      '<div class="grid stats">' +
      statCard('blue', 'globe', num(d.lookups), 'Lookups', 'lookups') +
      statCard('teal', 'list', num(d.sites), 'Sites') +
      statCard('amber', 'data', bytes(d.bytes_up + d.bytes_down), 'Data (HTTPS)', 'data') +
      statCard('red', 'shieldx', num(d.blocks), 'Blocked', 'blocked') + '</div>' +
      '<div class="grid one">' + card('blue', 'activity', d.bucket_secs >= 86400 ? 'Activity by day' :
        d.bucket_secs > 3600 ? 'Activity by 6 hours' : 'Activity by hour', hourChart(d), null, 'activity_chart') + '</div>' +
      '<div class="grid two">' + card('green', 'monitor', 'About this device', aboutHtml(d), d.about && d.about.mac ?
        '<button type="button" class="btn ghost small-btn" id="identify-again" title="Ask the device who it is (once)">' +
        icon('refresh') + 'Identify</button>' : null, 'about_device') +
      '<div class="stack">' + card('amber', 'data', 'Most data by site', bars(d.data_sites, bytes, null, 'site')) +
      card('red', 'shieldx', 'Blocked', bars(d.blocked_sites, num, null, 'site')) + '</div></div>' +
      '<div id="scanner-slot"></div><div id="ls-slot"></div>' +
      card('blue', 'search', 'Why? Check a site for this device', '<form class="card-body why-form" id="why-form">' +
        '<input type="text" name="site" placeholder="Site, for example facebook.com" autocomplete="off" required>' +
        '<button class="btn" type="submit">Check</button><p class="hint">Shows every step the filter takes for this ' +
        'device and site: which policy group and why, each check, and the list line that matched.</p></form>', null, 'why') +
      ((d.searches || []).length ? card('purple', 'search', 'Searches', '<div class="card-body">' + searchList(d.searches, false) +
        '</div>', esc(num(d.searches.length)) + (d.searches.length === 1 ? ' search' : ' searches'), 'searches') : '') +
      '<div id="agent-slot"></div><div id="ext-slot"></div><div id="dshots-slot"></div>' +
      card('teal', 'clock', 'Timeline', '<div class="card-body" id="tl-body">' + timelineHtml(d.timeline, d.timeline.length, d.ip) + '</div>',
        tlPage ? 'Page ' + (tlPage + 1) + ', not live' : esc(num(d.timeline.length)) + (d.timeline_more ? '+' : '') + ' visits', 'timeline');
    if (!tlPage && d.timeline.length) tlNewest = d.timeline[0].start;
    if (tlPage || d.timeline_more) document.getElementById('tl-body').appendChild(pager(tlPage, d.timeline_more, function (to) {
      if (to && !tlPage) tlUntil = tlNewest;
      tlPage = to;
      draw().then(function () { const tb = document.getElementById('tl-body'); if (tb) tb.scrollIntoView({ block: 'start' }); });
    }, d.timeline_pages));

    wireNeeds(main);
    sizeBars(main); sizeChart(main);
    main.querySelectorAll('[data-site]').forEach(function (b) {
      b.addEventListener('click', function () { location.hash = '#/activity?client=' + encodeURIComponent(ip) +
        '&site=' + encodeURIComponent(b.dataset.site); });
    });
    lsDeviceCard(document.getElementById('ls-slot'), d.ip, (d.about || {}).mac || '', d.auto_name || d.name || '');
    deviceExtCard(document.getElementById('ext-slot'), d.ip, hours);
    deviceAgentCard(document.getElementById('agent-slot'), d.ip, hours);
    deviceShotsCard(document.getElementById('dshots-slot'), d.ip, hours);
    document.getElementById('why-form').addEventListener('submit', function (ev) {
      ev.preventDefault();
      const v = ev.target.site.value.trim().replace(/^https?:\/\//, '').split('/')[0];
      if (v) showWhy(ip, v, null);
    });
        main.querySelectorAll('#range button').forEach(function (b) {
      b.addEventListener('click', function () { hours = Number(b.dataset.h); tlPage = 0; draw(); });
    });
    document.getElementById('rename').addEventListener('click', function () { editName(ip, draw); });
    const li = document.getElementById('let-in');
    if (li) li.addEventListener('click', async function () {
      li.disabled = true;
      try { await api('/api/quarantine/let-in', { method: 'POST', body: { ip: ip } }); draw(); } catch (e) { alert(e.message); li.disabled = false; }
    });
    wireRoles(main, draw);
    const se = document.getElementById('scanner-edit');
    if (se) se.addEventListener('click', function () { scannerForm(document.getElementById('scanner-slot'), ip, d.scanner, draw); });
    const idb = document.getElementById('identify-again');
    if (idb) idb.addEventListener('click', async function () {
      idb.disabled = true;
      try {
        await api('/api/devices/' + encodeURIComponent(ip) + '/identify', { method: 'POST' });
        idb.innerHTML = icon('clock') + 'Asking…';
        setTimeout(draw, 15000);
      } catch (e) { alert(e.message); idb.disabled = false; }
    });
  }
  main.innerHTML = '<p class="muted">Loading…</p>';
  await draw();
  timer = setInterval(function () { if (!tlPage) draw(); }, 30000);  // an older timeline page is not live
}

// ---- policy ----
const SECURITY_CATS = ['malware', 'phishing', 'cryptojacking', 'threats', 'newly_registered'];
// always blocked by the filter (policy::HARD): no action of their own
const LOCKED_CATS = ['malware', 'phishing', 'cryptojacking', 'threats'];
const CAT_HELP = {
  malware: 'Sites that spread malicious software', phishing: 'Fake log-in and scam pages',
  cryptojacking: 'Hidden crypto mining in web pages', threats: 'Wider threat-intelligence list',
  newly_registered: 'Sites registered in the last 7-10 days (lists by smet.cz, CC BY 4.0, and WhoisDS)',
  gambling: 'Betting, casinos and poker', games: 'Online games', dating: 'Dating sites and apps',
  social_networks: 'Facebook, Instagram, TikTok and similar', warez: 'Pirated software, films and music',
  filehosting: 'File sharing and upload sites', vpn: 'VPN and proxy services that hide traffic',
  adult: 'Adult content', doh: 'Encrypted-DNS servers that could skip the filter',
};
const SWITCHES = [
  ['block_doh', 'Block encrypted DNS', 'Stops devices from skipping the filter with DNS over HTTPS or TLS.'],
  ['quic', 'Block QUIC (HTTP/3)', 'Browsers use HTTPS over TCP instead. Off: QUIC is allowed and its site names are still checked.'],
  ['safe_search', 'Force SafeSearch', 'Turns on safe results on Google, Bing, DuckDuckGo and YouTube.'],
  ['strip_ech', 'Remove Encrypted Client Hello', 'Keeps site names visible to the filter on sites that hide them.'],
  ['bypass_canaries', 'Turn off browser bypass', 'Tells Firefox and iCloud Private Relay not to go around the filter.'],
];

const AUDIT_TEXT = 'Nothing is blocked, warned about or forced (SafeSearch): everything is only logged, and what would be ' +
  'blocked shows as "Would block" in Activity and on the wall screen. Monitor still logs as Monitor.';
async function policyPage(main) {
  main.innerHTML = '<div class="page-head"><h1>Policy</h1></div><p class="muted">Loading…</p>';
  let p;
  try { p = await api('/api/policy'); } catch (e) {
    main.innerHTML = '<div class="page-head"><h1>Policy</h1></div><p class="form-error">' + esc(e.message) + '</p>';
    return;
  }
  let sy = null;
  try { sy = await api('/api/sync'); } catch (e) { /* the policy page works without it */ }
  try {
    const devs = await api('/api/devices?within=7');
    SEEN = devs.map(function (d) { return d.ip; }).filter(function (a) { return ip4(a) !== null; });
    SEEN_NAMES = {}; SEEN_USERS = {};
    devs.forEach(function (d) { if (d.user) SEEN_USERS[d.ip] = d.user; });
    devs.forEach(function (d) { const n = [d.name, d.pc_name].filter(Boolean); if (n.length) SEEN_NAMES[d.ip] = n; });
  } catch (e) { SEEN = []; }
  let A = null;
  let SEEN_APPS = {};
  try { A = await api('/api/apps'); } catch (e) { /* the policy page works without it */ }
  try { if (A) SEEN_APPS = (await api('/api/apps/seen?days=7')).apps; } catch (e) { /* counts are optional */ }
  let DL = null, INS = null;
  try { DL = await api('/api/downloads'); } catch (e) { /* the policy page works without it */ }
  try { INS = await api('/api/settings/inspection'); } catch (e) { /* only for the hint */ }
  let TEMP = [];    // sites allowed for a while (tempallow.py)
  try { TEMP = (await api('/api/allow-temp')).items; } catch (e) { /* the policy page works without it */ }
  let LIM = null;   // today's use of each time and data limit (as saved)
  try { LIM = await api('/api/limits'); } catch (e) { /* the policy page works without it */ }
  let groups = JSON.parse(JSON.stringify(p.groups));
  let version = p.version, sel = 0, dirty = false, saving = false;
  function isByWho(x) { return (x.ad_groups || []).length > 0 || (x.device_names || []).length > 0; }
  function addrHint(x) {
    return isByWho(x)
      ? 'Leave empty, or 0.0.0.0/0 and ::/0, for the whole network. Or list subnets to use this group only there (one site or building).'
      : 'A device gets the group with the most specific match. 0.0.0.0/0 and ::/0 match every device.' +
        (!x.subnets.length ? ' <b>Applies to nobody at this site yet.</b>' : '');
  }
  // what this group gets now, from the devices seen this week (IPv4)
  function coverText(i) {
    const all = seenIPs(), x = groups[i];
    if (!all.length) return '';
    if (isByWho(x)) {
      const pats = (x.device_names || []).map(function (p) {
        return new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
      });
      const scoped = x.subnets.length ? all.filter(function (a) { return groupOf([{ subnets: x.subnets }], a) === 0; }) : all;
      const hit = scoped.filter(function (a) {
        return (SEEN_NAMES[a] || []).some(function (n) { return pats.some(function (re) { return re.test(n); }); });
      });
      return (pats.length ? 'Device names match ' + esc(num(hit.length)) + ' of the devices seen this week' +
        (hit.length ? ' (' + esc(hit.slice(0, 4).map(function (a) { return SEEN_NAMES[a][0]; }).join(', ') + (hit.length > 4 ? '…' : '') + ')') : '') + '. ' : '') +
        ((x.ad_groups || []).length ? 'Signed-in members of the AD groups get it too (the Logged-on users page shows who is where).' : '');
    }
    const byAddr = groups.filter(function (y) { return !isByWho(y); });
    const mine = all.filter(function (a) { return groupOf(byAddr, a) === byAddr.indexOf(x); });
    const n = mine.length, anon = mine.filter(function (a) { return !SEEN_USERS[a]; }).length;
    if (byAddr.length > 1 && n === all.length)
      return '<span class="warn-text">' + icon('alert') + 'Every device seen this week (' + esc(num(n)) + ') gets this group. Say who it ' +
        'is for above (AD groups or device names), or narrow the addresses to this group\'s devices, like 172.16.1.0/24.</span>';
    return 'This group gets ' + esc(num(n)) + ' of the ' + esc(num(all.length)) + ' devices seen this week' +
      (n ? ': ' + esc(num(n - anon)) + ' signed in, ' + esc(num(anon)) + ' not signed in' : '') + '.' +
      (n && anon && n - anon ? ' Signed-in devices go to a group chosen by who first, when one covers them.' : '');
  }
  const cats = p.categories.filter(function (c) { return c.category !== 'doh'; });
  leaveCheck = function () { return !dirty || confirm('You have unsaved changes. Leave without saving?'); };
  window.onbeforeunload = function () { return dirty ? true : undefined; };

  function lines(a) { return a.join('\n'); }
  function unlines(t) { return t.split(/[\s,]+/).map(function (x) { return x.trim(); }).filter(Boolean); }
  // a category's own action in a group ("games=warn"): '' = follows the mode
  function actOf(g, c) {
    const x = (g.category_actions || []).find(function (a) { return a.split('=')[0] === c; });
    return x ? x.split('=')[1] : '';
  }
  function setAct(g, c, a) {
    g.category_actions = (g.category_actions || []).filter(function (x) { return x.split('=')[0] !== c; });
    if (a) g.category_actions.push(c + '=' + a);
  }
  // Audit only for this group: the whole box, or this group's own switch
  function audOn(g) { return p.mode === 'audit' || !!(g && g.audit); }
  // the "what happens" select on a tile: key is a category, app:<id> or dl:<type>; withOff adds "Off"
  function actPick(g, key, name, on, withOff) {
    const cur = !on ? 'off' : actOf(g, key) || 'block';
    const opts = [['block', 'Block'], ['warn', 'Warn'], ['monitor', 'Monitor (allow, log)']];
    if (withOff) opts.push(['off', 'Off']);
    return '<span class="cat-act"><select data-act="' + esc(key) + '" aria-label="What happens to ' + esc(name) + '">' +
      opts.map(function (o) {
        return '<option value="' + o[0] + '"' + (cur === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
      }).join('') + '</select>' + helpTip('cat_actions') + '</span>';
  }
  function catTile(c, g) {
    const on = g.block_categories.indexOf(c.category) >= 0;
    const off = !c.downloaded && !on;
    // every category can have its own action except the security ones the filter always blocks
    const locked = LOCKED_CATS.indexOf(c.category) >= 0;
    const act = on && !locked ? actOf(g, c.category) || 'block' : '';
    const pick = !locked && !off ? actPick(g, c.category, catName(c.category), on, true) : '';
    return '<label class="tile' + (on ? ' on' : '') + (act ? ' act-' + act : '') + (off ? ' disabled' : '') + '"><input type="checkbox" data-cat="' +
      esc(c.category) + '"' + (on ? ' checked' : '') + (off ? ' disabled' : '') + '><span class="tile-box">' + icon('check') +
      '</span><span class="tile-text"><b>' + esc(catName(c.category)) + '</b><small>' +
      esc(CAT_HELP[c.category] || '') + '</small><small class="muted">' +
      (c.downloaded ? esc(num(c.domains)) + ' sites' : 'Not downloaded - turn it on under Status, Category lists') +
      '</small>' + pick + '</span></label>';
  }
  function exceptOf(g, id) {
    return (g.app_except || []).filter(function (x) { return x.split('=')[0] === id; })
      .map(function (x) { return x.slice(id.length + 1); });
  }
  function setExcept(g, id, list) {
    g.app_except = (g.app_except || []).filter(function (x) { return x.split('=')[0] !== id; })
      .concat(list.map(function (x) { return id + '=' + x; }));
  }
  function seenText(a) {
    const n = SEEN_APPS[a.id];
    return n && n.devices ? 'Seen on ' + num(n.devices) + (n.devices === 1 ? ' device' : ' devices') + ' this week' : '';
  }
  // "Seen on N devices this week" as a link: one device opens its page, more open the list
  function seenLink(a) {
    return '<button type="button" class="link-btn plain-link" data-seen-app="' + esc(a.id) + '" title="Which devices">' +
      esc(seenText(a)) + '</button>';
  }
  async function seenDevices(id) {
    const a = A.apps.find(function (x) { return x.id === id; });
    let r;
    try { r = await api('/api/apps/seen/devices?days=7&app=' + encodeURIComponent(id)); } catch (e) { alert(e.message); return; }
    if (r.devices.length === 1) { location.hash = '#/device?ip=' + encodeURIComponent(r.devices[0].client); return; }
    const bg = document.createElement('div');
    bg.id = 'appseen';
    bg.innerHTML = '<div class="why-back"></div><aside class="why-panel wide" role="dialog" aria-label="Devices using ' + esc(a.name) + '">' +
      '<div class="card-head">' + icon('apps') + '<h2>' + esc(a.name) + ': devices this week</h2></div><div class="card-body">' +
      (r.devices.length ? '<table class="table"><thead><tr><th>Device</th><th>User</th><th class="num">Connections</th><th>Last seen</th></tr></thead><tbody>' +
        r.devices.map(function (d) {
          return '<tr><td><a href="#/device?ip=' + encodeURIComponent(d.client) + '">' + esc(d.name || d.client) + '</a>' +
            (d.name ? ' <span class="muted small mono">' + esc(d.client) + '</span>' : '') + '</td><td>' + esc(d.user || '') + '</td>' +
            '<td class="num">' + esc(num(d.connections)) + '</td><td class="muted">' + esc(new Date(d.last * 1000).toLocaleString(...LOC({ weekday: 'short', hour: 'numeric' }))) + '</td></tr>';
        }).join('') + '</tbody></table>' : '<p class="empty">Not seen this week.</p>') +
      '<div class="btn-row"><button type="button" class="btn ghost" id="as-close">Close</button></div></div></aside>';
    document.body.appendChild(bg);
    const close = function () { bg.remove(); };
    bg.querySelector('.why-back').addEventListener('click', close);
    bg.querySelector('#as-close').addEventListener('click', close);
    bg.querySelectorAll('a').forEach(function (l) { l.addEventListener('click', function () { document.querySelectorAll('#apppv, #appseen').forEach(function (x) { x.remove(); }); }); });
  }
  document.addEventListener('click', function (e) {
    const b = e.target.closest && e.target.closest('[data-seen-app]');
    if (!b || !document.body.contains(b)) return;
    e.preventDefault(); e.stopPropagation();
    seenDevices(b.dataset.seenApp);
  }, true);
  function itTool(id) { return ((A && A.it_tools) || []).indexOf(id) >= 0; }
  // the app is really stopped for the group: ticked and set to Block or Warn (a program's own connections have no
  // warning page, so Warn stops them too), not ticked on Monitor
  function appStops(g, a) {
    return g.block_categories.indexOf('app:' + a.id) >= 0 && actOf(g, 'app:' + a.id) !== 'monitor';
  }
  function appTile(a, g) {
    const on = g.block_categories.indexOf('app:' + a.id) >= 0, pon = g.block_categories.indexOf('app:' + a.id + ':ports') >= 0;
    const how = [];
    if (a.names.length) how.push('Site names');
    if (a.detect.length) how.push('Protocol greeting');
    if (a.ports.length) how.push(pon ? 'Port (rough)' : '<s>Port</s>');
    const act = on ? actOf(g, 'app:' + a.id) || 'block' : '';
    return '<div class="app-tile tile' + (on ? ' on' : '') + (act ? ' act-' + act : '') + (a.protected ? ' prot' : '') + '"><label class="app-main">' +
      '<input type="checkbox" data-app="' + esc(a.id) + '"' + (on ? ' checked' : '') + '><span class="tile-box">' + icon('check') +
      '</span><span class="tile-text"><b>' + esc(a.name) + (a.protected ? ' <span class="badge b-info prot-badge" title="Protected: ' +
      'checked first, never stopped by another app\'s rule">' + icon('shield') + 'Protected</span>' : '') +
      (a.abused && itTool(a.id) ? ' <span class="badge b-ok prot-badge" title="Your IT tool: no remote-control alert while allowed">' +
        icon('check') + 'IT tool</span>' : a.abused ? ' <span class="badge b-bad prot-badge" title="Often used by scammers and attackers">' + icon('alert') +
        'Often abused</span>' : '') + '</b>' +
      '<small class="app-how">' + how.map(function (h) { return '<span>' + h + '</span>'; }).join('') + '</small>' +
      (a.breaks ? '<small class="muted">Breaks: ' + esc(a.breaks) + '</small>' : '') +
      (seenText(a) ? '<small class="app-seen">' + seenLink(a) + '</small>' : '') +
      (exceptOf(g, a.id).length ? '<small class="app-except">' + icon('check') + 'Except ' +
        esc(exceptOf(g, a.id).slice(0, 2).join(', ') + (exceptOf(g, a.id).length > 2 ? '…' : '')) + '</small>' : '') +
      '</span></label>' +
      '<div class="app-extra">' + (on ? actPick(g, 'app:' + a.id, a.name, on, false) : '') + (a.ports.length ? '<label class="check-row' + (on ? '' : ' muted') + '"><input type="checkbox" data-app-ports="' +
        esc(a.id) + '"' + (pon ? ' checked' : '') + (on ? '' : ' disabled') + '> Also by port (rough)</label>' : '') +
      (a.abused && !a.protected ? '<label class="check-row" title="For every group: no remote-control alert while it is allowed or ' +
        'monitored. A group set to Warn or Block still raises it."><input type="checkbox" data-it-tool="' + esc(a.id) + '"' +
        (itTool(a.id) ? ' checked' : '') + (ME.role === 'admin' ? '' : ' disabled') + '> Our IT tool (no alert)</label>' : '') +
      '<button type="button" class="link-btn" data-app-why="' + esc(a.id) + '">What would this break?</button></div></div>';
  }
  function appsBody(g) {
    if (!A || !A.apps.length) return '<div class="card-body"><p class="muted">The app list is not installed.</p></div>';
    const kinds = Object.keys(A.kinds);
    const mode = audOn(g) ? '<b>Audit only:</b> nothing is stopped; app connections show as "Would block" in Activity.' :
      'Set to Block, the app\'s websites show the block page and its own connections are cut. Set to Warn, its websites show the ' +
        'warning page; a program\'s own connections (BitTorrent, a game, a VPN) have no page to show, so they are blocked.';
    return '<div class="card-body"><p class="hint app-intro">Blocking an app stops its websites and the connections the program makes itself, ' +
      'recognised by how it starts talking (its protocol greeting), not by port. ' + mode + ' Protected apps are checked first: ' +
      'blocking another app never stops them. Try a new block with Audit only first, and use "What would this break?" before saving.</p>' +
      (function () {
        const risky = A.apps.filter(function (a) { return a.abused && !a.protected; });
        const on = risky.filter(function (a) { return appStops(g, a); }).length;
        return risky.length ? '<div class="app-risky">' + icon('alert') + '<span><b>Remote-control programs and tunnels often used by ' +
          'scammers and attackers</b><small class="muted">' + esc(num(on)) + ' of ' + esc(num(risky.length)) + ' blocked for this group. ' +
          'Your own IT company\'s tool can stay open with an exception, and ticked as your IT tool so it raises no alert.</small></span><button type="button" class="btn small-btn" id="app-risky">' +
          (on === risky.length ? 'Review' : 'Block them') + '</button></div>' : '';
      })() +
      kinds.map(function (k) {
        const list = A.apps.filter(function (a) { return a.kind === k; });
        return list.length ? '<h3 class="sub-head">' + esc(A.kinds[k]) + '</h3><div class="tiles app-tiles">' +
          list.map(function (a) { return appTile(a, g); }).join('') + '</div>' : '';
      }).join('') + '</div>';
  }
  function dlOn(g) {
    return g.block_categories.filter(function (c) { return c.indexOf('dl:') === 0; }).length;
  }
  // Schedules: categories blocked or allowed at times of day (box clock: p.week_minute when the page loaded)
  const DAYS = [['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'], ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun']];
  const HARD = ['malware', 'phishing', 'cryptojacking', 'threats', 'deny-list', 'doh'];
  const loadedAt = Date.now();
  function hm(t) { const m = /^(\d{1,2}):(\d{2})$/.exec((t || '').trim()); return m ? Number(m[1]) * 60 + Number(m[2]) : null; }
  function schedOn(s) {
    const now = (p.week_minute + Math.floor((Date.now() - loadedAt) / 60000)) % 10080;
    const day = Math.floor(now / 1440), min = now % 1440, a = hm(s.from), b = hm(s.to);
    if (a === null || b === null) return false;
    const days = (s.days || []).length ? s.days : DAYS.map(function (d) { return d[0]; });
    const starts = function (d) { return days.indexOf(DAYS[(d + 7) % 7][0]) >= 0; };
    return a === b ? (starts(day) && min >= a) || (starts(day - 1) && min < a) : a < b ? starts(day) && min >= a && min < b : (starts(day) && min >= a) || (starts(day - 1) && min < b);
  }
  function schedAllow(s) {
    return s._allow !== undefined ? s._allow : (s.allow_categories || []).length > 0 && !(s.block_categories || []).length;
  }
  function schedSummary(s) {
    const d = (s.days || []).length === 7 || !(s.days || []).length ? 'Every day' :
      DAYS.filter(function (x) { return s.days.indexOf(x[0]) >= 0; }).map(function (x) { return x[1]; }).join(', ');
    const a = hm(s.from), b = hm(s.to) === 1440 ? 0 : hm(s.to);
    if (a !== null && a === b) return d + (a === 0 ? ', all day' : ', ' + s.from + ' for 24 hours');
    return d + ', ' + (s.from || '?') + ' to ' + (s.to || '?') + (a !== null && b !== null && b < a ? (b === 0 ? ' (midnight)' : ' (next day)') : '');
  }
  function schedBody(g) {
    const list = g.schedule || [];
    const rows = list.map(function (s, i) {
      const allow = schedAllow(s), picked = allow ? s.allow_categories : (s.block_categories || []);
      const choices = cats.filter(function (c) { return !allow || HARD.indexOf(c.category) < 0; });
      const on = schedOn(s);
      return '<div class="sched' + (on ? ' on' : '') + '" data-sched="' + i + '"><div class="sched-top">' +
        '<input class="sched-name" data-s="name" value="' + esc(s.name) + '" maxlength="64" aria-label="Schedule name">' +
        (on ? '<span class="badge b-ok">On now</span>' : '<span class="badge b-plain">Off now</span>') +
        '<span class="muted small sched-sum">' + esc(schedSummary(s)) + '</span>' +
        '<button type="button" class="btn ghost small-btn" data-s-del>' + icon('x') + 'Remove</button></div>' +
        '<div class="sched-when"><div class="seg text sched-days" role="group" aria-label="Days">' + DAYS.map(function (d) {
          return '<button type="button" data-s-day="' + d[0] + '" class="' + ((s.days || []).indexOf(d[0]) >= 0 ? 'on' : '') + '">' + d[1] + '</button>';
        }).join('') + '</div><label class="sched-time">From<input type="time" data-s="from" value="' + esc(s.from) + '"></label>' +
        '<label class="sched-time">To<input type="time" data-s="to" value="' + esc(s.to === '24:00' ? '00:00' : s.to) + '"></label>' +
        '<label class="sched-time">During this time<select data-s-act><option value="block"' + (allow ? '' : ' selected') +
        '>Also block</option><option value="allow"' + (allow ? ' selected' : '') + '>Allow</option></select></label></div>' +
        '<div class="sched-cats">' + choices.map(function (c) {
          const sel = picked.indexOf(c.category) >= 0;
          return '<button type="button" class="s-chip' + (sel ? (allow ? ' s-allow' : ' s-block') : '') + '" data-s-cat="' +
            esc(c.category) + '" aria-pressed="' + sel + '">' + (sel ? icon(allow ? 'check' : 'ban') : '') + esc(catName(c.category)) + '</button>';
        }).join('') + '</div></div>';
    }).join('');
    return '<div class="card-body"><p class="hint app-intro">Change what this group blocks at times of day: block more during ' +
      'lessons or work hours, or allow something at lunch. Times are the box\'s clock. Security categories always stay blocked.' +
      (audOn(g) ? ' Audit only: nothing is stopped yet; scheduled blocks show as "Would block" in Activity.' : '') + '</p>' +
      rows + '<div class="btn-row"><button type="button" class="btn ghost" id="sched-add">' + icon('plus') + 'Add a schedule</button></div></div>';
  }
  function limitUse(g, l) {
    const lg = LIM && LIM.groups.find(function (x) { return x.group === g.name; });
    const u = lg && lg.limits.find(function (x) { return x.name === l.name; });
    if (!u) return '<p class="hint lim-use">Today: nothing counted yet' + (dirty ? ' (save to start counting a new limit)' : '') + '.</p>';
    const over = u.devices.filter(function (d) { return d.over; });
    const show = u.devices.slice(0, 6).map(function (d) {
      const part = [];
      if (l.minutes) part.push(d.minutes + ' of ' + l.minutes + ' min');
      if (l.mb) part.push(d.mb + ' of ' + l.mb + ' MB');
      return '<span class="lim-dev' + (d.over ? ' over' : '') + '">' + devLink(d.client) + ' <span class="muted">' + esc(part.join(', ')) + '</span>' +
        (d.over ? ' <span class="badge b-bad">Used up</span>' : '') + '</span>';
    }).join('');
    return '<div class="lim-use"><span class="muted small">Today: ' + u.devices_total + ' ' + (u.devices_total === 1 ? 'device' : 'devices') +
      (over.length ? ', <b>' + over.length + ' used up</b>' : '') + '</span>' + (show ? '<div class="lim-devs">' + show + '</div>' : '') + '</div>';
  }
  function limitBody(g) {
    const list = g.limit || [];
    const choices = cats.filter(function (c) { return HARD.indexOf(c.category) < 0 && c.category.indexOf(':') < 0; });
    const rows = list.map(function (l, i) {
      const picked = l.categories || [];
      return '<div class="sched lim" data-lim="' + i + '"><div class="sched-top">' +
        '<input class="sched-name" data-l="name" value="' + esc(l.name) + '" maxlength="64" aria-label="Limit name">' +
        '<button type="button" class="btn ghost small-btn" data-l-del>' + icon('x') + 'Remove</button></div>' +
        '<div class="sched-when"><label class="sched-time">Minutes a day<input type="number" min="1" max="1440" data-l="minutes" placeholder="No time limit" value="' +
        esc(l.minutes || '') + '"></label><label class="sched-time">Megabytes a day<input type="number" min="1" data-l="mb" placeholder="No data limit" value="' +
        esc(l.mb || '') + '"></label><span class="muted small">' + (picked.length ? 'For the categories picked below.' : 'For <b>all traffic</b> (pick categories to narrow it).') +
        '</span></div><div class="sched-cats">' + choices.map(function (c) {
          const sel = picked.indexOf(c.category) >= 0;
          return '<button type="button" class="s-chip' + (sel ? ' s-limit' : '') + '" data-l-cat="' + esc(c.category) + '" aria-pressed="' + sel + '">' +
            (sel ? icon('clock') : '') + esc(catName(c.category)) + '</button>';
        }).join('') + '</div>' + limitUse(g, l) + '</div>';
    }).join('');
    return '<div class="card-body"><p class="hint app-intro">A daily allowance per device: minutes of use, megabytes, or both. When a ' +
      'device has used it up, those sites are blocked for it until midnight (box clock). A minute counts when the device used one of the ' +
      'sites in it. The Always allow list still wins.' +
      (audOn(g) ? ' Audit only: nothing is stopped yet; used-up limits show as "Would block" in Activity.' : '') + '</p>' +
      rows + '<div class="btn-row"><button type="button" class="btn ghost" id="lim-add">' + icon('plus') + 'Add a limit</button></div></div>';
  }
  function dlBody(g) {
    if (!DL) return '<div class="card-body"><p class="muted">Not available.</p></div>';
    const inspected = INS && INS.enabled && (INS.groups || []).indexOf(g.name) >= 0;
    const where = inspected ? 'This group\'s HTTPS is inspected, so its downloads are checked.' :
      '<b>This group\'s HTTPS is not inspected:</b> only downloads over plain HTTP through the proxy are checked. ' +
      'Turn on HTTPS inspection for it (Settings) to check the rest.';
    const mode = audOn(g) ? 'Audit only: nothing is stopped; downloads show as "Would block" in Activity.' :
      'A blocked download shows the block page with the file name (also when set to Warn: a download has no page to continue from).';
    const trusted = DL.sites.filter(function (s) { return s.on; });
    const vendors = [];
    trusted.forEach(function (s) { if (s.vendor && vendors.indexOf(s.vendor) < 0) vendors.push(s.vendor); });
    return '<div class="card-body"><p class="hint app-intro">Stops files that can run or hide malware, by what the file is ' +
      '(its name, its type and its first bytes), not just by how its address ends. ' + where + ' ' + mode + '</p>' +
      '<div class="tiles dl-tiles">' + Object.keys(DL.kinds).map(function (k) {
        const on = g.block_categories.indexOf(k) >= 0, act = on ? actOf(g, k) || 'block' : '';
        return '<label class="tile' + (on ? ' on' : '') + (act ? ' act-' + act : '') + '"><input type="checkbox" data-cat="' + esc(k) + '"' +
          (on ? ' checked' : '') + '><span class="tile-box">' + icon('check') + '</span><span class="tile-text"><b>' + esc(DL.kinds[k].name) +
          '</b><small>' + esc(DL.kinds[k].help) + '</small>' + actPick(g, k, DL.kinds[k].name, on, true) + '</span></label>';
      }).join('') + '</div>' +
      '<div class="dl-trusted">' + icon('shield') + '<span><b>Trusted download sites: ' + esc(num(trusted.length)) + '</b>' +
      '<small class="muted">Never checked, however big the file: ' + esc(vendors.slice(0, 8).join(', ')) +
      (vendors.length > 8 ? ' and more' : '') + '. For all groups.</small></span>' +
      '<button type="button" class="btn ghost small-btn" id="dl-trusted">' + (ME.role === 'admin' ? 'Change' : 'Show') + '</button></div></div>';
  }
  // Trusted download sites: the built-in vendors' download servers (each can be taken off) and the admin's own
  function trustedPanel() {
    const admin = ME.role === 'admin';
    const bg = document.createElement('div');
    bg.id = 'apppv';
    const by = {};
    DL.sites.filter(function (s) { return s.built_in; }).forEach(function (s) { (by[s.vendor] = by[s.vendor] || []).push(s); });
    const own = DL.sites.filter(function (s) { return !s.built_in; });
    bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="Trusted download sites"><div class="card-head">' +
      icon('shield') + '<h2>Trusted download sites</h2></div><div class="card-body"><p class="muted">Downloads from these sites skip ' +
      'the download rules, for every group. They are the vendors\' own download servers. A site covers its subdomains.</p>' +
      '<h3 class="sub-head">Your own</h3><textarea id="dl-own" rows="4" spellcheck="false" placeholder="downloads.example.com"' +
      (admin ? '' : ' disabled') + '>' + esc(own.map(function (s) { return s.site; }).join('\n')) + '</textarea>' +
      '<p class="hint">One site per line. Never add sites where anyone can upload files (GitHub, OneDrive, SharePoint, Google Drive, ' +
      'Dropbox, Discord...): scammers put their files there because the names look safe.</p>' +
      '<h3 class="sub-head">Built in</h3><ul class="trusted-list">' + Object.keys(by).map(function (v) {
        return '<li><b>' + esc(v) + '</b>' + by[v].map(function (s) {
          return '<label class="check-row"><input type="checkbox" data-trusted="' + esc(s.site) + '"' + (s.on ? ' checked' : '') +
            (admin ? '' : ' disabled') + '> ' + esc(s.site) + '</label>';
        }).join('') + '</li>';
      }).join('') + '</ul><p class="save-msg" id="dl-msg"></p>' +
      '<div class="btn-row">' + (admin ? '<button type="button" class="btn" id="dl-save">' + icon('check') + 'Save</button>' : '') +
      '<button type="button" class="btn ghost" id="dl-cancel">' + (admin ? 'Cancel' : 'Close') + '</button></div></div></aside>';
    document.body.appendChild(bg);
    const close = function () { bg.remove(); };
    bg.querySelector('.why-back').addEventListener('click', close);
    bg.querySelector('#dl-cancel').addEventListener('click', close);
    const save = bg.querySelector('#dl-save');
    if (save) save.addEventListener('click', async function () {
      const body = {
        add: bg.querySelector('#dl-own').value.split(/\s+/).filter(Boolean),
        remove: Array.prototype.filter.call(bg.querySelectorAll('[data-trusted]'), function (c) { return !c.checked; })
          .map(function (c) { return c.dataset.trusted; }),
      };
      const msg = bg.querySelector('#dl-msg');
      save.disabled = true;
      try {
        try {
          DL = await api('/api/downloads/trusted', { method: 'PUT', body: body });
        } catch (e) {
          if (e.status !== 409 || !confirm(e.message)) throw e;
          body.force = true;
          DL = await api('/api/downloads/trusted', { method: 'PUT', body: body });
        }
        close(); draw();
      } catch (e) {
        msg.textContent = e.message; msg.className = 'save-msg bad'; save.disabled = false;
      }
    });
  }
  function appsOn(g) {
    return g.block_categories.filter(function (c) { return /^app:[^:]+$/.test(c); }).length;
  }
  // how a device gets its group: by who (tab order, first match), then by address (most specific), then the catch-all
  let flowOpen = true;
  try { flowOpen = localStorage.getItem('wsa-order-flow') !== '0'; } catch (e) { /* default open */ }
  function orderFlow() {
    const all = function (x) { return (x.subnets || []).some(function (n) { return n === '0.0.0.0/0' || n === '::/0'; }); };
    const who = [], addr = [];
    let rest = null, iot = null;
    groups.forEach(function (x, i) {
      if (x.kind === 'iot') iot = i;
      else if (isByWho(x)) who.push(i);
      else if (all(x) && rest === null) rest = i;
      else addr.push(i);
    });
    const chip = function (i, n) {
      const x = groups[i];
      const what = isByWho(x) ? (x.ad_groups || []).concat(x.device_names || []).slice(0, 2).join(', ') +
        ((x.ad_groups || []).length + (x.device_names || []).length > 2 ? '…' : '') : (x.subnets || []).slice(0, 2).join(', ');
      return '<button type="button" class="of-chip' + (i === sel ? ' on' : '') + '" data-of="' + i + '">' +
        (n ? '<span class="of-n">' + n + '</span>' : '') + '<span><b>' + esc(x.name) + '</b>' +
        (what ? '<small>' + esc(what) + '</small>' : '') + '</span></button>';
    };
    const stage = function (k, title, rule, body) {
      return '<div class="of-stage"><div class="of-k">' + k + '</div><div class="of-title">' + title + '</div><div class="of-rule">' + rule +
        '</div><div class="of-chips">' + body + '</div></div>';
    };
    const head = '<button type="button" class="of-toggle" id="of-toggle" aria-expanded="' + flowOpen + '">' + icon('arrow') +
      '<b>How a device gets its group</b><span class="muted small">' + (flowOpen ? 'Hide' : 'Show') + '</span></button>';
    if (!flowOpen) return '<section class="order-flow closed">' + head + '</section>';
    return '<section class="order-flow">' + head +
      '<p class="of-intro">Like firewall rules read from the top: each device is checked in this order and gets the <b>first</b> group ' +
      'it matches. The groups after that are not looked at.</p>' +
      '<div class="of-stages">' +
      stage('1', 'By who', 'Signed-in person\'s AD groups, or the device\'s name. Tabs left to right: <b>first match wins</b>' +
        (who.length > 1 ? ' (use Move left to change the order)' : '') + '.',
        who.length ? who.map(function (i, n) { return chip(i, n + 1); }).join('<span class="of-then">›</span>') : '<span class="muted small">None yet</span>') +
      stage('2', 'By address', 'The <b>most specific</b> address wins: one computer beats a subnet, a small subnet beats a big one. Order does not matter.',
        addr.length ? addr.map(function (i) { return chip(i); }).join('') : '<span class="muted small">None yet</span>') +
      stage('3', 'Everyone else', 'Every device nothing above took.',
        rest !== null ? chip(rest) : '<span class="of-warn">' + icon('alert') + 'No group covers every device: the rest are not filtered.</span>') +
      '</div><div class="of-arrow" aria-hidden="true"><span>Checked this way</span></div>' +
      '<p class="of-foot muted small">Before all this, addresses passing through from other sites (and the don\'t-filter list) are never filtered' +
      (iot !== null ? ', and devices marked as IoT (Devices page) go to <button type="button" class="link-btn" data-of="' + iot + '">' +
        esc(groups[iot].name) + '</button>, whoever is signed in' : '') + '. ' +
      'Why? next to any line in Activity shows these steps for that device.</p></section>';
  }
  function draw() {
    const g = groups[sel];
    const tabs = '<div class="tabs">' + groups.map(function (x, i) {
      return '<button type="button" class="tab' + (i === sel ? ' on' : '') + '" data-tab="' + i + '">' + (x.kind === 'iot' ? icon('plug') : '') +
        esc(x.name) + (x.audit ? ' <span class="badge b-warn tab-audit">Audit</span>' : '') + '</button>';
    }).join('') + '<button type="button" class="tab add" id="add-group">' + icon('plus') + 'Add group</button>' + helpTip('groups') + '</div>' +
      (sy && sy.joined ? '<p class="sites-note">' + icon('globe') + '<span>Shared with ' + esc(sy.members.length - 1) +
        (sy.members.length === 2 ? ' other site' : ' other sites') + ': changes here go to all of them. Which devices a group ' +
        'covers (addresses) stays at each site. <a href="#/sites">Sites</a></span></p>' : '');
    const sec = cats.filter(function (c) { return SECURITY_CATS.indexOf(c.category) >= 0; });
    const con = cats.filter(function (c) { return SECURITY_CATS.indexOf(c.category) < 0; });
    const catsBody = '<div class="card-body"><h3 class="sub-head">Security</h3><div class="tiles">' +
      sec.map(function (c) { return catTile(c, g); }).join('') + '</div><h3 class="sub-head">Content</h3><div class="tiles">' +
      con.map(function (c) { return catTile(c, g); }).join('') + '</div></div>';
    const sw = '<div class="card-body switches"><label class="switch-row audit-row"><span><b>Audit only for this group' + helpTip('enforce') +
      '</b><small class="muted">Only log what this group would block or be warned about; nothing is stopped. Monitor still logs ' +
      'as Monitor.' + (p.mode === 'audit' ? ' <b>The whole box is in Audit only now</b> (switch at the top); this switch says what ' +
        'this group does once that is off.' : '') +
      '</small></span><input type="checkbox" class="switch" data-sw="audit"' + (g.audit ? ' checked' : '') + '></label>' + SWITCHES.map(function (s) {
      const on = s[0] === 'quic' ? g.quic === 'block' : !!g[s[0]];
      return '<label class="switch-row"><span><b>' + esc(s[1]) + helpTip(s[0]) + '</b><small class="muted">' + esc(s[2]) +
        '</small></span><input type="checkbox" class="switch" data-sw="' + s[0] + '"' + (on ? ' checked' : '') + '></label>';
    }).join('') + '<label class="switch-row"><span><b>Ask devices to sign in' + helpTip('captive') + '</b><small class="muted">' +
      'For a guest or Wi-Fi network: a phone or laptop nobody is signed in on opens the sign-in page by itself when it joins ' +
      '(Settings, Directory, Sign-in page).</small></span><input type="checkbox" class="switch" data-sw="captive"' +
      (g.captive ? ' checked' : '') + '></label></div>';
    const allow = '<div class="card-body"><label class="switch-row"><span><b>Allow list only' + helpTip('allow_only') + '</b><small class="muted">' +
      'Lockdown (exams, kiosks): every site not on this list is blocked. Computer names on your network still work.</small></span>' +
      '<input type="checkbox" class="switch" data-sw="allow_only"' + (g.allow_only ? ' checked' : '') + '></label>' +
      '<textarea data-list="allow" rows="7" spellcheck="false" placeholder="example.com">' +
      esc(lines(g.allow)) + '</textarea><p class="hint">One site per line, like example.com. Covers the whole site. Wins over categories. ' +
      'A page address like example.com/maths allows only that part (seen with HTTPS inspection, or on plain HTTP).</p>' +
      ((g.allow || []).length ? '<button type="button" class="btn ghost small-btn" id="allow-review">' + icon('search') +
        'Review this list…</button>' : '') + tempList(g) + '</div>';
    const deny = '<div class="card-body"><textarea data-list="deny" rows="7" spellcheck="false" placeholder="example.com">' +
      esc(lines(g.deny)) + '</textarea><p class="hint">One site per line, like example.com. Covers the whole site. ' +
      'A page address like youtube.com/shorts blocks only that part (seen with HTTPS inspection, or on plain HTTP).</p></div>';
    const byWho = isByWho(g);
    const who = '<div class="card-body form-grid"><label>Group name<input data-f="name" value="' + esc(g.name) +
      '" maxlength="64"></label>' +
      '<h3 class="sub-head">Who it is for' + helpTip('ad_groups') + '</h3>' +
      '<label>Active Directory groups<textarea data-f="ad_groups" rows="2" spellcheck="false" placeholder="Mechanical Engineers">' +
      esc(lines(g.ad_groups || [])) + '</textarea></label>' +
      '<div class="dir-find" id="dir-find" hidden><input id="dir-find-q" list="dir-find-list" placeholder="Find a group in the directory" ' +
      'spellcheck="false" autocomplete="off"><datalist id="dir-find-list"></datalist><button type="button" class="btn ghost small-btn" id="dir-find-add">' +
      icon('plus') + 'Add</button></div>' +
      '<label>Device names<textarea data-f="device_names" rows="2" spellcheck="false" placeholder="KIOSK-*">' +
      esc(lines(g.device_names || [])) + '</textarea></label>' +
      '<p class="hint">Signed-in members of these groups (needs the domain controller script, Logged-on users page), or devices whose ' +
      'name matches (a name you gave on the Devices page, or the computer\'s name in the domain - never a name a device gives itself, ' +
      'which anyone could change): * is any characters, so KIOSK-* is every kiosk. Leave both empty to choose devices by address only, ' +
      'like printers or phones on their own subnet.</p>' +
      '<h3 class="sub-head" id="addr-head">' + (byWho ? 'Where it applies' : 'Which devices') + '</h3>' +
      '<label><span id="addr-label">' + (byWho ? 'Only on these networks' : 'Addresses or subnets') + '</span>' +
      '<textarea data-f="subnets" rows="3" spellcheck="false" placeholder="' + (byWho ? 'Everywhere' : '172.16.1.0/24') + '">' +
      esc(lines(g.subnets)) + '</textarea></label><p class="hint" id="addr-hint">' + addrHint(g) + '</p>' +
      '<p class="hint" id="who-count">' + coverText(sel) + '</p>' +
      (groups.length > 1 ? '<p class="hint">When a device fits more than one group: groups chosen by who come first, in ' +
        'order from the left; then the most specific address.</p>' : '') +
      '<div class="btn-row">' + (sel > 0 ? '<button type="button" class="btn ghost" id="move-left">' + icon('back') + 'Move left</button>' : '') +
      (groups.length > 1 && (sel > 0 || g.subnets.indexOf('0.0.0.0/0') < 0) ?
        '<button type="button" class="btn btn-danger" id="del-group">Remove this group</button>' : '') + '</div></div>';
    main.innerHTML = '<div class="page-head"><h1>Policy</h1><div class="head-actions">' +
      '<label class="mode-pick" title="' + esc(AUDIT_TEXT) + '">' + (p.mode === 'audit'
        ? '<span class="badge b-warn live-badge">' + icon('activity') + 'Audit only</span>'
        : '<span class="badge b-ok live-badge">' + icon('check') + 'Live</span>') +
      '<span class="muted">Audit only, whole box' + helpTip('enforce') + '</span><input type="checkbox" class="switch" id="audit-all"' +
      (p.mode === 'audit' ? ' checked' : '') + '></label><span class="save-msg" id="save-msg"></span>' +
      '<button class="btn" id="save"' + (dirty && !saving ? '' : ' disabled') + '>' + (saving ? 'Saving…' : 'Save and apply') +
      '</button></div></div>' + (audOn(g) ? '<a class="review-banner" href="#/review">' + icon('list') + '<span><b>Before ' +
        'going live:</b> review what would be blocked, and allow the mistakes first.' +
        '</span><span class="right">Review blocks ›</span></a>' : '') + '<div id="pc-slot"></div>' + tabs + orderFlow() +
      '<div class="grid policy">' +
      card('purple', 'tag', 'Blocked categories', catsBody,
        esc(g.block_categories.filter(function (c) { return c !== 'doh' && c.indexOf(':') < 0; }).length) + ' on', 'categories') +
      '<div class="stack">' + card('blue', 'shield', 'Protection', sw, null, 'protection') +
      card('teal', 'users', 'Applies to', who, null, 'groups') + '</div>' +
      '<div class="stack">' + card('green', 'check', 'Always allow', allow, esc(g.allow.length) + ' sites', 'allow') +
      card('red', 'ban', 'Always block', deny, esc(g.deny.length) + ' sites', 'deny') + '</div></div>' +
      '<div class="grid one apps-grid">' + card('amber', 'apps', 'Apps', appsBody(g), esc(appsOn(g)) + ' blocked', 'apps') + '</div>' +
      '<div class="grid one apps-grid">' + card('blue', 'clock', 'Schedules', schedBody(g),
        (g.schedule || []).length ? esc((g.schedule || []).filter(schedOn).length) + ' of ' + esc((g.schedule || []).length) + ' on now' : null,
        'schedules') + '</div>' +
      '<div class="grid one apps-grid">' + card('teal', 'clock', 'Time and data limits', limitBody(g),
        (g.limit || []).length ? esc((g.limit || []).length) + ((g.limit || []).length === 1 ? ' limit' : ' limits') : null, 'limits') + '</div>' +
      '<div class="grid one apps-grid">' + card('red', 'download', 'Downloads', dlBody(g), esc(dlOn(g)) + ' blocked', 'downloads') + '</div>';
    document.getElementById('pc-slot').appendChild(siteCheck);
    wire();
    if (g.kind === 'iot') iotView(g);
    modeNote('policy');
    const aa = document.getElementById('audit-all');
    aa.addEventListener('change', async function () {
      const m = aa.checked ? 'audit' : 'block';
      if (!aa.checked && dirty) {
        alert('Save your changes first (Save and apply), so each group\'s own Audit only switch is in place before going live.');
        aa.checked = true; return;
      }
      const live = groups.filter(function (x) { return !x.audit; }).map(function (x) { return x.name; });
      const stay = groups.filter(function (x) { return x.audit; }).map(function (x) { return x.name; });
      if (!confirm(aa.checked ? 'Audit only for the whole box?\n\n' + AUDIT_TEXT
        : 'Go live?\n\n' + (live.length ? 'Starts blocking, warning and monitoring as set: ' + live.join(', ') + '.'
          : 'No group starts blocking: every group has its own Audit only switch on.') +
          (stay.length ? '\nStays in Audit only (its own switch): ' + stay.join(', ') + '.' : ''))) {
        aa.checked = !aa.checked; return;
      }
      aa.disabled = true;
      const word = aa.checked ? 'Audit only' : 'Live';
      let ok = false;
      try {
        const r = await api('/api/policy/mode', { method: 'PUT', body: { mode: m }, busy: 'Switching to ' + word + '\u2026' });
        p.mode = r.mode; p.version = r.version; version = r.version; ok = true;
      } catch (e) { alert(e.message); }
      refreshMode();
      draw();
      const sm2 = document.getElementById('save-msg');
      if (ok && sm2 && !dirty) { sm2.className = 'save-msg ok'; sm2.textContent = 'Now ' + word + '. The filter applies it within a few seconds.'; }
    });
  }
  // The IoT group: its settings follow from what it is; only its Always allow and Always block lists are edited here
  function iotView(g) {
    const grid = main.querySelector('.grid.policy');
    Array.prototype.slice.call(grid.children, 0, 2).forEach(function (el) { el.hidden = true; });
    main.querySelectorAll('.apps-grid').forEach(function (el) { el.hidden = true; });
    grid.insertAdjacentHTML('afterbegin', card('blue', 'plug', 'IoT devices', '<div class="card-body iot-body"><p>Things nobody signs in ' +
      'on: TVs, Chromecasts, speakers, printers, cameras. Mark a device as IoT on the <a href="#/devices">Devices</a> page (the ' +
      'box suggests likely ones); it is followed by its network card, so it stays here when its address changes.</p><ul class="iot-rules">' +
      '<li>' + icon('check') + 'No content filtering, no warnings, no time limits</li>' +
      '<li>' + icon('check') + 'Never asked to sign in</li>' +
      '<li>' + icon('check') + 'Encrypted DNS and QUIC allowed (many TVs and speakers need them)</li>' +
      '<li>' + icon('shield') + 'Malware, phishing, crypto mining and security threats stay blocked</li>' +
      '<li>' + icon('activity') + 'Everything is still logged in Activity and on the device\u2019s page</li></ul>' +
      '<p class="hint">Because IoT devices have their own group, blocking something in another group never breaks a Chromecast ' +
      'or a printer. To stop one IoT device reaching a site, use Always block here.</p><div id="iot-devs" class="muted">Loading the ' +
      'devices…</div></div>', null, 'iot'));
    api('/api/devices?within=3650').then(function (list) {
      const el = document.getElementById('iot-devs');
      if (!el) return;
      const iot = list.filter(function (d) { return d.iot; });
      el.className = '';
      el.innerHTML = '<h3 class="sub-head">' + esc(num(iot.length)) + (iot.length === 1 ? ' device' : ' devices') + '</h3>' +
        (iot.length ? '<ul class="iot-devs">' + iot.map(function (d) {
          return '<li><a href="#/device?ip=' + encodeURIComponent(d.ip) + '">' + esc(d.name || d.auto_name || d.ip) + '</a> <span class="mono muted">' +
            esc(d.ip) + '</span></li>';
        }).join('') + '</ul>' : '<p class="muted">None marked yet.</p>');
    }).catch(function () { /* the list is optional */ });
  }
  function changed() {
    dirty = true;
    const b = document.getElementById('save');
    b.disabled = false;
    document.getElementById('save-msg').textContent = 'Unsaved changes';
    document.getElementById('save-msg').className = 'save-msg';
  }
  // the order chart follows the edits as they are typed (name, who, addresses), not only after saving
  function wireFlow(root) {
    const oft = root.querySelector('#of-toggle');
    if (oft) oft.addEventListener('click', function () {
      flowOpen = !flowOpen;
      try { localStorage.setItem('wsa-order-flow', flowOpen ? '1' : '0'); } catch (e) { /* not kept */ }
      draw();
    });
    root.querySelectorAll('[data-of]').forEach(function (b) {
      b.addEventListener('click', function () { sel = +b.dataset.of; draw(); });
    });
  }
  function refreshFlow() {
    const old = main.querySelector('.order-flow');
    if (!old) return;
    const t = document.createElement('div'); t.innerHTML = orderFlow();
    const neu = t.firstElementChild; old.replaceWith(neu); wireFlow(neu);
  }
  function wire() {
    const g = groups[sel];
    wireFlow(main.querySelector('.order-flow') || main);
    main.querySelectorAll('[data-tab]').forEach(function (b) {
      b.addEventListener('click', function () { sel = Number(b.dataset.tab); draw(); });
    });
    document.getElementById('add-group').addEventListener('click', function () { templatePanel(g); });
    const del = document.getElementById('del-group');
    if (del) del.addEventListener('click', function () {
      if (!confirm('Remove the group "' + g.name + '"? Its devices move to the next matching group.')) return;
      groups.splice(sel, 1); sel = 0; dirty = true; draw();
    });
    main.querySelectorAll('[data-cat]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        const c = cb.dataset.cat;
        g.block_categories = g.block_categories.filter(function (x) { return x !== c; });
        if (cb.checked) g.block_categories.push(c); else setAct(g, c, '');
        changed(); draw();
      });
    });
    function setRule(key, on) {
      g.block_categories = g.block_categories.filter(function (x) { return x !== key; });
      if (on) g.block_categories.push(key);
    }
    main.querySelectorAll('[data-app]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        const a = A.apps.find(function (x) { return x.id === cb.dataset.app; });
        if (cb.checked && a.protected && !confirm(a.name + ' is a protected app: other app rules never stop it. Block it for "' +
            g.name + '" anyway?\n\nBreaks: ' + (a.breaks || 'nothing else we know of.'))) { cb.checked = false; return; }
        setRule('app:' + a.id, cb.checked);
        if (!cb.checked) { setRule('app:' + a.id + ':ports', false); setAct(g, 'app:' + a.id, ''); }
        changed(); draw();
        if (cb.checked) appPreview(a, false, function () { setRule('app:' + a.id, false); draw(); });
      });
    });
    main.querySelectorAll('[data-it-tool]').forEach(function (cb) {
      cb.addEventListener('change', async function () {  // box-wide, saved at once (not part of the group's Save)
        try {
          const r = await api('/api/wall/it-tools', { method: 'PUT', body: { app: cb.dataset.itTool, on: cb.checked } });
          A.it_tools = r.it_tools; draw();
        } catch (e) { cb.checked = !cb.checked; alert(e.message); }
      });
    });
    main.querySelectorAll('[data-app-ports]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        const a = A.apps.find(function (x) { return x.id === cb.dataset.appPorts; });
        setRule('app:' + a.id + ':ports', cb.checked);
        changed(); draw();
        if (cb.checked) appPreview(a, true, function () { setRule('app:' + a.id + ':ports', false); draw(); });
      });
    });
    main.querySelectorAll('[data-act]').forEach(function (sel) {
      sel.addEventListener('click', function (ev) { ev.stopPropagation(); });
      sel.addEventListener('change', function () {
        const c = sel.dataset.act, v = sel.value;
        g.block_categories = g.block_categories.filter(function (x) { return x !== c; });
        if (v !== 'off') g.block_categories.push(c);
        setAct(g, c, v === 'off' || v === 'block' ? '' : v);
        changed(); draw();
      });
    });
    const dt = document.getElementById('dl-trusted');
    if (dt) dt.addEventListener('click', trustedPanel);
    document.getElementById('sched-add').addEventListener('click', function () {
      g.schedule = g.schedule || [];
      g.schedule.push({ name: 'Schedule ' + (g.schedule.length + 1), days: ['mon', 'tue', 'wed', 'thu', 'fri'], from: '09:00', to: '15:00',
        block_categories: [], allow_categories: [] });
      changed(); draw();
      const n = main.querySelectorAll('.sched-name');
      n[n.length - 1].select();
    });
    main.querySelectorAll('[data-sched]').forEach(function (row) {
      const s = g.schedule[Number(row.dataset.sched)];
      const sum = function () { row.querySelector('.sched-sum').textContent = schedSummary(s); };
      row.querySelector('[data-s="name"]').addEventListener('input', function (ev) { s.name = ev.target.value; changed(); });
      row.querySelectorAll('[data-s="from"], [data-s="to"]').forEach(function (t) {
        t.addEventListener('change', function () { s[t.dataset.s] = t.value; changed(); draw(); });
      });
      row.querySelectorAll('[data-s-day]').forEach(function (b) {
        b.addEventListener('click', function () {
          const d = b.dataset.sDay;
          s.days = (s.days || []).filter(function (x) { return x !== d; });
          if (!b.classList.contains('on')) s.days.push(d);
          s.days = DAYS.map(function (x) { return x[0]; }).filter(function (x) { return s.days.indexOf(x) >= 0; });
          b.classList.toggle('on'); sum(); changed(); draw();
        });
      });
      row.querySelector('[data-s-act]').addEventListener('change', function (ev) {
        const all = (s.block_categories || []).concat(s.allow_categories || []);
        s._allow = ev.target.value === 'allow';
        if (s._allow) {
          s.allow_categories = all.filter(function (c) { return HARD.indexOf(c) < 0; }); s.block_categories = [];
        } else { s.block_categories = all; s.allow_categories = []; }
        changed(); draw();
      });
      row.querySelectorAll('[data-s-cat]').forEach(function (b) {
        b.addEventListener('click', function () {
          const key = schedAllow(s) ? 'allow_categories' : 'block_categories';
          const c = b.dataset.sCat;
          const has = (s[key] || []).indexOf(c) >= 0;
          s[key] = (s[key] || []).filter(function (x) { return x !== c; });
          if (!has) s[key].push(c);
          changed(); draw();
        });
      });
      row.querySelector('[data-s-del]').addEventListener('click', function () {
        if (!confirm('Remove the schedule "' + s.name + '"?')) return;
        g.schedule.splice(Number(row.dataset.sched), 1); changed(); draw();
      });
    });
    document.getElementById('lim-add').addEventListener('click', function () {
      g.limit = g.limit || [];
      g.limit.push({ name: 'Limit ' + (g.limit.length + 1), categories: [], minutes: 60 });
      changed(); draw();
      const n = main.querySelectorAll('.lim .sched-name');
      n[n.length - 1].select();
    });
    main.querySelectorAll('[data-lim]').forEach(function (row) {
      const l = g.limit[Number(row.dataset.lim)];
      row.querySelector('[data-l="name"]').addEventListener('input', function (ev) { l.name = ev.target.value; changed(); });
      row.querySelectorAll('[data-l="minutes"], [data-l="mb"]').forEach(function (t) {
        t.addEventListener('change', function () {
          const v = parseInt(t.value, 10);
          if (v > 0) l[t.dataset.l] = v; else delete l[t.dataset.l];
          changed();
        });
      });
      row.querySelectorAll('[data-l-cat]').forEach(function (b) {
        b.addEventListener('click', function () {
          const c = b.dataset.lCat, has = (l.categories || []).indexOf(c) >= 0;
          l.categories = (l.categories || []).filter(function (x) { return x !== c; });
          if (!has) l.categories.push(c);
          changed(); draw();
        });
      });
      row.querySelector('[data-l-del]').addEventListener('click', function () {
        if (!confirm('Remove the limit "' + l.name + '"?')) return;
        g.limit.splice(Number(row.dataset.lim), 1); changed(); draw();
      });
    });
    const rb = document.getElementById('app-risky');
    if (rb) rb.addEventListener('click', function () { riskyPanel(); });
    main.querySelectorAll('[data-app-why]').forEach(function (b) {
      b.addEventListener('click', function () {
        const a = A.apps.find(function (x) { return x.id === b.dataset.appWhy; });
        appPreview(a, g.block_categories.indexOf('app:' + a.id + ':ports') >= 0, null);
      });
    });
    main.querySelectorAll('[data-sw]').forEach(function (cb) {
      cb.addEventListener('change', function () {
        if (cb.dataset.sw === 'quic') g.quic = cb.checked ? 'block' : 'allow'; else g[cb.dataset.sw] = cb.checked;
        changed();
        if (cb.dataset.sw === 'audit') draw();
      });
    });
    main.querySelectorAll('[data-list]').forEach(function (t) {
      t.addEventListener('input', function () { g[t.dataset.list] = unlines(t.value); changed(); });
    });
    main.querySelectorAll('[data-temp]').forEach(function (b) { b.addEventListener('click', function () { tempAct(b); }); });
    const rv = document.getElementById('allow-review');
    if (rv) rv.addEventListener('click', function () { reviewPanel(g); });
    main.querySelector('[data-f="name"]').addEventListener('input', function (ev) {
      g.name = ev.target.value; main.querySelector('.tab.on').textContent = g.name || '(no name)'; changed(); refreshFlow();
    });
    main.querySelector('[data-f="subnets"]').addEventListener('input', function (ev) {
      g.subnets = unlines(ev.target.value); changed(); refreshFlow();
      document.getElementById('addr-hint').innerHTML = addrHint(g);
      document.getElementById('who-count').innerHTML = coverText(sel);
    });
    function whoChanged() {
      const by = isByWho(g);
      document.getElementById('addr-head').textContent = by ? 'Where it applies' : 'Which devices';
      document.getElementById('addr-label').textContent = by ? 'Only on these networks' : 'Addresses or subnets';
      main.querySelector('[data-f="subnets"]').placeholder = by ? 'Everywhere' : '172.16.1.0/24';
      document.getElementById('addr-hint').innerHTML = addrHint(g);
      document.getElementById('who-count').innerHTML = coverText(sel);
      refreshFlow();
    }
    main.querySelector('[data-f="ad_groups"]').addEventListener('input', function (ev) { g.ad_groups = unlines(ev.target.value); changed(); whoChanged(); });
    dirFinder(main.querySelector('[data-f="ad_groups"]'));
    main.querySelector('[data-f="device_names"]').addEventListener('input', function (ev) { g.device_names = unlines(ev.target.value); changed(); whoChanged(); });
    const ml = document.getElementById('move-left');
    if (ml) ml.addEventListener('click', function () {
      const x = groups.splice(sel, 1)[0]; groups.splice(sel - 1, 0, x); sel -= 1; dirty = true; draw();
    });
    document.getElementById('save').addEventListener('click', save);
  }
  async function save() {
    saving = true; draw();
    let msg, ok = false;
    try {
      const r = await api('/api/policy', { method: 'PUT', body: { version: version, groups: groups } });
      version = r.version; ok = true; dirty = false;
      const fresh = await api('/api/policy');
      groups = fresh.groups; version = fresh.version;
      if (sel >= groups.length) sel = 0;
      try { LIM = await api('/api/limits'); } catch (e) { /* keep the last */ }
      msg = 'Saved. The filter is using the new settings.';
    } catch (e) { msg = e.message; }
    saving = false; draw();
    const m = document.getElementById('save-msg');
    m.textContent = msg; m.className = 'save-msg ' + (ok ? 'ok' : 'bad');
    if (!ok) document.getElementById('save').disabled = false;
  }
  // Add group: start from this group, or from a template (Guest, Lockdown, Staff)
  async function templatePanel(g) {
    const copyGroup = groupCopy;
    let domain = '';
    try {
      const d = await api('/api/directory');
      domain = (d.base || '').split(',').map(function (x) { return x.trim(); }).filter(function (x) { return /^dc=/i.test(x); })
        .map(function (x) { return x.slice(3).toLowerCase(); }).join('.');
    } catch (e) { /* no directory */ }
    const have = {};
    cats.forEach(function (c) { have[c.category] = true; });
    const pick = function (xs) { return xs.filter(function (c) { return have[c]; }); };
    const secu = pick(['malware', 'phishing', 'cryptojacking', 'threats']);
    const base = function (name) {
      return { name: name, subnets: [], ad_groups: [], device_names: [], block_categories: secu.slice(), allow: [], deny: [],
        safe_search: false, strip_ech: true, bypass_canaries: true, block_doh: true, quic: 'block', app_except: [], schedule: [], limit: [],
        category_actions: [] };
    };
    const T = [
      ['copy', 'Copy of ' + g.name, 'Everything ' + g.name + ' does (each category\'s and app\'s action, Always allow and Always block, ' +
        'schedules, limits and switches), for the whole network to start with. Only who it is for starts empty.', function () {
        return copyGroup(g);
      }],
      ['guest', 'Guests', 'Guest Wi-Fi: security, adult, gambling, illegal downloads and VPNs blocked, SafeSearch on, 2 GB a day per device.',
        function () {
          return Object.assign(base('Guests'), { block_categories: secu.concat(pick(['adult', 'gambling', 'dating', 'warez', 'vpn', 'newly_registered'])),
            safe_search: true, limit: [{ name: 'Data a day', categories: [], minutes: null, mb: 2000 }] });
        }],
      ['lockdown', 'Lockdown', 'Allow list only (exams, kiosks): nothing but the sites you list.' + (domain ? ' Your domain (' + domain +
        ') is already on the list so sign-in keeps working.' : ''), function () {
          return Object.assign(base('Lockdown'), { allow_only: true, safe_search: true, allow: domain ? [domain] : [] });
        }],
      ['staff', 'Staff', 'Security categories only: malware, phishing, crypto-mining and threats stay blocked, everything else is allowed.',
        function () { return base('Staff'); }],
    ];
    const bg = document.createElement('div');
    bg.id = 'allowpv';
    bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="Add a group"><div class="card-head">' +
      '<span class="i">' + icon('plus') + '</span><h2>Add a group</h2><button type="button" class="icon-btn why-x" title="Close">' + icon('x') +
      '</button></div><div class="card-body"><h3 class="sub-head">Start from' + helpTip('templates') + '</h3>' + T.map(function (t, i) {
        return '<label class="tpl-row"><input type="radio" name="tpl" value="' + i + '"' + (i === 0 ? ' checked' : '') + '><span><b>' +
          esc(t[1]) + '</b><small class="muted">' + esc(t[2]) + '</small></span></label>';
      }).join('') + '<p class="hint">You can change everything afterwards. Guests, Lockdown and Staff start with nobody in them: say who ' +
      'they are for (addresses, Active Directory groups or device names), then Save.</p><div class="btn-row"><button type="button" class="btn" ' +
      'id="tpl-go">' + icon('plus') + 'Add</button><button type="button" class="btn ghost" id="tpl-cancel">Cancel</button></div></div></aside>';
    document.body.appendChild(bg);
    const close = function () { bg.remove(); };
    bg.querySelector('.why-back').addEventListener('click', close);
    bg.querySelector('.why-x').addEventListener('click', close);
    bg.querySelector('#tpl-cancel').addEventListener('click', close);
    bg.querySelector('#tpl-go').addEventListener('click', function () {
      const t = T[Number(bg.querySelector('[name="tpl"]:checked').value)];
      const ng = t[3]();
      let n = ng.name, k = 2;
      while (groups.some(function (x) { return x.name === n; })) n = ng.name + ' ' + k++;
      ng.name = n;
      close();
      groups.push(ng);
      sel = groups.length - 1; dirty = true; draw();
      const f = t[0] === 'copy' ? main.querySelector('[data-f="name"]') : main.querySelector('[data-f="subnets"]');
      if (f) { f.focus(); if (t[0] === 'copy') f.select(); }
    });
  }
  // Check a site: what every group does with it (kept across redraws)
  const siteCheck = document.createElement('section');
  siteCheck.className = 'card accent-blue site-check';
  siteCheck.innerHTML = '<form class="card-body why-form" id="pc-form"><span class="pc-label">' + icon('search') + '<b>Check a site</b>' +
    helpTip('site_check') + '</span><input type="text" name="site" placeholder="Site, for example facebook.com" autocomplete="off" required>' +
    '<button class="btn" type="submit">Check</button></form><div id="pc-out"></div>';
  async function runCheck(site) {
    const out = siteCheck.querySelector('#pc-out');
    out.innerHTML = '<p class="muted pad">Checking…</p>';
    let r;
    try { r = await api('/api/explain/all?name=' + encodeURIComponent(site)); }
    catch (e) { out.innerHTML = '<p class="form-error pad">' + esc(e.message) + '</p>'; return; }
    out.innerHTML = siteCheckHtml(r) + '<div class="card-body why-needs"></div>';
    needsInto(out.querySelector('.why-needs'), r.name || site, '', '');
    wireAllow(out, async function () {
      try {
        const fresh = await api('/api/policy');
        if (!dirty) { groups = fresh.groups; version = fresh.version; draw(); }
      } catch (e) { /* keep */ }
      runCheck(site);
    });
  }
  siteCheck.querySelector('#pc-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    const v = ev.currentTarget.site.value.trim();
    if (v) runCheck(v);
  });
  // Review the Always allow list: unused for 90 days, or now in a security category
  async function reviewPanel(g) {
    if (dirty) { alert('Save or undo your other changes first.'); return; }
    let r;
    try { r = await api('/api/allow-review?group=' + encodeURIComponent(g.name)); } catch (e) { alert(e.message); return; }
    const admin = ME.role === 'admin';
    r.entries.forEach(function (x) { if (x.until) x.unused = false; });  // ends by itself anyway
    const flagged = r.entries.filter(function (x) { return x.danger || x.unused; });
    const rows = r.entries.slice().sort(function (a, b) { return (b.danger ? 2 : b.unused ? 1 : 0) - (a.danger ? 2 : a.unused ? 1 : 0) || a.lookups - b.lookups; })
      .map(function (x) {
        const flag = x.danger ? '<span class="badge b-bad">' + esc(catName(x.danger)) + ' now</span>'
          : x.unused ? '<span class="badge b-warn">Not used</span>' : '';
        return '<tr><td>' + (admin ? '<input type="checkbox" data-rv="' + esc(x.entry) + '"' + (x.danger || x.unused ? ' checked' : '') + '>' : '') +
          '</td><td class="mono">' + esc(x.entry) + (x.until ? '<div class="muted small">' + esc(untilText(x.until)) + '</div>' : '') +
          '</td><td>' + flag + '</td><td class="num">' + esc(num(x.lookups)) + '</td><td>' + (x.last ? esc(ago(x.last)) : '<span class="muted">never</span>') +
          '</td></tr>';
      }).join('');
    const bg = document.createElement('div');
    bg.id = 'allowpv';
    bg.innerHTML = '<div class="why-back"></div><aside class="why-panel wide" role="dialog" aria-label="Review the Always allow list"><div class="card-head">' +
      '<span class="i">' + icon('search') + '</span><h2>Review: ' + esc(g.name) + '</h2><button type="button" class="icon-btn why-x" title="Close">' +
      icon('x') + '</button></div><div class="card-body"><p>' + (flagged.length ? '<b>' + num(flagged.length) + ' of ' + num(r.entries.length) +
      '</b> entries look worth taking off' : 'All ' + num(r.entries.length) + ' entries look fine') + helpTip('allow_review') + '</p>' +
      '<p class="muted small">Not used: no lookups of the site in the last ' + r.days + ' days' + (r.history_days < r.days ? (r.history_days < 1 ? ' (the history only started today)' :
        ' (the history only goes back ' + num(r.history_days) + ' days so far)') : '') + '. In a security category now: the site, or its domain, is on a malware, phishing, ' +
      'crypto-mining or threat list today.</p><div class="table-wrap"><table><thead><tr><th></th><th>Entry</th><th></th>' +
      '<th class="num">Lookups (' + r.days + ' days)</th><th>Last</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
      '<p class="form-error" id="rv-err" hidden></p><p class="save-msg" id="rv-msg"></p>' +
      (admin ? '<div class="btn-row"><button type="button" class="btn btn-danger" id="rv-go">' + icon('x') + 'Take the ticked off</button>' +
        '<button type="button" class="btn ghost" id="rv-cancel">Close</button></div>' : '') + '</div></aside>';
    document.body.appendChild(bg);
    const close = function () { bg.remove(); };
    bg.querySelector('.why-back').addEventListener('click', close);
    bg.querySelector('.why-x').addEventListener('click', close);
    if (!admin) return;
    bg.querySelector('#rv-cancel').addEventListener('click', close);
    bg.querySelector('#rv-go').addEventListener('click', async function (ev) {
      const pick = Array.prototype.filter.call(bg.querySelectorAll('[data-rv]'), function (c) { return c.checked; })
        .map(function (c) { return c.dataset.rv; });
      const er = bg.querySelector('#rv-err');
      if (!pick.length) { er.textContent = 'Tick at least one entry.'; er.hidden = false; return; }
      if (!confirm('Take ' + pick.length + ' entr' + (pick.length === 1 ? 'y' : 'ies') + ' off ' + g.name + '’s Always allow list?')) return;
      ev.currentTarget.disabled = true;
      try {
        const x = await api('/api/allow-review/remove', { method: 'POST', body: { group: g.name, entries: pick } });
        const fresh = await api('/api/policy');
        groups = fresh.groups; version = fresh.version;
        try { TEMP = (await api('/api/allow-temp')).items; } catch (e2) { /* keep */ }
        close(); draw();
        const m = document.getElementById('save-msg');
        if (m) { m.textContent = 'Took ' + x.removed + ' off the Always allow list.'; m.className = 'save-msg ok'; }
      } catch (e) { er.textContent = e.message; er.hidden = false; ev.currentTarget.disabled = false; }
    });
  }
  // sites on this group's Always allow list for a while only
  function tempList(g) {
    const t = TEMP.filter(function (x) { return x.group === g.name && (g.allow || []).indexOf(x.site) >= 0; });
    if (!t.length) return '';
    return '<h3 class="sub-head">For a while' + helpTip('allow_for') + '</h3><ul class="temp-list">' + t.map(function (x) {
      return '<li><span class="mono">' + esc(x.site) + '</span> <span class="muted">' + esc(untilText(x.until)) + ' · ' + esc(x.user) +
        '</span>' + (ME.role === 'admin' ? '<span class="temp-act"><button type="button" class="btn ghost small" data-temp="keep" data-site="' +
        esc(x.site) + '">Keep for good</button><button type="button" class="btn ghost small" data-temp="end" data-site="' + esc(x.site) +
        '">End now</button></span>' : '') + '</li>';
    }).join('') + '</ul>';
  }
  async function tempAct(b) {
    if (dirty) { alert('Save or undo your other changes first.'); return; }
    b.disabled = true;
    try {
      await api('/api/allow-temp', { method: 'POST', body: { group: groups[sel].name, site: b.dataset.site, action: b.dataset.temp } });
      const fresh = await api('/api/policy');
      groups = fresh.groups; version = fresh.version;
      TEMP = (await api('/api/allow-temp')).items;
    } catch (e) { alert(e.message); b.disabled = false; return; }
    draw();
  }
  // one click: the remote-control programs and tunnels scammers and attackers use, with what was seen this week
  function riskyPanel() {
    const g = groups[sel];
    const risky = A.apps.filter(function (a) { return a.abused && !a.protected; });
    const none = !risky.some(function (a) { return appStops(g, a); });
    const bg = document.createElement('div');
    bg.id = 'apppv';
    bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="Often abused apps"><div class="card-head">' +
      icon('alert') + '<h2>Often abused apps</h2></div><div class="card-body"><p class="muted">Scammers phone people and talk them into ' +
      'installing one of these so they can take over the computer; attackers use them to keep a way in. Untick any your own IT ' +
      'company uses, or keep them ticked and add its server as an exception (the app\'s "What would this break?").</p>' +
      '<ul class="risky-list">' + risky.map(function (a) {
        // ticked: blocked now; when none is blocked yet, all are suggested except your IT tool
        const on = appStops(g, a), seen = seenText(a), tick = none ? !itTool(a.id) : on;
        return '<li><label class="check-row"><input type="checkbox" data-risky="' + esc(a.id) + '"' + (tick ? ' checked' : '') + '> <span><b>' +
          esc(a.name) + '</b>' + (on ? ' <span class="muted">(blocked now)</span>' : '') +
          (itTool(a.id) ? ' <span class="muted">(your IT tool)</span>' : '') + (seen ? '<small class="app-seen">' + seenLink(a) + '</small>' : '') +
          '</span></label></li>';
      }).join('') + '</ul>' +
      '<p class="hint">Unticked ones are set to Monitor (allowed and logged). Saved with the group\'s Save button.</p>' +
      (audOn(g) ? '<p class="hint">Audit only: nothing is stopped yet; they show as "Would block" in Activity.</p>' : '') +
      '<div class="btn-row"><button type="button" class="btn" id="rk-ok">' + icon('check') + 'Apply</button>' +
      '<button type="button" class="btn ghost" id="rk-cancel">Cancel</button></div></div></aside>';
    document.body.appendChild(bg);
    const close = function () { bg.remove(); };
    bg.querySelector('.why-back').addEventListener('click', close);
    bg.querySelector('#rk-cancel').addEventListener('click', close);
    bg.querySelector('#rk-ok').addEventListener('click', function () {
      bg.querySelectorAll('[data-risky]').forEach(function (c) {
        const key = 'app:' + c.dataset.risky, ticked = g.block_categories.indexOf(key) >= 0;
        if (c.checked) {
          if (!ticked) g.block_categories.push(key);
          if (actOf(g, key) === 'monitor') setAct(g, key, '');  // Block (Warn stays: it stops programs too)
        } else if (ticked && actOf(g, key) !== 'monitor') {
          setAct(g, key, 'monitor');  // allowed, still logged
        }
      });
      changed(); close(); draw();
    });
  }
  // "What would this break?": what the filter saw from this group in the last week, before the admin saves
  async function appPreview(a, ports, undo) {
    const g = groups[sel];
    const bg = document.createElement('div');
    bg.id = 'apppv';
    bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="' + esc(a.name) + '"><div class="card-head">' +
      icon('apps') + '<h2>' + (undo ? 'Blocking ' : '') + esc(a.name) + (ports && undo ? ' by port' : '') + '</h2></div>' +
      '<div class="card-body" id="pv-body"><p class="muted">Looking at the last 7 days…</p></div></aside>';
    document.body.appendChild(bg);
    const close = function () { bg.remove(); };
    bg.querySelector('.why-back').addEventListener('click', close);
    let r = null, err = '';
    try {
      r = await api('/api/apps/preview?app=' + encodeURIComponent(a.id) + '&group=' + encodeURIComponent(g.name) +
        '&ports=' + (ports ? 'true' : 'false') + '&days=7');
    } catch (e) { err = e.message; }
    const how = r ? Object.keys(r.by_how).map(function (k) { return esc(num(r.by_how[k])) + ' by ' + esc((r.how[k] || k).toLowerCase()); }) : [];
    const body = bg.querySelector('#pv-body');
    body.innerHTML = (err ? '<p class="form-error">' + esc(err) + '</p>' :
      '<h3 class="sub-head">Seen in "' + esc(g.name) + '", last 7 days</h3>' +
      (r.connections ? '<p><b>' + esc(num(r.connections)) + '</b> ' + (r.connections === 1 ? 'connection' : 'connections') + ' from <b>' + esc(num(r.devices)) + '</b> ' +
        (r.devices === 1 ? 'device' : 'devices') + ' (' + how.join(', ') + ').</p>' +
        '<ul class="pv-top">' + r.top.map(function (t) {
          return '<li><span><a href="#/device?ip=' + encodeURIComponent(t.client) + '">' + esc(t.name || t.client) + '</a>' +
            (t.name ? ' <span class="muted mono">' + esc(t.client) + '</span>' : '') +
            '</span><span class="num">' + esc(num(t.connections)) + '</span></li>';
        }).join('') + '</ul>'
        : '<p>None seen. Blocking it now changes nothing that happened this week.</p>') +
      (ports ? '<div class="notice pv-ports">' + icon('alert') + '<span><b>Port match is rough.</b> Any program using ' +
        esc(a.ports.join(', ')) + ' is stopped, even one that is not ' + esc(a.name) + '. ' +
        (r.port_only.connections ? 'This week the port alone matched ' + esc(num(r.port_only.connections)) +
          (r.port_only.connections === 1 ? ' connection from ' : ' connections from ') + esc(num(r.port_only.devices)) +
          (r.port_only.devices === 1 ? ' device' : ' devices') + ' that ' + (r.port_only.connections === 1 ? 'was' : 'were') +
          ' not recognised any other way.' : 'This week the port alone matched nothing else.') +
        ' Protected apps are still never stopped.</span></div>' : '') +
      (a.breaks ? '<div class="notice">' + icon('info') + '<span><b>What else may stop working:</b> ' + esc(a.breaks) + '</span></div>' : '') +
      (r.protected_also.length ? '<p class="hint">These devices also use ' + r.protected_also.map(function (x) {
        return esc(x.name) + ' (' + esc(num(x.devices)) + ')';
      }).join(', ') + '. Those keep working: protected apps are checked first.</p>' : '') +
      (audOn(g) ? '<p class="hint">Audit only: nothing is stopped yet; it shows as "Would block" in Activity.</p>' : '')) +
    '<label class="pv-except">Except for "' + esc(g.name) + '"<textarea id="pv-except" rows="3" spellcheck="false" placeholder="' +
      'ourcompany.screenconnect.com&#10;203.0.113.5">' + esc(exceptOf(g, a.id).join('\n')) + '</textarea><span class="hint">Your own IT ' +
      'company\'s server: one site name or address per line. Connections there are never stopped by this app\'s rules (save to apply).</span></label>' +
    '<label class="switch-row"><span><b>Protected app</b><small class="muted">Checked first: no other app rule, port match or ' +
      'category stops it. A group can still block it by name.</small></span><input type="checkbox" class="switch" id="pv-prot"' +
      (a.protected ? ' checked' : '') + (ME.role === 'admin' ? '' : ' disabled') + '></label>' +
    '<p class="form-error" id="pv-err" hidden></p><div class="btn-row">' +
      (undo ? '<button type="button" class="btn" id="pv-keep">' + icon('check') + 'Keep it' + (ports ? '' : ' blocked') +
        '</button><button type="button" class="btn ghost" id="pv-undo">' + icon('undo') + 'Undo</button>' :
        '<button type="button" class="btn ghost" id="pv-keep">Close</button>') + '</div>';
    body.querySelector('#pv-except').addEventListener('input', function (ev) {
      setExcept(g, a.id, unlines(ev.target.value)); changed();
    });
    body.querySelector('#pv-keep').addEventListener('click', function () { close(); draw(); });
    if (undo) body.querySelector('#pv-undo').addEventListener('click', function () { undo(); close(); draw(); });
    body.querySelector('#pv-prot').addEventListener('change', async function (ev) {
      const want = A.apps.filter(function (x) { return x.id === a.id ? ev.target.checked : x.protected; }).map(function (x) { return x.id; });
      try {
        const res = await api('/api/apps/protected', { method: 'PUT', body: { protect: want } });
        A.apps = res.apps; a.protected = ev.target.checked; draw();
      } catch (e) {
        ev.target.checked = !ev.target.checked;
        const er = body.querySelector('#pv-err'); er.textContent = e.message; er.hidden = false;
      }
    });
  }
  draw();
}

// ---- category list downloads (Status page) ----
function listsTable(L, sys) {
  if (!L.categories.length) return '<p class="empty">No categories in /etc/wsa/lists.conf.</p>';
  const sec = L.categories.filter(function (c) { return SECURITY_CATS.indexOf(c.category) >= 0; });
  const con = L.categories.filter(function (c) { return SECURITY_CATS.indexOf(c.category) < 0; });
  function row(c) {
    const state = !c.enabled ? '<span class="muted">Off</span>' : c.downloaded ? esc(num(c.domains)) + ' sites' :
      L.running ? '<span class="badge b-info">Downloading…</span>' : '<span class="badge b-warn">Not downloaded yet</span>';
    const big = c.big && !c.enabled ? '<div class="sub">Large: about ' + esc(num(c.big.domains)) + ' sites, needs about ' +
      esc(c.big.memory_mb) + ' MB more memory</div>' : '';
    return '<tr><td><b>' + esc(catName(c.category)) + '</b><div class="sub">' + esc(CAT_HELP[c.category] || c.sources.join(', ')) +
      '</div>' + big + '</td><td class="num">' + state + '</td><td>' + (c.updated ? esc(when(c.updated)) : '') +
      '</td><td class="num"><input type="checkbox" class="switch" data-list-cat="' + esc(c.category) + '"' + (c.enabled ? ' checked' : '') +
      ' aria-label="Download ' + esc(catName(c.category)) + '"></td></tr>';
  }
  function part(title, rows) {
    return rows.length ? '<tr class="group-row"><th colspan="4">' + esc(title) + '</th></tr>' + rows.map(row).join('') : '';
  }
  return '<div class="table-wrap"><table class="lists-table"><thead><tr><th>Category</th><th class="num">Sites</th><th>Updated</th>' +
    '<th class="num">Download</th></tr></thead><tbody>' + part('Security', sec) + part('Content', con) + '</tbody></table></div>' +
    '<p class="hint pad">Lists are downloaded every night. Turning one on starts a download now; turning one off removes it, ' +
    'and groups that block it stop blocking those sites. Pick what each group blocks on the Policy page.</p>';
}
function wireLists(main, L, redraw) {
  const now = document.getElementById('lists-now');
  if (now) now.addEventListener('click', async function () {
    now.disabled = true;
    try { await api('/api/lists/update', { method: 'POST' }); } catch (e) { alert(e.message); }
    redraw();
  });
  main.querySelectorAll('[data-list-cat]').forEach(function (cb) {
    cb.addEventListener('change', async function () {
      const cat = cb.dataset.listCat, c = L.categories.find(function (x) { return x.category === cat; });
      let ok = true;
      if (cb.checked && c.big) {
        ok = confirm(catName(cat) + ' is a large list: about ' + num(c.big.domains) + ' sites. The filter needs about ' +
          c.big.memory_mb + ' MB more memory for it (more while it reloads). Turn it on?');
      } else if (!cb.checked) {
        let users = [];
        try {
          const p = await api('/api/policy');
          users = p.groups.filter(function (g) { return g.block_categories.indexOf(cat) >= 0; }).map(function (g) { return g.name; });
        } catch (e) { /* ask anyway */ }
        ok = confirm('Turn off ' + catName(cat) + '? Its list is removed' + (users.length ? ', and these groups stop blocking ' +
          'those sites: ' + users.join(', ') : '') + '.' + (SECURITY_CATS.indexOf(cat) >= 0 ? '\n\nThis is a security list. ' +
          'Keeping it on is strongly recommended.' : ''));
      }
      if (!ok) { cb.checked = !cb.checked; return; }
      cb.disabled = true;
      try { await api('/api/lists/' + encodeURIComponent(cat), { method: 'PUT', body: { enabled: cb.checked } }); }
      catch (e) {
        if (/of memory free/.test(e.message) && confirm(e.message + '\n\nTurn it on anyway?')) {
          try { await api('/api/lists/' + encodeURIComponent(cat), { method: 'PUT', body: { enabled: true, force: true } }); }
          catch (e2) { alert(e2.message); }
        } else if (!/of memory free/.test(e.message)) alert(e.message);
      }
      redraw();
    });
  });
}

// ---- which policy group a device gets (as the filter does it: the most specific match; on a tie the later group) ----
function ip4(a) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(a);
  return m && m.slice(1).every(function (x) { return x < 256; }) ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4] : null;
}
function net4(n) {  // "10.0.0.0/24" or "10.0.0.5" -> [base, bits]
  const [a, b] = String(n).trim().split('/'), base = ip4(a), bits = b === undefined ? 32 : Number(b);
  if (base === null || !(bits >= 0 && bits <= 32)) return null;
  const mask = bits ? (0xFFFFFFFF << (32 - bits)) >>> 0 : 0;
  return [(base & mask) >>> 0, bits, mask];
}
let SEEN = [], SEEN_NAMES = {}, SEEN_USERS = {};  // devices seen in the last week: addresses, names, signed-in users (Policy page)
function seenIPs() { return SEEN; }
function groupOf(groups, ip) {
  const x = ip4(ip); let best = -1, bits = -1;
  groups.forEach(function (g, i) {
    (g.subnets || []).forEach(function (n) {
      const s = net4(n);
      if (s && ((x & s[2]) >>> 0) === s[0] && s[1] >= bits) { best = i; bits = s[1]; }
    });
  });
  return best;
}
// Pages opened in the browser (the extension's reports): for all PCs (Settings) or one (device page).
const EXT_HOW = { 'Clicked a link': 'b-info', 'Typed the address': 'b-purple', 'Bookmark': 'b-teal', 'Searched from the address bar': 'b-warn',
  'Sent a form': 'b-info', 'Back or forward': 'b-plain' };
function extPagesCard(pg, showWho, title) {
  const HOWC = EXT_HOW;
  const max = pg.front.length ? pg.front[0].secs : 1;
  const top = pg.front.map(function (f) {
    return '<div class="ex-site"><span class="ex-host">' + esc(f.host) + '</span><span class="ex-barw"><span data-w="' + Math.max(3, Math.round(f.secs / max * 100)) +
      '"></span></span><span class="ex-secs">' + esc(duration(f.secs)) + '</span></div>';
  }).join('');
  const rows = pg.pages.filter(function (p) { return p.person; }).slice(0, 60).map(function (p) {
    return '<li><span class="ex-time">' + esc(timeShort(p.t)) + '</span><span class="ex-i ' + (HOWC[p.how] || 'b-plain') + '"></span><div><b>' + esc(p.title || p.host) +
      '</b><span class="muted small">' + esc(p.host) + (showWho ? ' · ' + esc(p.computer || p.name || p.ip) + (p.user ? ' · ' + esc(p.user) : '') : '') + '</span></div><span class="badge ' +
      (HOWC[p.how] || 'b-plain') + '">' + esc(p.how) + '</span>' + (p.incognito ? '<span class="badge b-plain">Private</span>' : '') +
      (p.away ? '<span class="badge b-info" title="Opened away from the office">' + icon('globe') + 'Away</span>' : '') + '</li>';
  }).join('');
  return card('blue', 'clock', title, '<div class="card-body"><div class="ex-stats"><div><span class="ex-big">' + esc(num(pg.count)) +
    '</span><span>pages opened</span></div><div><span class="ex-big">' + esc(num(pg.by_person)) + '</span><span>by a person (clicked, typed, bookmark…)</span></div>' +
    '<div><span class="ex-big">' + esc(duration(pg.front_secs)) + '</span><span>in front, someone at the keyboard</span></div></div>' +
    (top ? '<h3 class="tm-h">Most time in front</h3>' + top : '') + (rows ? '<h3 class="tm-h">Opened by a person</h3><ul class="ex-feed">' + rows + '</ul>' :
      '<p class="muted">Nothing yet.</p>') + '</div>', null, 'extension');
}
function sizeExtBars(root) { root.querySelectorAll('.ex-barw [data-w]').forEach(function (b) { b.style.width = b.dataset.w + '%'; }); }  // (no inline styles: CSP)
// On a device's page: only when its browser reports (else nothing).
async function deviceExtCard(slot, ip, hours) {
  if (!slot) return;
  let pg;
  try { pg = await api('/api/ext/pages?hours=' + Math.min(720, hours) + '&ip=' + encodeURIComponent(ip)); } catch (e) { return; }
  if (!pg.count && !pg.front_secs) { slot.innerHTML = ''; return; }
  slot.innerHTML = extPagesCard(pg, false, 'Pages opened in the browser, last ' + (hours <= 24 ? hours + ' hours' : Math.round(hours / 24) + ' days'));
  sizeExtBars(slot);
}

// On a device's page: the programs in front (the Windows agent's reports), only when it reports (else nothing).
// Screenshots of one person (Usage for a person): by day, a click shows one large. Looking was logged with the reason.
let SHOTS_SEEN = null;
async function shotsOf(q) {
  const key = q.person + '|' + q.days + '|' + q.reason;
  if (!SHOTS_SEEN || SHOTS_SEEN.key !== key || Date.now() - SHOTS_SEEN.at > 120000) {
    SHOTS_SEEN = { key: key, at: Date.now(), r: await api('/api/shots?' + new URLSearchParams({ person: q.person, days: q.days, reason: q.reason }).toString()) };
  }
  return SHOTS_SEEN.r;
}
async function personShots(slot, q) {
  const r = await shotsOf(q);
  if (!r.count && !r.own_keep) { slot.innerHTML = ''; return; }
  const when = function (t) { return new Date(t * 1000).toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' })); };
  const days = {};
  r.shots.forEach(function (x, i) {
    const d = new Date(x.t * 1000).toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' }));
    (days[d] = days[d] || []).push('<button type="button" class="shot" data-shot="' + i + '" title="' + esc(when(x.t) + ' · ' + x.app + (x.title ? ' · ' + x.title : '')) + '">' +
      '<img loading="lazy" alt="Screenshot at ' + esc(when(x.t)) + '" src="/api/shots/' + esc(x.id) + '.jpg"><span>' + esc(when(x.t)) + ' · ' + esc(x.app) +
      (SHOT_WHY[x.why] ? ' · ' + SHOT_WHY[x.why].toLowerCase() : '') + '</span></button>');
  });
  const keeps = Object.keys(r.keep).map(function (g) { return g + ': ' + r.keep[g] + ' days'; }).join(', ');
  const opts = [['', 'The group\'s (' + (keeps || '14 days') + ')'], [3, '3 days'], [7, '7 days'], [14, '14 days'], [30, '30 days'], [60, '60 days'], [90, '90 days']];
  slot.innerHTML = card('purple', 'monitor', 'Screenshots', '<div class="card-body">' +
    '<form class="fix-form" id="shk-f"><label>Keep this person\'s screenshots<select name="days">' + opts.map(function (o) {
      return '<option value="' + o[0] + '"' + (String(r.own_keep || '') === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
    }).join('') + '</select></label></form>' +
    (r.count ? Object.keys(days).map(function (d) { return '<h3 class="shot-day">' + esc(d) + '</h3><div class="shots">' + days[d].join('') + '</div>'; }).join('')
      : '<p class="empty">No screenshots of this person in this period.</p>') +
    (r.sgroup ? '<p class="muted small">In the screenshot group <b>' + esc(r.sgroup) + '</b> (Settings, Agent, Screenshots): its settings apply on any PC they sign in to.</p>' : '') +
    '<p class="muted small">Taken at random moments while the person was at the keyboard, and, where on, when they moved to another program or tab (Settings, Agent). Looking was written to the Admin log with your reason.</p></div>',
    r.count ? esc(num(r.count)) + (r.count > r.shots.length ? ' (newest ' + r.shots.length + ')' : '') : null, 'shots');
  const sf = document.getElementById('shk-f');
  sf.days.addEventListener('change', async function () {
    try {
      await api('/api/shots/person', { method: 'PUT', body: { person: q.person, days: sf.days.value ? Number(sf.days.value) : null } });
      r.own_keep = sf.days.value ? Number(sf.days.value) : null;
    } catch (x) { alert(x.message); }
  });
  slot.querySelectorAll('[data-shot]').forEach(function (b) { b.addEventListener('click', function () { shotViewer(r, Number(b.dataset.shot), slot, q); }); });
}
// One day to the second (the agent's timeline): a strip of what was in front, coloured by how it counts, the
// screenshots on it, and every stretch in a table (newest first).
const TL_MARK = { work: ['Work', 'ws-work', 'b-ok'], neutral: ['Neutral', 'ws-neutral', 'b-plain'], not: ['Not work', 'ws-not', 'b-warn'],
  idle: ['Idle', 'tl-idle', 'b-plain'], locked: ['Locked', 'tl-locked', 'b-plain'], kept: ['Kept awake', 'tl-kept', 'b-warn'] };
const TL_KEPT = 'Idle: only mouse movement, or input made by a program, kept the PC looking used (a mouse jiggler)';
// the input in a stretch, as counts (never which keys)
function tlInput(x) {
  const n = function (v, one, many) { return v ? num(v) + ' ' + (v === 1 ? one : many) : ''; };
  return [n(x.keys, 'key', 'keys'), n(x.clicks, 'click', 'clicks'), n(x.scrolls, 'scroll', 'scrolls')].filter(Boolean).join(' · ') ||
    (x.moves ? 'mouse only' : '');
}
async function dayView(slot, days, q, day, page) {
  if (!slot) return;
  const list = days.map(function (d) { return d.t; });
  if (!list.length) { slot.innerHTML = ''; return; }
  day = day || list[list.length - 1];
  page = page || 0;
  const t = await api('/api/person/timeline?' + new URLSearchParams({ person: q.person, day: day, reason: q.reason, group: q.group || '' }).toString());
  let sr = null;
  if (ME.role === 'admin') { try { sr = await shotsOf(q); } catch (e) { sr = null; } }
  if (q.assist === undefined) { try { q.assist = (await api('/api/assistant')).enabled; } catch (e) { q.assist = false; } }
  const sumBtn = q.assist ? '<button type="button" class="btn ghost small" id="tl-sum-go">' + icon('message') + 'Summary</button>' : '';
  const shots = sr ? sr.shots.map(function (x, i) { return [x, i]; }).filter(function (p) { return p[0].t >= t.day && p[0].t < t.day + 86400; }) : [];
  const hm = function (x, sec) { return new Date(x * 1000).toLocaleTimeString(...LOC(sec ? { hour: '2-digit', minute: '2-digit', second: '2-digit' } : { hour: '2-digit', minute: '2-digit' })); };
  const dayName = function (x) { return new Date(x * 1000).toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' })); };
  const pick = '<select id="tl-day" aria-label="Day">' + list.slice().reverse().map(function (d) {
    return '<option value="' + d + '"' + (d === t.day ? ' selected' : '') + '>' + esc(dayName(d)) + '</option>';
  }).join('') + '</select>';
  const segs = t.segments;
  if (!segs.length) {
    slot.innerHTML = card('blue', 'clock', 'The day', '<div class="card-body"><p class="empty">Nothing from the agent on ' + esc(dayName(t.day)) + '.</p></div>', pick, 'day');
  } else {
    const from = Math.floor(segs[0].s / 3600) * 3600, to = Math.max(from + 3600, Math.ceil(segs[segs.length - 1].e / 3600) * 3600);
    const span = to - from;
    const what = function (x) { return x.mark === 'locked' ? 'Locked' : (x.app || '') + (x.site ? ' · ' + x.site : '') + (x.title ? ' · ' + x.title : ''); };
    const mk = function (x) { return TL_MARK[x.kept ? 'kept' : x.mark]; };
    const bars = segs.map(function (x) {
      return '<span class="' + mk(x)[1] + '" data-l="' + (100 * (x.s - from) / span).toFixed(3) + '" data-w="' + (100 * (x.e - x.s) / span).toFixed(3) + '" title="' +
        esc(hm(x.s, true) + '–' + hm(x.e, true) + ' · ' + duration(x.e - x.s) + ' · ' + what(x) + ' · ' + (x.kept ? TL_KEPT : mk(x)[0]) + (tlInput(x) ? ' · ' + tlInput(x) : '')) + '"></span>';
    }).join('');
    const step = span > 12 * 3600 ? 7200 : 3600;
    let ticks = '';
    for (let h = from; h <= to; h += step) ticks += '<span data-l="' + (100 * (h - from) / span).toFixed(3) + '">' + esc(hm(h)) + '</span>';
    const pins = shots.map(function (p) {
      return '<button type="button" class="tl-pin" data-tlshot="' + p[1] + '" data-l="' + (100 * (p[0].t - from) / span).toFixed(3) + '" title="' +
        esc('Screenshot ' + hm(p[0].t) + (SHOT_WHY[p[0].why] ? ' (' + SHOT_WHY[p[0].why].toLowerCase() + ')' : '') + ' · ' + p[0].app) + '" aria-label="' + esc('Screenshot at ' + hm(p[0].t)) + '"></button>';
    }).join('');
    const legend = '<div class="wlegend">' + ['work', 'neutral', 'not', 'idle', 'locked'].map(function (m) {
      return '<span' + (m === 'idle' || m === 'locked' ? ' class="muted"' : '') + '><i class="' + TL_MARK[m][1] + '"></i>' + esc(TL_MARK[m][0]) + ' <b>' + esc(duration(t.secs[m])) + '</b></span>';
    }).join('') + (t.secs.kept ? '<span title="' + esc(TL_KEPT) + '"><i class="tl-kept"></i>Kept awake <b>' + esc(duration(t.secs.kept)) + '</b></span>' : '') +
      (shots.length ? '<span class="muted"><i class="tl-pin-key"></i>Screenshot</span>' : '') + '</div>' +
      (t.secs.kept ? '<p class="small warn-text">' + icon('alert') + '<span>' + esc(duration(t.secs.kept)) + ' counted as idle: only mouse movement, or input made by a program, ' +
        'kept the PC looking used, with no key, click or scroll (a mouse jiggler, or a program that presses keys). Look at the stretches marked Kept awake.</span></p>' : '') +
      (t.input ? '<p class="muted small">Input this day: ' + esc(tlInput(t.input) || 'none') + ' (counts only; which keys is never recorded).</p>' : '');
    const per = 50, rows = segs.slice().reverse(), part = rows.slice(page * per, page * per + per);
    const table = '<div class="table-wrap"><table><thead><tr><th>From</th><th>To</th><th>Length</th><th>Program</th><th>Window or page</th><th>Input</th><th>Counts as</th></tr></thead><tbody>' +
      part.map(function (x) {
        return '<tr><td class="mono">' + esc(hm(x.s, true)) + '</td><td class="mono">' + esc(hm(x.e, true)) + '</td><td>' + esc(duration(x.e - x.s)) + '</td><td' +
          (x.app ? ' class="mono">' + esc(x.app) : ' class="muted">-') + '</td><td>' + (x.site ? '<b>' + esc(x.site) + '</b> ' : '') + esc(x.title || '') + '</td><td class="muted small">' + esc(tlInput(x)) +
          '</td><td><span class="badge ' + mk(x)[2] + '"' + (x.kept ? ' title="' + esc(TL_KEPT) + '"' : '') + '>' + esc(mk(x)[0]) + '</span></td></tr>';
      }).join('') + '</tbody></table></div><div id="tl-pager"></div>';
    const note = t.source === 'minutes' ? 'Drawn from the agent\'s minute reports: an older agent on this PC. A newer one (Settings, Agent) reports each change to the second.'
      : 'Each change of program, window or browser tab, to the second, from the agent; browser pages from the browser extension. Counted by the settings of ' + esc(t.group) + '.';
    slot.innerHTML = card('blue', 'clock', 'The day', '<div class="card-body">' + legend +
      '<div class="tl"><div class="tl-pins">' + pins + '</div><div class="tl-strip">' + bars + '</div><div class="tl-ticks">' + ticks + '</div></div>' +
      '<p class="muted small">' + note + (t.more ? ' Only the latest stretches are shown.' : '') + '</p><div id="tl-sum"></div></div>' + table,
      '<span class="btn-row">' + sumBtn + pick + '</span>', 'day');
    slot.querySelectorAll('.tl [data-l]').forEach(function (el) {
      el.style.left = el.dataset.l + '%';
      if (el.dataset.w) el.style.width = 'max(1px, ' + el.dataset.w + '%)';
    });
    slot.querySelectorAll('[data-tlshot]').forEach(function (b) {
      b.addEventListener('click', function () { shotViewer(sr, Number(b.dataset.tlshot), document.getElementById('pu-shots'), q); });
    });
    if (rows.length > per) {
      document.getElementById('tl-pager').appendChild(pager(page, (page + 1) * per < rows.length, function (n) {
        dayView(slot, days, q, t.day, n).catch(function (x) { alert(x.message); });
      }, Math.ceil(rows.length / per)));
    }
  }
  const sb = document.getElementById('tl-sum-go');
  if (sb) sb.addEventListener('click', function () { daySummary(sb, q, t.day); });
  document.getElementById('tl-day').addEventListener('change', function (e) {
    dayView(slot, days, q, Number(e.target.value), 0).catch(function (x) { alert(x.message); });
  });
}
// A written summary of the day by the Assistant (from the stretches and window titles; never the screenshots)
async function daySummary(btn, q, day) {
  const box = document.getElementById('tl-sum');
  const show = function (html) { if (box) box.innerHTML = '<div class="tl-sum">' + html + '</div>'; };
  btn.disabled = true;
  show('<p class="muted">' + icon('message') + ' Writing a summary of the day…</p>');
  let j;
  try {
    j = await api('/api/person/summary', { method: 'POST', body: { person: q.person, day: day, reason: q.reason, group: q.group || '' } });
    for (let i = 0; i < 180 && j.status === 'running'; i++) {
      await new Promise(function (r) { setTimeout(r, 1000); });
      j = await api('/api/assistant/jobs/' + encodeURIComponent(j.id));
    }
  } catch (e) { show('<p class="form-error">' + esc(e.message) + '</p>'); btn.disabled = false; return; }
  btn.disabled = false;
  if (j.status === 'running') { show('<p class="form-error">No answer yet. Try again in a moment.</p>'); return; }
  show((j.answer ? '<div class="as-answer">' + assistFormat(j.answer) + '</div>' : '') +
    (j.error ? '<p class="form-error">' + esc(j.error) + '</p>' : '') +
    '<p class="muted small">Written by the Assistant (' + esc(j.model || '') + ') from the stretches and window titles above, not the screenshots' +
    (j.hidden ? ', with names and addresses hidden from it' : '') + '. Check it against the day before acting on it. Written to the Admin log with your reason.</p>');
}
// why a screenshot was taken, when not at random
const SHOT_WHY = { switch: 'On a switch', 'first-not': 'First Not work today', 'long-stay': 'Long Not work', word: 'Watched word' };
function shotViewer(r, i, slot, q) {
  const old = document.getElementById('shot-view');
  if (old) old.remove();
  const x = r.shots[i];
  const v = document.createElement('div');
  v.id = 'shot-view';
  v.className = 'shot-view';
  v.setAttribute('role', 'dialog');
  v.setAttribute('aria-label', 'Screenshot');
  v.innerHTML = '<div class="shot-bar"><span><b>' + esc(new Date(x.t * 1000).toLocaleString(...LOC({ weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }))) +
    '</b> · ' + esc(x.computer || x.ip) + ' · <span class="mono">' + esc(x.app) + '</span>' + (x.title ? ' · ' + esc(x.title) : '') +
    (SHOT_WHY[x.why] ? ' <span class="badge ' + (x.why === 'switch' ? 'b-info' : 'b-warn') + '">' + esc(SHOT_WHY[x.why]) + '</span>' : '') + '</span><span class="btn-row">' +
    '<button type="button" class="btn ghost small" data-sv="prev"' + (i + 1 >= r.shots.length ? ' disabled' : '') + '>Older</button>' +
    '<button type="button" class="btn ghost small" data-sv="next"' + (i === 0 ? ' disabled' : '') + '>Newer</button>' +
    '<button type="button" class="btn btn-danger small" data-sv="del">Delete</button>' +
    '<button type="button" class="btn small" data-sv="close">' + icon('x') + 'Close</button></span></div>' +
    '<img src="/api/shots/' + esc(x.id) + '.jpg" alt="Screenshot">';
  document.body.appendChild(v);
  const go = async function (what) {
    if (what === 'close') { v.remove(); document.removeEventListener('keydown', keys); return; }
    if (what === 'prev' && i + 1 < r.shots.length) { document.removeEventListener('keydown', keys); shotViewer(r, i + 1, slot, q); }
    if (what === 'next' && i > 0) { document.removeEventListener('keydown', keys); shotViewer(r, i - 1, slot, q); }
    if (what === 'del') {
      if (!confirm('Delete this screenshot? It is written to the Admin log.')) return;
      try {
        await api('/api/shots/' + x.id, { method: 'DELETE' });
        r.shots.splice(i, 1); r.count -= 1;
        v.remove(); document.removeEventListener('keydown', keys);
        if (q && q.redraw) q.redraw(); else personShots(slot, q);
      } catch (e) { alert(e.message); }
    }
  };
  const keys = function (e) {
    if (e.key === 'Escape') go('close');
    else if (e.key === 'ArrowLeft') go('prev');
    else if (e.key === 'ArrowRight') go('next');
  };
  document.addEventListener('keydown', keys);
  v.querySelectorAll('[data-sv]').forEach(function (b) { b.addEventListener('click', function () { go(b.dataset.sv); }); });
  v.addEventListener('click', function (e) { if (e.target === v) go('close'); });
  v.querySelector('[data-sv="close"]').focus();
}
const APP_KINDS = { office: 'Office', business: 'Business (ERP, accounts)', development: 'Development', design: 'Design', engineering: 'Engineering (CAD)',
  communication: 'Communication', browser: 'Browser', remote: 'Remote access', system: 'System and tools', media: 'Music and video', games: 'Games', social: 'Social and chat' };
function appKind(id) { return APP_KINDS[id] || id; }
// On a device's page (admins): how many screenshots it has in the period; showing them asks why (Admin log).
async function deviceShotsCard(slot, ip, hours) {
  if (!slot || ME.role !== 'admin') return;
  let c;
  try { c = await api('/api/shots/device/count?ip=' + encodeURIComponent(ip) + '&hours=' + hours); } catch (e) { return; }
  if (!c.count) { slot.innerHTML = ''; return; }
  const period = hours <= 24 ? 'the last ' + hours + ' hours' : 'the last ' + Math.round(hours / 24) + ' days';
  const head = esc(num(c.count)) + (c.count === 1 ? ' screenshot' : ' screenshots');
  slot.innerHTML = card('purple', 'monitor', 'Screenshots', '<div class="card-body" id="dshots-body"><p>' + head + ' in ' + esc(period) +
    (c.people.length ? ' <span class="muted">(' + esc(c.people.join(', ')) + ')</span>' : '') + '.</p>' +
    '<form class="fix-form" id="dshots-f"><label class="wide">Why you are looking<input name="reason" required minlength="10" maxlength="300" ' +
    'placeholder="For example: their manager asked, ticket 1234"></label><button type="submit" class="btn">' + icon('monitor') + 'Show screenshots</button></form>' +
    '<p class="muted small">Your name and reason are written to the Admin log.</p></div>', head, 'shots');
  const f = document.getElementById('dshots-f');
  f.addEventListener('submit', async function (ev) {
    ev.preventDefault();
    const q = { reason: f.reason.value.trim() };
    let r;
    try { r = await api('/api/shots/device?' + new URLSearchParams({ ip: ip, hours: hours, reason: q.reason }).toString()); } catch (e) { alert(e.message); return; }
    const body = document.getElementById('dshots-body');
    q.redraw = function () { show(); };
    function show() {
      const when = function (t) { return new Date(t * 1000).toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' })); };
      const days = {};
      r.shots.forEach(function (x, i) {
        const d = new Date(x.t * 1000).toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' }));
        (days[d] = days[d] || []).push('<button type="button" class="shot" data-shot="' + i + '" title="' + esc(when(x.t) + ' · ' + x.app + (x.title ? ' · ' + x.title : '')) + '">' +
          '<img loading="lazy" alt="Screenshot at ' + esc(when(x.t)) + '" src="/api/shots/' + esc(x.id) + '.jpg"><span>' + esc(when(x.t)) + ' · ' + esc(x.app) +
          (x.user && c.people.length > 1 ? ' · ' + esc(x.user) : '') + '</span></button>');
      });
      body.innerHTML = (r.shots.length ? Object.keys(days).map(function (d) {
        return '<h3 class="shot-day">' + esc(d) + '</h3><div class="shots">' + days[d].join('') + '</div>';
      }).join('') : '<p class="empty">No screenshots in this period.</p>') +
        (r.count > r.shots.length ? '<p class="muted small">The newest ' + esc(num(r.shots.length)) + ' of ' + esc(num(r.count)) + '.</p>' : '') +
        '<p class="muted small">Looking was written to the Admin log with your reason.</p>';
      body.querySelectorAll('[data-shot]').forEach(function (b) { b.addEventListener('click', function () { shotViewer(r, Number(b.dataset.shot), body, q); }); });
    }
    show();
  });
}
async function deviceAgentCard(slot, ip, hours) {
  if (!slot) return;
  let a;
  try { a = await api('/api/agent/apps?hours=' + Math.min(720, hours) + '&ip=' + encodeURIComponent(ip)); } catch (e) { return; }
  if (!a.apps.length && !a.pcs.length) { slot.innerHTML = ''; return; }
  const max = a.apps.length ? a.apps[0].active + a.apps[0].idle : 1;
  const rows = a.apps.map(function (x) {
    const t = x.titles.length ? '<div class="ag-titles">' + x.titles.slice(0, 3).map(function (tt) { return '<span>' + esc(tt.title) + '</span>'; }).join('') + '</div>' : '';
    return '<div class="ag-app"><div class="ex-site"><span class="ex-host">' + esc(x.app) + (x.browser ? ' <span class="badge b-info">Browser</span>' : x.category ? ' <span class="muted small">' + esc(appKind(x.category)) + '</span>' : '') +
      '</span><span class="ex-barw"><span data-w="' + Math.max(3, Math.round((x.active + x.idle) / max * 100)) + '"></span></span><span class="ex-secs">' +
      esc(duration(x.active)) + (x.idle ? ' <span class="muted small">+ ' + esc(duration(x.idle)) + ' idle</span>' : '') + '</span></div>' + t + '</div>';
  }).join('');
  const pc = a.pcs[0];
  const badge = pc ? (pc.off ? '<span class="badge b-plain">Agent off</span>' : pc.silent ? '<span class="badge b-warn">Agent silent</span>' : '<span class="badge b-ok">Agent ' + esc(pc.version) + '</span>') : null;
  slot.innerHTML = card('teal', 'monitor', 'Programs in front, last ' + (hours <= 24 ? hours + ' hours' : Math.round(hours / 24) + ' days'), '<div class="card-body">' +
    '<div class="ex-stats"><div><span class="ex-big">' + esc(duration(a.totals.active)) + '</span><span>at the keyboard</span></div><div><span class="ex-big">' +
    esc(duration(a.totals.idle)) + '</span><span>idle (nobody at the keyboard)</span></div><div><span class="ex-big">' + esc(duration(a.totals.locked)) + '</span><span>locked</span></div></div>' +
    (a.users.length ? '<p class="muted small">Signed in: ' + a.users.map(function (u) { return esc(u.user); }).join(', ') + '</p>' : '') +
    (rows || '<p class="muted">No reports in this period.' + (pc && pc.last ? ' Last report ' + esc(ago(pc.last).toLowerCase()) + '.' : '') + '</p>') + '</div>', badge, 'agent');
  sizeExtBars(slot);
}

// Look inside the category lists (lists.py search): which lists name a site, on which line.
async function lookCard(wrap) {
  if (!wrap) return;
  let L;
  try { L = await api('/api/lists'); } catch (e) { return; }
  const have = L.categories.filter(function (c) { return c.downloaded; });
  const admin = ME.role === 'admin';
  wrap.innerHTML = card('purple', 'search', 'Look inside the lists', '<div class="card-body"><p class="muted">Every site in the downloaded category ' +
    'lists can be looked up: which lists name it, and on which line. Type part of a name: <span class="mono">cosmopolitan</span> finds ' +
    '<span class="mono">cosmopolitan.com</span> and everything else with that in its name.</p><form class="fix-form" id="look-form"><label>Site or part of a name' +
    '<input id="look-q" name="q" placeholder="cosmopolitan" autocomplete="off" required minlength="2" maxlength="100"></label><label>In<select id="look-cat">' +
    '<option value="">All lists</option>' + have.map(function (c) {
      return '<option value="' + esc(c.category) + '">' + esc(catName(c.category)) + ' (' + esc(num(c.domains)) + ')</option>';
    }).join('') + '</select></label><button type="submit" class="btn ghost">' + icon('search') + 'Look</button></form>' +
    '<p class="form-error" id="look-err" hidden></p><p class="form-ok" id="look-ok" hidden></p><div id="look-out"></div></div>', null, 'lookinside');
  const out = document.getElementById('look-out');
  document.getElementById('look-form').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    const err = document.getElementById('look-err'); err.hidden = true;
    if (!ev.keepOk) document.getElementById('look-ok').hidden = true;
    const q = document.getElementById('look-q').value.trim();
    out.innerHTML = '<p class="muted">Looking…</p>';
    let r;
    try { r = await api('/api/lists/search?q=' + encodeURIComponent(q) + '&category=' + encodeURIComponent(document.getElementById('look-cat').value)); }
    catch (e) { out.innerHTML = ''; err.textContent = e.message; err.hidden = false; return; }
    const counts = Object.keys(r.counts).map(function (c) { return esc(catName(c)) + ' <b>' + esc(num(r.counts[c])) + '</b>'; }).join(' · ');
    if (!r.results.length) { out.innerHTML = '<p class="muted">No list names <span class="mono">' + esc(r.q) + '</span>.</p>'; return; }
    const mark = function (e) {
      const i = e.indexOf(r.q);
      return i < 0 ? esc(e) : esc(e.slice(0, i)) + '<mark>' + esc(r.q) + '</mark>' + esc(e.slice(i + r.q.length));
    };
    out.innerHTML = '<p class="small muted look-counts">Lines found: ' + counts + (r.more ? ' · showing the first ' + r.results.length : '') + '</p>' +
      '<div class="table-wrap"><table><thead><tr><th>List</th><th class="num">Line</th><th>Site</th><th></th></tr></thead><tbody>' + r.results.map(function (x) {
        const sec = SECURITY_CATS.indexOf(x.category) >= 0;
        const fixed = x.corrected ? '<span class="badge b-info">Corrected: ' + esc(x.corrected.category ? catName(x.corrected.category) : 'no category') + '</span>' : '';
        return '<tr><td><span class="badge ' + (sec ? 'b-bad' : 'b-plain') + '">' + esc(catName(x.category)) + '</span></td><td class="num mono">' + esc(num(x.line)) +
          '</td><td class="mono">' + mark(x.entry) + '</td><td class="num">' + (fixed || (admin && !sec ? '<button type="button" class="link-btn" data-look-fix="' +
          esc(x.entry) + '">Wrong category?</button>' : '')) + '</td></tr>';
      }).join('') + '</tbody></table></div>';
    const movable = Object.keys(r.counts).filter(function (c) { return SECURITY_CATS.indexOf(c) < 0; });
    if (admin && movable.length) {
      let cats = [];
      try { cats = (await api('/api/corrections')).categories; } catch (e) { /* (then no bar) */ }
      if (cats.length) {
        out.insertAdjacentHTML('afterbegin', '<div class="look-bulk"><p class="small"><b>Move them all at once.</b> Every site in the list ' +
          'whose name holds <span class="mono">' + esc(r.q) + '</span> goes to the category you choose (not only the ' + (r.more ? 'first ' +
          esc(num(r.results.length)) + ' shown' : 'ones shown') + '). Sites a security list names too stay where they are. Names like ' +
          '<span class="mono">login-' + esc(r.q) + '</span> are often fakes: if so, Phishing is a better home than No category. ' +
          'One click in Category corrections undoes the lot.</p><form class="fix-form" id="look-bulk"><label>From<select id="lb-from">' +
          movable.map(function (c) { return '<option value="' + esc(c) + '">' + esc(catName(c)) + ' (' + esc(num(r.counts[c])) + ')</option>'; }).join('') +
          '</select></label><label>To<select id="lb-to" required><option value="" disabled selected>Choose…</option><option value="-">No category</option>' +
          cats.map(function (c) { return '<option value="' + esc(c) + '">' + esc(catName(c)) + '</option>'; }).join('') + '</select></label>' +
          '<label class="grow">Why (optional)<input id="lb-note" maxlength="200" placeholder="Fake PayPal sites, not adult ones"></label>' +
          '<button type="submit" class="btn" id="lb-go">' + icon('check') + 'Move all</button></form><p class="form-error" id="lb-err" hidden></p>' +
          '<p class="small" id="lb-done" hidden></p></div>');
        document.getElementById('look-bulk').addEventListener('submit', async function (ev) {
          ev.preventDefault();
          const e = document.getElementById('lb-err'); e.hidden = true;
          const from = document.getElementById('lb-from').value, to = document.getElementById('lb-to').value;
          if (!to) return;
          const toName = to === '-' ? 'no category' : catName(to);
          if (!confirm('Move every site in ' + catName(from) + ' whose name holds "' + r.q + '" (' + num(r.counts[from]) + ' lines) to ' + toName + '?')) return;
          const go = document.getElementById('lb-go'); go.disabled = true;
          let x;
          try {
            x = await api('/api/corrections/bulk', { method: 'POST', body: { q: r.q, from_category: from, category: to === '-' ? '' : to,
              note: document.getElementById('lb-note').value.trim() } });
          } catch (er) { e.textContent = er.message; e.hidden = false; go.disabled = false; return; }
          correctionsCard(document.getElementById('fix-wrap'));
          const ok = document.getElementById('look-ok');
          ok.textContent = 'Moved ' + num(x.moved) + (x.moved === 1 ? ' site' : ' sites') + ' from ' + catName(from) + ' to ' + toName +
            (x.guarded ? '. ' + num(x.guarded) + ' stayed: a security list names them too.' : '.') + ' The filter uses the change now.';
          ok.hidden = false;
          const again = new Event('submit', { cancelable: true }); again.keepOk = true;
          document.getElementById('look-form').dispatchEvent(again);
        });
      }
    }
    out.querySelectorAll('[data-look-fix]').forEach(function (b) {
      b.addEventListener('click', function () {
        const site = document.getElementById('fix-site');
        if (!site) return;
        site.value = b.dataset.lookFix;
        document.getElementById('fix-check').click();
        site.closest('.card').scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    });
  });
}

// Category corrections (corrections.py): a site the lists put in the wrong category, put right for every group.
async function correctionsCard(wrap, site) {
  if (!wrap) return;
  let x;
  try { x = await api('/api/corrections'); } catch (e) { wrap.innerHTML = ''; return; }
  const admin = ME.role === 'admin';
  const catOpt = function (sel) {
    return '<option value=""' + (sel === '' ? ' selected' : '') + '>No category</option>' + x.categories.map(function (c) {
      return '<option value="' + esc(c) + '"' + (c === sel ? ' selected' : '') + '>' + esc(catName(c)) + '</option>';
    }).join('');
  };
  // (a move-all is one row: its sites together, removed together)
  const shown = [], batches = {};
  x.items.forEach(function (c) {
    if (!c.batch) { shown.push(c); return; }
    if (!batches[c.batch]) { batches[c.batch] = Object.assign({}, c, { n: 0 }); shown.push(batches[c.batch]); }
    batches[c.batch].n++;
  });
  const rows = x.items.length ? '<div class="table-wrap"><table><thead><tr><th>Site</th><th>Now in</th><th>Why</th><th>By</th>' + (admin ? '<th></th>' : '') +
    '</tr></thead><tbody>' + shown.map(function (c) {
      if (c.batch) {
        return '<tr><td><b>' + esc(num(c.n)) + (c.n === 1 ? ' site' : ' sites') + '</b> holding <span class="mono">' + esc(c.batch_q) + '</span> <span class="muted small">' +
          'from ' + esc(catName(c.batch_from)) + '</span></td><td>' + (c.category ? '<span class="badge b-info">' + esc(catName(c.category)) + '</span>' :
          '<span class="badge b-plain">No category</span>') + '</td><td>' + esc(c.note || '') + '</td><td class="muted small">' + esc(c.by || '') +
          (c.t ? ' · ' + esc(ago(c.t)) : '') + '</td>' + (admin ? '<td class="num"><button type="button" class="link-btn" data-fix-batch="' + esc(c.batch) +
          '" data-n="' + esc(String(c.n)) + '">Remove all</button></td>' : '') + '</tr>';
      }
      return '<tr><td class="mono">' + esc(c.site) + '</td><td>' + (c.category ? '<span class="badge b-info">' + esc(catName(c.category)) + '</span>' :
        '<span class="badge b-plain">No category</span>') + '</td><td>' + esc(c.note || '') + '</td><td class="muted small">' + esc(c.by || '') +
        (c.t ? ' · ' + esc(ago(c.t)) : '') + '</td>' + (admin ? '<td class="num"><button type="button" class="link-btn" data-fix-del="' + esc(c.site) +
        '">Remove</button></td>' : '') + '</tr>';
    }).join('') + '</tbody></table></div>' : '<p class="muted pad">No corrections. The lists\' own categories count everywhere.</p>';
  const form = admin ? '<div class="fix-form"><label>Site<input id="fix-site" placeholder="cosmopolitan.com" value="' + esc(site || '') + '"></label>' +
    '<button type="button" class="btn ghost" id="fix-check">' + icon('search') + 'Check</button><span id="fix-now" class="fix-now"></span></div>' +
    '<div class="fix-form" id="fix-set" hidden><label>Right category<select id="fix-cat">' + catOpt('') + '</select></label>' +
    '<label class="grow">Why (optional)<input id="fix-note" maxlength="200" placeholder="A magazine, not an adult site"></label>' +
    '<button type="button" class="btn" id="fix-save">' + icon('check') + 'Correct</button></div><p class="form-error" id="fix-err" hidden></p>' : '';
  wrap.innerHTML = card('teal', 'tag', 'Category corrections', '<div class="card-body"><p class="muted">A site in the wrong category (a magazine listed ' +
    'as Adult)? Put it right here. It counts for the site and everything under it, in every group, and stays through the daily list ' +
    'downloads. To let one group in without changing the category, use that group\'s Always allow list instead.</p>' + form + '</div>' +
    '<div class="card-body flush">' + rows + '</div>', x.items.length ? esc(num(x.items.length)) + (x.items.length === 1 ? ' site' : ' sites') : null, 'corrections');
  if (!admin) return;
  const err = function (m) { const e = document.getElementById('fix-err'); e.textContent = m || ''; e.hidden = !m; };
  const check = async function () {
    err('');
    const name = document.getElementById('fix-site').value.trim();
    if (!name) return;
    let r;
    try { r = await api('/api/explain/all?name=' + encodeURIComponent(name)); } catch (e) { err(e.message); return; }
    const g = (r.groups || [])[0] || {};
    const step = (g.steps || []).find(function (st) { return st.step === 'categories'; }) || {};
    const now = document.getElementById('fix-now');
    now.innerHTML = step.category ? 'Now in <span class="badge b-warn">' + esc(catName(step.category)) + '</span>' +
      (step.entry ? ' <span class="muted small">(the list names ' + esc(step.entry) + ')</span>' : '') + (step.corrected ? ' <span class="muted small">· corrected here</span>' : '')
      : 'Not in any category' + (step.corrected ? ' <span class="muted small">· corrected here</span>' : '');
    const sel = document.getElementById('fix-cat');
    sel.innerHTML = catOpt('');
    document.getElementById('fix-set').hidden = false;
  };
  document.getElementById('fix-check').addEventListener('click', check);
  document.getElementById('fix-site').addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); check(); } });
  document.getElementById('fix-save').addEventListener('click', async function (ev) {
    err(''); ev.target.disabled = true;
    try {
      await api('/api/corrections', { method: 'POST', body: { site: document.getElementById('fix-site').value.trim(),
        category: document.getElementById('fix-cat').value, note: document.getElementById('fix-note').value.trim() } });
    } catch (e) { err(e.message); ev.target.disabled = false; return; }
    correctionsCard(wrap);
  });
  wrap.querySelectorAll('[data-fix-batch]').forEach(function (b) {
    b.addEventListener('click', async function () {
      if (!confirm('Remove these ' + b.dataset.n + ' corrections? The lists\' category counts again for every one.')) return;
      try { await api('/api/corrections/batch/' + encodeURIComponent(b.dataset.fixBatch), { method: 'DELETE' }); } catch (e) { err(e.message); return; }
      correctionsCard(wrap);
    });
  });
  wrap.querySelectorAll('[data-fix-del]').forEach(function (b) {
    b.addEventListener('click', async function () {
      if (!confirm('Remove the correction for ' + b.dataset.fixDel + '? The lists\' category counts again.')) return;
      try { await api('/api/corrections/' + encodeURIComponent(b.dataset.fixDel), { method: 'DELETE' }); } catch (e) { err(e.message); return; }
      correctionsCard(wrap);
    });
  });
  if (site) check();
}

async function statusPage(main) {
  async function draw() {
    let s, L;
    try { s = await api('/api/status'); L = await api('/api/lists'); } catch (e) { return; }
    const svcNames = { 'wsa-dns': 'Filter', 'wsa-blockpage': 'Block page', 'wsa-guard': 'Fail-open guard', 'wsa-web': 'Web UI',
      'wsa-sense': 'Device detector', 'wsa-identify': 'Device identification',
      'clamav-freshclam': 'Virus database updates', 'clamav-daemon': 'Virus scanner' };
    const svc = '<dl class="kv">' + Object.keys(s.services).map(function (k) {
      const st = s.services[k];
      return '<dt>' + esc(svcNames[k] || k) + '</dt><dd><span class="badge ' + (st === 'active' ? 'b-ok' : 'b-bad') + '">' +
        esc(st === 'active' ? 'Running' : st) + '</span></dd>';
    }).join('') + '</dl>';
    const b = s.bridge, g = s.guard || {};
    const mode = g.mode === 'inline' && b.up && b.link === false
      ? '<span class="badge b-plain">Ready</span> <span class="muted small">no traffic goes through the box</span>'
      : g.mode === 'inline' ? '<span class="badge b-ok">Filtering (inline)</span>'
      : g.mode === 'bypass' ? '<span class="badge b-warn">Bypass (traffic passes unfiltered)</span>'
      : '<span class="badge b-plain">Unknown</span>';
    const br = '<dl class="kv"><dt>Bridge</dt><dd>' + (b.up ? '<span class="badge b-ok">Up</span>' +
      (b.link === false ? ' <span class="muted small">no link on its ports</span>' : '') :
      '<span class="badge b-bad">Not set up</span>') + '</dd>' +
      (b.members && b.members.length ? '<dt>Ports</dt><dd>WAN ' + esc(b.wan || '?') + ' · LAN ' + esc(b.lan || '?') + '</dd>' : '') +
      '<dt>Guard</dt><dd>' + mode + '</dd>' + (g.reason ? '<dt>Reason</dt><dd>' + esc(g.reason) + '</dd>' : '') +
      switchesRow(s.switches) + '</dl>';
    const sys = s.system || {}, hw = sys.hardware || {};
    const sy = '<dl class="kv"><dt>Up for</dt><dd>' + esc(duration(sys.uptime)) + '</dd><dt>Load</dt><dd>' +
      esc((sys.load || 0).toFixed(2)) + '</dd><dt>Memory</dt><dd>' + esc(bytes(sys.mem_used)) + ' of ' +
      esc(bytes(sys.mem_total)) + '</dd>' + filesRow(s.files) + (hw.kind ? '<dt>Hardware</dt><dd>' + esc(hw.short || hw.kind) +
      (hw.revision ? '<div class="sub">Model and revision: ' + esc(hw.revision) + '</div>' : '') + '</dd>' : '') +
      (sys.build && sys.build.installed ? '<dt>Installed</dt><dd>' + esc(new Date(sys.build.installed).toLocaleString(...LOC({ dateStyle: 'medium', timeStyle: 'short' }))) +
      (sys.build.commit ? ' <span class="muted mono small">' + esc(sys.build.commit.slice(0, 7)) + '</span>' : '') + '</dd>' : '') + '</dl>';
    const lists = listsTable(L, sys);
    const body = document.getElementById('st-body');
    if (!body) return;
    body.innerHTML = '<div class="grid two">' +
      card('blue', 'server', 'Services', '<div class="card-body">' + svc + '</div>', null, 'services') +
      card('green', 'network', 'Bridge and fail-open', '<div class="card-body">' + br + '</div>', null, 'failopen') +
      card('amber', 'cpu', 'System', '<div class="card-body">' + sy + '</div>') +
      '</div><div class="grid one">' + card('purple', 'list', 'Category lists', '<div class="card-body flush">' + lists + '</div>',
        (L.running ? '<span class="badge b-info">Downloading…</span>' : esc(num(s.lists.reduce(function (a, l) { return a + l.domains; }, 0))) +
        ' sites') + '<button type="button" class="btn ghost small-btn" id="lists-now"' + (L.running ? ' disabled' : '') + '>' +
        icon('refresh') + 'Download now</button>', 'lists') + '</div>';
    wireLists(main, L, draw);
  }
  main.innerHTML = '<div class="page-head"><h1>Status</h1></div><div class="grid one" id="ports-wrap"></div>' +
    (ME.role === 'admin' ? '<div class="grid one" id="bp-wrap"></div><div class="grid one" id="wd-wrap"></div>' : '') +
    '<div id="st-body"><p class="muted">Loading…</p></div><div class="grid one" id="look-wrap"></div><div class="grid one" id="fix-wrap"></div><div class="grid one" id="health-wrap"></div>' +
    (ME.role === 'admin' ? '<div class="grid one" id="rp-wrap"></div>' : '') +
    (ME.role === 'admin' ? '<p class="hint"><a href="#/setup" id="st-setup">Show the getting-started checklist</a></p>' : '');
  portsCard(document.getElementById('ports-wrap'));
  healthCard(document.getElementById('health-wrap'));
  lookCard(document.getElementById('look-wrap'));
  correctionsCard(document.getElementById('fix-wrap'), new URLSearchParams(location.hash.split('?')[1] || '').get('fix') || '');
  await draw();
  if (ME.role === 'admin') { reportCard(document.getElementById('rp-wrap')); bypassCard(document.getElementById('bp-wrap')); watchdogCard(document.getElementById('wd-wrap')); }
  const su = document.getElementById('st-setup');
  if (su) su.addEventListener('click', function () { document.getElementById('nav-setup').hidden = false; });
  timer = setInterval(draw, 15000);
}

// The filter's open files (each network connection it carries is one or two): an alert above 80% of its limit
function filesRow(f) {
  if (!f) return '';
  const high = f.pct >= f.high;
  const conns = f.bridge_conns + f.proxy_conns;
  return '<dt>Filter open files</dt><dd><span class="badge ' + (high ? 'b-serious' : 'b-plain') + '">' + esc(num(f.open)) + ' of ' +
    esc(num(f.limit)) + '</span> <span class="muted small">' + esc(f.pct < 1 ? '<1' : Math.round(f.pct)) + '%</span>' +
    '<div class="sub">' + esc(num(f.sockets)) + ' network sockets' + (conns ? ' · ' + esc(num(conns)) + ' connections carried' +
      (f.bridge_conns && f.proxy_conns ? ' (' + esc(num(f.bridge_conns)) + ' inspected on the bridge, ' + esc(num(f.proxy_conns)) + ' proxy)' : '') : '') + '</div>' +
    (high ? '<div class="sub">Above ' + esc(f.high) + '%. At 95% the filter restarts itself (a few seconds). See Help.</div>' : '') + '</dd>';
}

// The guard's relay switches: each one drops the link for everyone for a moment, so a count above a few is a problem
function switchesRow(sw) {
  if (!sw || !sw.switches) return '';
  const flap = sw.hour >= sw.flap_hour, many = sw.day >= 4;
  const last = (sw.recent || []).filter(function (e) { return e.mode === 'bypass'; })[0];
  return '<dt>Drops to bypass</dt><dd><span class="badge ' + (flap ? 'b-bad' : many ? 'b-warn' : 'b-plain') + '">' + esc(num(sw.day)) +
    ' today</span> <span class="muted small">' + esc(num(sw.hour)) + ' in the last hour · ' + esc(num(sw.week)) + ' in 7 days</span>' +
    (last ? '<div class="sub">Last: ' + esc(ago(last.t).toLowerCase()) + ', ' + esc(last.reason) +
      (last.hold >= 60 ? ' (held in bypass ' + esc(duration(last.hold)) + ')' : '') + '</div>' : '') +
    (many ? '<div class="sub">Each switch drops the link for everyone for a moment. If this keeps rising, see Help.</div>' : '') + '</dd>';
}

// Ports: each port's role, link, speed and live traffic, and which way WAN-LAN traffic goes now. Redraws every
// 3 s while the page is open.
function rate(b) {
  if (b == null) return '–';
  const bits = b * 8;
  return bits >= 1e9 ? (bits / 1e9).toFixed(1) + ' Gb/s' : bits >= 1e6 ? (bits / 1e6).toFixed(1) + ' Mb/s'
    : bits >= 1e3 ? Math.round(bits / 1e3) + ' kb/s' : Math.round(bits) + ' b/s';
}
function speedText(m) { return m ? (m >= 1000 ? m / 1000 + ' Gb/s' : m + ' Mb/s') : ''; }
const PORT_ROLE = { wan: 'WAN', lan: 'LAN', wan2: 'WAN 2', lan2: 'LAN 2', mgmt: 'Management' };
function jack(p) {
  const busy = p.link && p.rate && (p.rate.rx + p.rate.tx) > 2000;
  return '<span class="jack' + (p.link ? ' on' : '') + (busy ? ' busy' : '') + '" aria-hidden="true">' +
    '<svg viewBox="0 0 40 32"><path class="jack-body" d="M3 6h34v23H3z"/><path class="jack-hole" d="M9 13h22v12H26v3H14v-3H9z"/>' +
    '<g class="jack-pins"><path d="M12 14v4M15 14v4M18 14v4M21 14v4M24 14v4M27 14v4"/></g>' +
    '<circle class="jack-link" cx="8" cy="3.4" r="2.4"/><circle class="jack-act" cx="32" cy="3.4" r="2.4"/></svg></span>';
}
function portTile(p, way, way2) {
  const out = (way === 'relays' && (p.role === 'wan' || p.role === 'lan')) || (way2 === 'relays' && (p.role === 'wan2' || p.role === 'lan2'));
  const state = !p.up ? '<span class="badge b-plain" title="Not turned on. The box turns WAN and LAN on when they join the bridge.">Disabled</span>' : p.link ? '<span class="badge b-ok">' + esc(speedText(p.speed) || 'Link') + '</span>'
    : out ? '<span class="badge b-warn" title="The relays join WAN and LAN directly. This card is cut off, so its cable can\u2019t be seen.">On bypass</span>' : '<span class="badge b-warn">No cable</span>';
  return '<div class="port-tile role-' + esc(p.role || 'other') + '">' + jack(p) + '<div class="port-text"><b>' +
    esc(PORT_ROLE[p.role] || 'Port') + '</b> <span class="mono small muted">' + esc(p.name) + '</span><div>' + state + '</div>' +
    (p.link && p.rate ? '<div class="port-rate small"><span title="In">↓ ' + esc(rate(p.rate.rx)) + '</span><span title="Out">↑ ' +
      esc(rate(p.rate.tx)) + '</span></div>' : '') + '</div></div>';
}
async function portsCard(root) {
  if (!root || !document.body.contains(root)) return;
  let v;
  try { v = await api('/api/health/ports'); } catch (e) { return; }
  if (!document.body.contains(root)) return;
  // someone is choosing ports in the set-up row: leave the card as it is until they are done
  if (root.contains(document.activeElement) && document.activeElement.tagName === 'SELECT') {
    clearTimeout(root._t);
    root._t = setTimeout(function () { portsCard(root); }, 3000);
    return;
  }
  const pa = v.path || {}, by = {};
  v.ports.forEach(function (p) { if (p.role) by[p.role] = p; });
  const way = pa.way;
  const label = pa.testing === 'inline' ? (way === 'filter' ? '<span class="badge b-info">Bypass test</span> <span class="badge b-ok">Through the filter</span>'
      : '<span class="badge b-info">Bypass test</span> <span class="muted">switching the ports to the filter…</span>')
    : pa.testing === 'releasing' ? '<span class="badge b-info">Bypass test</span> <span class="muted">letting go: back to the bypass relays in a few seconds…</span>'
    : way === 'filter' ? '<span class="badge b-ok">Through the filter</span>'
    : way === 'relays' ? '<span class="badge b-warn">Around the filter, on the bypass relays</span>'
    : way === 'unfiltered' ? '<span class="badge b-warn">Through the box, not filtered</span>'
    : way === 'nolink' ? '<span class="badge b-warn">No link on the bridge ports</span>'
    : '<span class="badge b-plain">Bridge not set up</span>';
  const end = function (p, role, w) {
    w = w || way;
    return '<div class="path-end">' + (p ? jack(p) : '') + '<b>' + role + '</b><span class="mono small muted">' + esc(p ? p.name : 'not set') + '</span>' +
      (p && p.link && p.rate ? '<span class="small">↓ ' + esc(rate(p.rate.rx)) + ' · ↑ ' + esc(rate(p.rate.tx)) + '</span>'
        : p ? '<span class="small muted">' + (p.link ? esc(speedText(p.speed)) : w === 'relays' ? '<span title="The relays join WAN and LAN directly. This card is cut off, so its cable can\u2019t be seen.">On bypass</span>' : 'No cable') + '</span>' : '') + '</div>';
  };
  // WAN without a link while LAN has one: the devices behind the box are cut off from the internet. Both without
  // a link is just nothing plugged in (No link on the bridge ports says so).
  const wanDown = by.wan && !by.wan.link && by.lan && by.lan.link && way !== 'relays' && way !== 'none';
  // a two-port box whose router gave the bridge a new address: keeping the bridge moves this page there
  const atOld = !!pa.old_address && location.hostname === pa.old_address;
  const moveTo = atOld && pa.new_address ? location.protocol + '//' + pa.new_address + (location.port ? ':' + location.port : '') + '/#/status' : '';
  const diagram0 = '<div class="path way-' + esc(way) + '">' + end(by.wan, 'WAN') +
    '<div class="path-mid"><div class="path-line through"><span></span><div class="path-filter">' + icon('shield') + 'Filter</div><span></span></div>' +
    (pa.hardware_bypass || way === 'relays' ? '<div class="path-line around"><span></span><div class="path-relay">' + icon('plug') + 'Bypass relays</div><span></span></div>' : '') +
    '</div>' + end(by.lan, 'LAN') + '</div>' +
    '<p class="path-why">' + label + (pa.reason && pa.mode === 'bypass' && way !== 'none' ? ' <span class="muted">' + esc(pa.reason) + '</span>' : '') +
    (wanDown ? ' <span class="badge b-bad">No link on WAN: the internet is unreachable from here</span>' : '') +
    (pa.unconfirmed ? '<span class="confirm-row"><span class="badge b-warn">Waiting for confirmation</span> <span class="small">' +
      (pa.revert_in != null ? 'Not kept yet: it is removed again in ' + esc(Math.floor(pa.revert_in / 60) + ':' +
        String(pa.revert_in % 60).padStart(2, '0')) + ' unless you keep it.'
        : 'Set up with wsa-bridge apply but not confirmed: it is removed again 2 minutes after it was set up.') + '</span>' +
      (ME.role === 'admin' ? ' <button type="button" class="btn small-btn" id="bridge-keep">' + icon('check') +
        (moveTo ? 'Keep the bridge and go to ' + esc(pa.new_address) : 'Keep the bridge') + '</button>' : '') +
      (pa.old_address ? '<span class="small addr-move">' + icon('info') + '<span>' + (pa.new_address
        ? 'Your router gave the box a new address: <b>' + esc(pa.new_address) + '</b>. ' + (atOld
          ? 'This page keeps working at ' + esc(pa.old_address) + ' until you keep the bridge; then it moves you there (sign in again).'
          : 'The old address, ' + esc(pa.old_address) + ', stops working a minute after you keep the bridge.')
        : 'Waiting for an address from your router\u2026 The box keeps ' + esc(pa.old_address) + ' meanwhile.') + '</span></span>' : '') +
      '</span>' : '') +
    (way === 'none' ? ' <span class="muted small">The ports stay disabled until the bridge is set up' +
      (ME.role === 'admin' ? ' (below, or <code>sudo wsa-bridge apply</code> on the box).' : ': an administrator sets it up here.') + '</span>' : '') + '</p>';
  let free = v.ports.filter(function (p) { return p.role !== 'mgmt'; });
  const mg = v.ports.filter(function (p) { return p.role === 'mgmt'; })[0];
  const twoPort = free.length < 2 && !!mg && free.length + 1 >= 2;  // the management port joins the bridge
  if (twoPort) free = v.ports.filter(function (p) { return p.role !== 'mgmt'; }).concat([mg]);
  const sug = pa.suggested || {};
  const pick = root._pick || { wan: sug.wan || (free[0] && free[0].name), lan: sug.lan || (free[1] && free[1].name) };
  root._pick = pick;
  const portOpts = function (sel) {
    return free.map(function (p) {
      return '<option value="' + esc(p.name) + '"' + (p.name === sel ? ' selected' : '') + '>' + esc(p.name) +
        (p.role === 'mgmt' ? ' (management)' : '') + '</option>';
    }).join('');
  };
  const setup = way === 'none' && ME.role === 'admin' && free.length >= 2 ? '<div class="bridge-setup">' +
    '<label><span>WAN <span class="muted small">(to the router)</span></span><select id="br-wan">' + portOpts(pick.wan) + '</select></label>' +
    '<label><span>LAN <span class="muted small">(to your network)</span></span><select id="br-lan">' + portOpts(pick.lan) + '</select></label>' +
    '<button type="button" class="btn" id="br-go">' + icon('shield') + 'Set up the bridge</button>' +
    '<span class="muted small">' + (twoPort ? 'This box has two ports, so the management port joins the bridge: the box ' +
      'keeps its address, now on the bridge, reachable through either cable. ' : '') +
    'Not sure which is which? Set it up, then use Swap WAN and LAN if the box says they look the wrong way round.</span></div>' : '';
  const diagram = diagram0 + setup;
  // The second pair (br1): a 4-port bypass card's other two ports, a filtered segment of its own
  const p2 = pa.pair2, way2 = p2 ? p2.way : null;
  const spare = v.ports.filter(function (p) { return !p.role; });
  const label2 = way2 === 'filter' ? '<span class="badge b-ok">Through the filter</span>'
    : way2 === 'relays' ? '<span class="badge b-warn">Around the filter, on the bypass relays</span>'
    : way2 === 'unfiltered' ? '<span class="badge b-warn">Through the box, not filtered</span>'
    : way2 === 'nolink' ? '<span class="badge b-warn">No link on the bridge ports</span>'
    : '<span class="badge b-warn">Bridge br1 is down</span>';
  // the ports picked so far, kept across the card's refreshes; never the same port twice, and only ports still free
  const names2 = spare.map(function (p) { return p.name; });
  let pick2 = root._pick2 || {};
  if (names2.indexOf(pick2.wan) < 0) pick2 = { wan: names2[0], lan: pick2.lan };
  if (names2.indexOf(pick2.lan) < 0 || pick2.lan === pick2.wan) {
    pick2 = { wan: pick2.wan, lan: names2.filter(function (n) { return n !== pick2.wan; })[0] };
  }
  root._pick2 = pick2;
  const spareOpts = function (sel) {
    return spare.map(function (p) { return '<option value="' + esc(p.name) + '"' + (p.name === sel ? ' selected' : '') + '>' + esc(p.name) + '</option>'; }).join('');
  };
  const second = p2 ? '<div class="pair2"><h4 class="pair-head">Second pair <span class="muted small">its own segment (bridge br1), ' +
      'filtered like the first and switched to bypass with it</span></h4>' +
    '<div class="path way-' + esc(way2) + '">' + end(by.wan2, 'WAN 2', way2) +
    '<div class="path-mid"><div class="path-line through"><span></span><div class="path-filter">' + icon('shield') + 'Filter</div><span></span></div>' +
    (pa.hardware_bypass || way2 === 'relays' ? '<div class="path-line around"><span></span><div class="path-relay">' + icon('plug') + 'Bypass relays</div><span></span></div>' : '') +
    '</div>' + end(by.lan2, 'LAN 2', way2) + '</div>' +
    '<p class="path-why">' + label2 + (p2.unconfirmed ? '<span class="confirm-row"><span class="badge b-warn">Waiting for confirmation</span> ' +
      '<span class="small">Not kept yet: it is removed again 2 minutes after it was set up unless you keep it.</span>' +
      (ME.role === 'admin' ? ' <button type="button" class="btn small-btn" id="pair2-keep">' + icon('check') + 'Keep the second pair</button>' : '') +
      '</span>' : '') + '</p>' +
    (ME.role === 'admin' ? '<div class="swap-row"><span class="muted small">WAN 2 is the cable to the router of this segment, LAN 2 the ' +
      'cable to its devices.</span><span class="btn-row"><button type="button" class="btn ghost small-btn" id="pair2-swap">' + icon('refresh') +
      'Swap WAN 2 and LAN 2</button> <button type="button" class="btn ghost small-btn" id="pair2-remove">' + icon('x') +
      'Remove the second pair</button></span></div>' : '') + '</div>'
    : way !== 'none' && ME.role === 'admin' && spare.length >= 2 ? '<details class="pair2-add"' + (root._open2 ? ' open' : '') + '><summary>' +
      icon('plus') + 'Add a second filtered pair</summary><p class="muted small">For a card with four bypass ports: two more ports ' +
      'become a second segment with a bridge of its own (br1), so the two networks never join. Both pairs are filtered and go to bypass ' +
      'together.</p><div class="bridge-setup"><label><span>WAN 2 <span class="muted small">(to that segment\u2019s router)</span></span>' +
      '<select id="br2-wan">' + spareOpts(pick2.wan) + '</select></label><label><span>LAN 2 <span class="muted small">(to its devices)</span></span>' +
      '<select id="br2-lan">' + spareOpts(pick2.lan) + '</select></label><button type="button" class="btn" id="br2-go">' + icon('shield') +
      'Set up the second pair</button>' + (root._br2Err ? '<span class="warn-text">' + icon('alert') + '<span>' + esc(root._br2Err) +
      '</span></span>' : '') + '</div></details>' : '';
  const tiles = '<div class="port-tiles">' + v.ports.map(function (p) { return portTile(p, way, way2); }).join('') + '</div>';
  const o = v.orientation, wrong = !!(o && o.suspect);
  const warnText = wrong ? '<b>WAN and LAN look the wrong way round.</b> ' + (o.why === 'router'
    ? 'Your router (' + esc(o.router.ip) + ') is on the LAN port' : esc(num(o.wan_devices)) + ' devices are on the WAN side and ' +
      esc(num(o.lan_devices)) + ' on the LAN side') + ', and the filter checks the LAN side. Swap them here, or swap the two cables at the box.' : '';
  const swap = by.wan && by.lan && (ME.role === 'admin' || wrong) ? '<div class="swap-row' + (wrong ? ' swap-warn' : '') + '">' +
    (wrong ? '<span class="warn-text">' + icon('alert') + '<span>' + warnText + '</span></span>'
      : '<span class="muted small">WAN and LAN the wrong way round? Unplug one cable for a moment: its port goes dark above.</span>') +
    (ME.role === 'admin' ? '<button type="button" class="btn ' + (wrong ? '' : 'ghost ') + 'small-btn" id="port-swap">' +
      icon('refresh') + 'Swap WAN and LAN</button>' : '') + '</div>' : '';
  root.innerHTML = card('teal', 'network', 'Ports', '<div class="card-body">' + diagram + tiles + swap + second + '</div>', null, 'ports');
  const d2 = root.querySelector('.pair2-add');
  if (d2) d2.addEventListener('toggle', function () { root._open2 = d2.open; });
  ['wan', 'lan'].forEach(function (k) {
    const s = document.getElementById('br2-' + k);
    if (s) s.addEventListener('change', function () { pick2[k] = s.value; });
  });
  const g2 = document.getElementById('br2-go');
  if (g2) g2.addEventListener('click', async function () {
    const wan = pick2.wan, lan = pick2.lan;
    if (wan === lan) { root._br2Err = 'Pick two different ports for WAN 2 and LAN 2.'; portsCard(root); return; }
    if (!confirm('Set up the second pair?\n\n' + wan + ' is WAN 2 and ' + lan + ' is LAN 2, in a bridge of their own (br1). ' +
      'It is removed again after 2 minutes unless you click Keep the second pair.')) return;
    g2.disabled = true; g2.textContent = 'Setting up (checking for a loop)\u2026';
    root._br2Err = null;
    try { await api('/api/health/bridge/pair', { method: 'POST', body: { wan: wan, lan: lan } }); root._pick2 = null; root._open2 = false; }
    catch (e) { root._br2Err = 'The second pair was not set up: ' + e.message; }
    portsCard(root);
  });
  const k2 = document.getElementById('pair2-keep');
  if (k2) k2.addEventListener('click', async function () {
    k2.disabled = true;
    try { await api('/api/health/confirm', { method: 'POST' }); } catch (e) { alert(e.message); }
    portsCard(root);
  });
  const s2 = document.getElementById('pair2-swap');
  if (s2) s2.addEventListener('click', async function () {
    if (!confirm('Swap WAN 2 and LAN 2?\n\n' + p2.lan + ' becomes WAN 2 and ' + p2.wan + ' becomes LAN 2. The bridge stays up.')) return;
    s2.disabled = true;
    try { await api('/api/health/swap?pair=2', { method: 'POST' }); } catch (e) { alert(e.message); }
    portsCard(root);
  });
  const r2 = document.getElementById('pair2-remove');
  if (r2) r2.addEventListener('click', async function () {
    if (!confirm('Remove the second pair?\n\n' + p2.wan + ' and ' + p2.lan + ' leave bridge br1 and are turned off: that segment ' +
      'loses its connection until it is set up again.')) return;
    r2.disabled = true;
    try { await api('/api/health/bridge/pair', { method: 'DELETE' }); } catch (e) { alert(e.message); }
    portsCard(root);
  });
  ['wan', 'lan'].forEach(function (k) {
    const s = document.getElementById('br-' + k);
    if (s) s.addEventListener('change', function () { pick[k] = s.value; });
  });
  const bg = document.getElementById('br-go');
  // The question and any error are shown in the card, not in browser pop-ups (a browser can silently block those)
  const brMsg = function (html, cls) {
    let m = root.querySelector('.bridge-msg');
    if (!m) { m = document.createElement('div'); root.querySelector('.bridge-setup').after(m); }
    m.className = 'bridge-msg ' + (cls || ''); m.innerHTML = html; return m;
  };
  if (root._brErr && bg) brMsg(icon('alert') + '<span>' + esc(root._brErr) + '</span>', 'warn-text');
  if (bg) bg.addEventListener('click', function () {
    const wan = document.getElementById('br-wan').value, lan = document.getElementById('br-lan').value;
    root._brErr = null;
    if (wan === lan) { brMsg(icon('alert') + '<span>Pick two different ports for WAN and LAN.</span>', 'warn-text'); return; }
    clearTimeout(root._t); root._hold = true;  // no redraw while the question is open
    const m = brMsg('<p><b>Set up the filtering bridge?</b> ' + esc(wan) + ' is WAN (the cable to your router) and ' + esc(lan) +
      ' is LAN (the cable to your network). Traffic then goes through the box.</p>' +
      (twoPort ? '<p>The box\u2019s address moves from ' + esc(mg.name) + ' onto the bridge and stays the same; this page may pause ' +
        'for a few seconds.</p>' : '') +
      '<p class="muted small">It is removed again after 2 minutes unless you click Keep the bridge, so if this page stops answering, ' +
      'it undoes itself' + (twoPort ? ' and the address goes back to ' + esc(mg.name) : '') + '.</p>' +
      '<div class="btn-row"><button type="button" class="btn" id="br-yes">' + icon('shield') + 'Set it up</button> ' +
      '<button type="button" class="btn ghost" id="br-no">Cancel</button></div>', 'bridge-ask');
    m.querySelector('#br-no').addEventListener('click', function () { root._hold = false; portsCard(root); });
    m.querySelector('#br-yes').addEventListener('click', async function () {
      m.querySelectorAll('button').forEach(function (b) { b.disabled = true; });
      bg.disabled = true;
      bg.textContent = 'Setting up (checking for a loop)\u2026';
      try { await api('/api/health/bridge', { method: 'POST', body: { wan: wan, lan: lan } }); }
      catch (e) { root._brErr = 'The bridge was not set up: ' + e.message; }
      root._hold = false; root._pick = null;
      portsCard(root);
    });
  });
  const kb = document.getElementById('bridge-keep');
  if (kb) kb.addEventListener('click', async function () {
    kb.disabled = true;
    try { await api('/api/health/confirm', { method: 'POST' }); } catch (e) { alert(e.message); portsCard(root); return; }
    if (moveTo) {
      clearTimeout(root._t); root._hold = true;
      kb.textContent = 'Kept. Moving you to ' + pa.new_address + '\u2026';
      setTimeout(function () { location.href = moveTo; }, 1500);
      return;
    }
    portsCard(root);
  });
  const sb = document.getElementById('port-swap');
  if (sb) sb.addEventListener('click', async function () {
    if (!confirm('Swap WAN and LAN?\n\n' + by.lan.name + ' becomes WAN and ' + by.wan.name + ' becomes LAN. Do this when the ' +
      'cable to your router is in the port shown as LAN. The bridge stays up: traffic keeps flowing. The filter then checks ' +
      'connections started from the other port.')) return;
    sb.disabled = true;
    try { await api('/api/health/swap', { method: 'POST' }); } catch (e) { alert(e.message); }
    portsCard(root);
  });
  clearTimeout(root._t);
  root._t = setTimeout(function () { if (!root._hold) portsCard(root); }, 3000);
}

// Hardware health: temperatures, fans, disks. Redraws every 30 s while the page is open.
async function healthCard(root) {
  if (!root || !document.body.contains(root)) return;
  let v;
  try { v = await api('/api/health'); } catch (e) { return; }
  if (!document.body.contains(root)) return;
  const bar = function (val, max, warn) {
    const pct = Math.max(2, Math.min(100, Math.round(val * 100 / max)));
    return '<span class="meter' + (warn === 2 ? ' bad' : warn ? ' warn' : '') + '"><span data-w="' + pct + '"></span></span>';
  };
  const temps = v.temps.slice(0, 6).map(function (t) {
    const lim = t.crit || t.max || 100, w = t.crit && t.c >= t.crit ? 2 : t.c >= lim - 5 ? 1 : 0;
    return '<dt>' + esc(t.label) + '</dt><dd>' + bar(t.c, lim, w) + '<span class="meter-val">' + esc(t.c.toFixed(0)) + ' °C</span></dd>';
  }).join('');
  const fans = v.fans.map(function (f) {
    return '<dt>' + esc(f.label) + '</dt><dd>' + (f.stopped ? '<span class="badge b-bad">Stopped</span>' : esc(num(f.rpm)) + ' RPM') + '</dd>';
  }).join('');
  const sp = v.space;
  const disks = v.disks.map(function (d) {
    const s = d.smart || {};
    const bits = [esc(bytes(d.size)) + (d.ssd ? ' SSD' : ' disk')];
    if (s.hours != null) bits.push(esc(num(s.hours)) + ' hours');
    if (s.wear != null) bits.push(esc(s.wear) + '% worn');
    if (s.reallocated) bits.push(esc(num(s.reallocated)) + ' reallocated sectors');
    if (s.temp != null) bits.push(esc(s.temp) + ' °C');
    const st = d.smart == null ? '<span class="badge b-plain">No health data</span>'
      : s.passed === false ? '<span class="badge b-bad">Failing</span>'
      : (s.pending || s.uncorrectable || s.media_errors) ? '<span class="badge b-warn">Unreadable sectors</span>'
      : '<span class="badge b-ok">Healthy</span>';
    return '<div class="disk-row"><div><b>' + esc(d.model || d.name) + '</b> ' + st + '</div><div class="sub">' + bits.join(' · ') + '</div></div>';
  }).join('');
  const space = sp ? '<div class="disk-row"><div class="muted">Space used</div><div class="nowrap">' +
    bar(sp.used, sp.total, sp.used / sp.total >= 0.97 ? 2 : sp.used / sp.total >= 0.9 ? 1 : 0) + '<span class="meter-val">' +
    esc(Math.round(sp.used * 100 / sp.total)) + '%</span> <span class="muted small">' + esc(bytes(sp.free)) + ' free of ' +
    esc(bytes(sp.total)) + '</span></div></div>' : '';
  const probs = v.problems.length ? '<div class="health-probs">' + v.problems.map(function (p) {
    return '<p><span class="badge ' + (p.level === 'critical' ? 'b-bad' : 'b-warn') + '">' + esc(p.title) + '</span> ' + esc(p.detail) + '</p>';
  }).join('') + '</div>' : '';
  const col = function (title, inner, empty, plain) {
    return '<div class="health-col"><h3>' + title + '</h3>' + (inner ? (plain ? inner : '<dl class="kv">' + inner + '</dl>')
      : '<p class="muted small">' + empty + '</p>') + '</div>';
  };
  root.innerHTML = card('amber', 'cpu', 'Hardware health', '<div class="card-body">' + probs + '<div class="health-grid">' +
    col('Temperatures', temps, 'No temperature sensors found (normal in a virtual machine).') +
    col('Fans', fans, 'No fan speeds reported.') +
    col('Disks', disks + space, 'No disks found.', true) + '</div>' +
    (v.smartctl ? '' : '<p class="hint">Disk health needs smartmontools (installed by the installer).</p>') + '</div>',
    v.problems.length ? '<span class="badge ' + (v.problems.some(function (p) { return p.level === 'critical'; }) ? 'b-bad' : 'b-warn') + '">' +
      v.problems.length + ' problem' + (v.problems.length > 1 ? 's' : '') + '</span>' : '<span class="badge b-ok">All good</span>', 'health');
  setTimeout(function () { healthCard(root); }, 30000);
}

// A bypass card that was found but did not answer: Debian's kernel keeps its registers for the network driver
// (IO_STRICT_DEVMEM) unless the box starts with iomem=relaxed, which the administrator can allow here.
function cardAccess(c, a) {
  const found = '<span class="badge b-warn">Found ' + esc(c.model || 'a card') + ', but it did not answer</span> ';
  if (a && a.strict && !a.relaxed_now) {
    if (a.set) return '<p>' + found + '</p><p><span class="badge b-info">Restart needed</span> Access to the card is ' +
      'allowed from the next start. The network keeps running through the card while the box restarts.</p>' +
      '<div class="btn-row"><button type="button" class="btn" id="bp-restart">' + icon('refresh') + 'Restart the box now</button>' +
      '<button type="button" class="btn ghost" id="bp-access-off">Take it back</button></div>';
    return '<p>' + found + '</p><p>The system keeps the card\u2019s controls for its network driver, so the fail-open ' +
      'guard cannot reach them. <b>Allow access to the card</b> starts the box with the setting <span class="mono">' +
      'iomem=relaxed</span>: programs running as the administrator (root) can then reach hardware that drivers use. ' +
      'It takes one restart.</p><div class="btn-row"><button type="button" class="btn" id="bp-access">' + icon('shield') +
      'Allow access to the card</button></div>';
  }
  if (a && a.strict && a.relaxed_now) return '<p>' + found + '</p><p><span class="badge b-info">Access allowed</span> The box ' +
    'started with access to the card. Press <b>Look for a bypass card</b> to ask it again.</p>';
  return '<p>' + found + '<span class="mono small">' + esc(c.error || '') + '</span></p><p class="hint">Secure Boot can ' +
    'block access to the card: see the Administrator guide, Hardware bypass.</p>';
}

// Looked, found no Silicom card: say what the box does see, so a card that is not on the PCI bus at all is obvious.
function notFound(chips) {
  chips = chips || [];
  const intel = chips.filter(function (c) { return c.maker === 'Intel'; }).length;
  const seen = chips.length ? 'The box sees ' + chips.length + ' network controller' + (chips.length > 1 ? 's' : '') + ': ' +
    esc(chips.map(function (c) { return c.maker + ' (' + c.pci.replace(/^0000:/, '') + ')'; }).join(', ')) + '.' : 'The box sees no network controllers.';
  return '<p><span class="badge b-warn">No bypass card found</span> ' + seen + '</p><p>' + (intel
    ? 'An Intel card is there but is not a supported Silicom bypass card (or its bypass controller is not recognised). ' +
      'The Administrator guide, Hardware bypass, lists the supported cards.'
    : 'A fitted card is not showing on the PCI bus at all, so it is below the software: turn the box off and unplug it, ' +
      'reseat the card, try another slot, and check the slot is turned on in the BIOS (some boards share it with an M.2 ' +
      'slot). On the box, <code>lspci</code> lists what is seen.') + '</p>';
}

// Hardware bypass: offered only on hardware with a known relay board (opt-in: test first, then turn on).
async function bypassCard(root, given) {
  let v = given, again = null;
  if (!v) { try { v = await api('/api/bypass'); } catch (e) { return; } }
  if (!root || !document.body.contains(root)) return;
  const isCard = v.relay && v.relay.kind === 'silicom';
  const what = isCard ? 'bypass card' : 'relay board';
  const lookBtn = '<div class="btn-row"><button type="button" class="btn ghost" id="bp-look">' + icon('search') +
    'Look for a bypass card</button></div>';
  if (!v.available && !v.enabled) {
    // nothing known: offer to look for a Silicom card (only when asked: it talks to the card)
    const c = v.card;
    root.innerHTML = card('green', 'shield', 'Hardware bypass', '<div class="card-body">' + (v.board_relay_doubt ?
      '<p><span class="badge b-warn">Not the usual ports</span> This box looks like <b>' + esc(v.hardware) + '</b>, which ' +
      'normally has a bypass relay board, but its usual network ports are not here. If a bypass card was fitted instead, ' +
      'look for it below.</p><p>' : '<p>No bypass relays are known on this box. ') +
      'A <b>Silicom bypass network card</b> (Intel 82571, 82576 or i350 based) adds them to any PC: if the box fails or loses power, ' +
      'the card joins its two ports and the network keeps running.</p>' +
      (c && !c.answered ? cardAccess(c, v.card_access) : '') +
      (v.searched && !c ? notFound(v.network_chips) : '') +
      lookBtn + '<p class="hint">Looking reads the PCI device list and asks the card\u2019s bypass controller its version. ' +
      'Nothing is switched.</p></div>', '<span class="badge b-plain">None</span>', 'bypass');
    const ac = function (id, f) { const b = document.getElementById(id); if (b) b.addEventListener('click', f); };
    ac('bp-access', async function () {
      if (!confirm('Allow access to the card? The box starts with iomem=relaxed from its next restart.')) return;
      try { bypassCard(root, await api('/api/bypass/card-access', { method: 'PUT', body: { on: true }, busy: 'Saving\u2026' })); }
      catch (e) { alert(e.message); bypassCard(root); }
    });
    ac('bp-access-off', async function () {
      try { bypassCard(root, await api('/api/bypass/card-access', { method: 'PUT', body: { on: false } })); }
      catch (e) { alert(e.message); bypassCard(root); }
    });
    ac('bp-restart', async function () {
      if (!confirm('Restart the box now? It is back in about two minutes; the network keeps running through the card.')) return;
      try { await api('/api/bypass/restart', { method: 'POST' }); alert('Restarting. Sign in again in about two minutes, then press Look for a bypass card.'); }
      catch (e) { alert(e.message); }
    });
    const lb = document.getElementById('bp-look');
    if (lb) lb.addEventListener('click', async function () {
      lb.disabled = true; lb.classList.add('spinning'); lb.innerHTML = icon('refresh') + 'Looking\u2026';
      try { bypassCard(root, await api('/api/bypass/detect', { method: 'POST', busy: 'Looking for a bypass card\u2026' })); }
      catch (e) { alert(e.message); bypassCard(root); }
    });
    return;
  }
  const t = v.test || {};
  let body, badge;
  if (v.enabled) {
    badge = '<span class="badge b-ok">On</span>';
    body = '<p>The ' + what + ' puts the network ports through the filter while it is healthy. If the filter stops, ' +
      'the box hangs or the power goes, the relays join WAN and LAN directly and the network keeps running, unfiltered.</p>' +
      (v.configured_pairs === 2 ? '<p><span class="badge b-info">Both pairs</span> The second pair (WAN 2 and LAN 2) is switched ' +
        'with the first.</p>' : v.pairs === 2 ? '<p><span class="badge b-warn">Second pair not covered</span> The second pair was set ' +
        'up after hardware bypass was turned on, so its relays stay on bypass. Turn hardware bypass off, test again and turn it on ' +
        'to cover both pairs.</p>' : '') +
      '<div class="btn-row"><button type="button" class="btn ghost" id="bp-off">Turn off hardware bypass</button></div>';
  } else {
    badge = '<span class="badge b-plain">Off</span>';
    const intro = (isCard ? '<p>This box has a <b>' + esc(v.hardware) + '</b> bypass card, ports ' +
      (v.relay.ports || []).map(function (x) { return '<span class="mono">' + esc(x) + '</span>'; }).join(' and ') +
      (v.pairs === 2 ? ', and a second pair for the second segment (WAN 2 and LAN 2): the test and the guard switch both together' : '') +
      '. With hardware ' : '<p>This box looks like <b>' + esc(v.hardware) +
      '</b>, which has a bypass relay board. With hardware ') +
      'bypass on, the network keeps running if this box fails or loses power.</p>' +
      '<p class="muted">Test it first: the relays put the network through this box for ' + esc(v.test_secs) +
      ' seconds, then let go. The network may drop for a few seconds each time they switch.</p>';
    let step;
    if (t.phase === 'inline') {
      step = '<p><span class="badge b-info">Testing</span> The network is going through this box: ' + esc(t.left) +
        ' s left. Check that your devices still reach the internet.</p>';
      again = 1000;
    } else if (t.phase === 'releasing') {
      step = '<p><span class="badge b-info">Letting go</span> Back to the bypass relays in a few seconds: check that ' +
        'your devices still reach the internet once the relays click back.</p>';
      again = 1000;
    } else if (t.phase === 'done' && t.worked === undefined) {
      step = '<p><span class="badge b-info">Released</span> Did your network keep working, both through this box and ' +
        'after the relays switched back?</p>' +
        '<div class="btn-row"><button type="button" class="btn" id="bp-yes">Yes, it worked</button>' +
        '<button type="button" class="btn ghost" id="bp-no">No, it stopped</button></div>';
    } else if (t.phase === 'failed') {
      step = '<p><span class="badge b-bad">The test could not run</span> <span class="mono small">' + esc(t.error || '') + '</span></p>' +
        '<div class="btn-row"><button type="button" class="btn" id="bp-test">Test again</button></div>';
    } else if (v.tested_ok) {
      step = '<p><span class="badge b-ok">Test passed</span></p><div class="btn-row"><button type="button" class="btn" id="bp-on">' +
        icon('shield') + 'Turn on hardware bypass</button><button type="button" class="btn ghost" id="bp-test">' +
        icon('play') + 'Test again</button></div>';
    } else {
      step = (t.worked === false ? '<p><span class="badge b-warn">The network stopped during the test</span> Leave hardware ' +
        'bypass off and send us the diagnostic report.</p>' : '') +
        (v.parport || isCard ? '' : '<p><span class="badge b-warn">No parallel port found</span> The relay board is wired to it: switch it on in the BIOS.</p>') +
        (v.bridge_up ? '' : (again = 5000, '<p><span class="badge b-warn">Set up the bridge first</span> During the test the network runs through this box.</p>')) +
        '<div class="btn-row"><button type="button" class="btn" id="bp-test"' + (v.bridge_up && (v.parport || isCard) ? '' : ' disabled') + '>' +
        icon('play') + 'Test (' + esc(v.test_secs) + ' s)</button></div>';
    }
    body = intro + step;
  }
  root.innerHTML = card('green', 'shield', 'Hardware bypass', '<div class="card-body">' + body + '</div>', badge, 'bypass');
  async function go(path, opts, ask) {
    if (ask && !confirm(ask)) return;
    try { await api(path, opts); } catch (e) { alert(e.message); }
    bypassCard(root);
  }
  const on = function (id, f) { const b = document.getElementById(id); if (b) b.addEventListener('click', f); };
  on('bp-test', function () { go('/api/bypass/test', { method: 'POST' }, 'Put the network through this box for ' + v.test_secs + ' seconds?'); });
  on('bp-yes', function () { go('/api/bypass/answer', { method: 'POST', body: { worked: true } }); });
  on('bp-no', function () { go('/api/bypass/answer', { method: 'POST', body: { worked: false } }); });
  on('bp-on', function () { go('/api/bypass', { method: 'PUT', body: { enabled: true } }); });
  on('bp-look', async function () {
    const lb = document.getElementById('bp-look');
    lb.disabled = true; lb.innerHTML = icon('refresh') + 'Looking\u2026';
    try { bypassCard(root, await api('/api/bypass/detect', { method: 'POST', busy: 'Looking for a bypass card\u2026' })); }
    catch (e) { alert(e.message); bypassCard(root); }
  });
  on('bp-off', function () { go('/api/bypass', { method: 'PUT', body: { enabled: false } }, 'Turn off hardware bypass? The relays stay in bypass and the network no longer goes through the filter.'); });
  clearTimeout(root._bt);
  if (again) root._bt = setTimeout(function () { bypassCard(root); }, again);
}

// Hardware watchdog (opt-in): a timer on the mainboard restarts the box if it freezes.
async function watchdogCard(root) {
  let w;
  try { w = await api('/api/settings/watchdog'); } catch (e) { return; }
  if (!root || !document.body.contains(root)) return;
  const dev = (w.devices || [])[0];
  const found = dev ? '<span class="mono">' + esc(dev.identity || dev.name) + '</span>' : null;
  let badge, body;
  if (w.on && w.active) {
    badge = '<span class="badge b-ok">On</span>';
    body = '<p>If this box stops responding for ' + esc(w.secs) + ' seconds, the mainboard’s timer (' + found + ') restarts it.</p>';
  } else if (w.on) {
    badge = '<span class="badge b-warn">Not running yet</span>';
    body = '<p>Turned on, but the timer is not running' + (found ? ' (' + found + ')' : '') + '. Restart the box once; if this ' +
      'stays, send us the diagnostic report.</p>';
  } else {
    badge = '<span class="badge b-plain">Off</span>';
    body = '<p>If this box freezes, a timer on its mainboard can restart it by itself after about a minute. It only acts when ' +
      'the box itself stops responding, never because of something on the network.</p>' +
      '<p class="muted">During the restart a bypass card keeps the network running; without one, the network is down until the ' +
      'box is back (about 1 to 2 minutes). ' + (found ? 'Found: ' + found + '.' : 'Turning it on looks for one (it loads the ' +
      'usual chipset watchdog drivers); some boxes have none.') + '</p>';
  }
  body += '<div class="btn-row"><button type="button" class="btn' + (w.on ? ' ghost' : '') + '" id="wd-go">' +
    (w.on ? 'Turn off the watchdog' : icon('shield') + 'Turn on the watchdog') + '</button></div>';
  root.innerHTML = card('blue', 'refresh', 'Watchdog', '<div class="card-body">' + body + '</div>', badge, 'watchdog');
  document.getElementById('wd-go').addEventListener('click', async function () {
    if (w.on && !confirm('Turn off the watchdog? A frozen box then stays frozen until someone restarts it.')) return;
    this.disabled = true;
    try { await api('/api/settings/watchdog', { method: 'PUT', body: { on: !w.on } }); } catch (e) { alert(e.message); }
    watchdogCard(root);
  });
}

// The diagnostic report (wsa-report): everything about the box on one page, to copy into a support conversation.
function reportCard(root) {
  root.innerHTML = card('blue', 'clipboard', 'Diagnostic report', '<div class="card-body"><p>Everything about the box in ' +
    'one text: version, what hardware it is, network ports, bridge, services, filtering, memory and disk, and warnings ' +
    'from the last 24 hours. It only reads; MAC addresses, passwords and keys are blanked. Same as ' +
    '<span class="mono">sudo wsa-report</span> on the box.</p><div class="btn-row"><button type="button" class="btn" id="rp-make">' +
    icon('clipboard') + 'Make the report</button><label class="check"><input type="checkbox" id="rp-private"> Hide IP addresses</label>' +
    '<span class="grow"></span><button type="button" class="btn ghost" id="rp-copy" hidden>' + icon('copy') + 'Copy</button>' +
    '<button type="button" class="btn ghost" id="rp-save" hidden>' + icon('download') + 'Save as a file</button></div>' +
    '<p class="form-error" id="rp-err" hidden></p><pre class="rp-text mono" id="rp-text" hidden></pre></div>', null, 'report');
  const $ = function (id) { return document.getElementById(id); };
  $('rp-make').addEventListener('click', async function () {
    const b = this;
    b.disabled = true; $('rp-err').hidden = true;
    try {
      const r = await api('/api/status/report' + ($('rp-private').checked ? '?private=true' : ''));
      $('rp-text').textContent = r.text;
      $('rp-text').hidden = $('rp-copy').hidden = $('rp-save').hidden = false;
    } catch (e) { $('rp-err').textContent = e.message; $('rp-err').hidden = false; }
    b.disabled = false;
  });
  $('rp-copy').addEventListener('click', function () {
    const t = $('rp-text').textContent, b = this;
    (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).catch(function () {
      const range = document.createRange(); range.selectNodeContents($('rp-text'));
      const sel = getSelection(); sel.removeAllRanges(); sel.addRange(range); document.execCommand('copy');
    }).then(function () { b.innerHTML = icon('check') + 'Copied'; setTimeout(function () { b.innerHTML = icon('copy') + 'Copy'; }, 2000); });
  });
  $('rp-save').addEventListener('click', function () {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([$('rp-text').textContent], { type: 'text/plain' }));
    a.download = 'report-' + location.hostname + '-' + new Date().toISOString().slice(0, 16).replace(/[:T]/g, '') + '.txt';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  });
}

// ---- branding ----
async function brandingPage(main) {
  main.innerHTML = '<div class="page-head"><h1>Branding' + helpTip('branding') + '</h1></div><div id="bd-root"><p class="muted">Loading…</p></div>';
  let s;
  try { s = await api('/api/branding'); } catch (e) { return; }
  const root = document.getElementById('bd-root');
  if (!root) return;
  const D = s.defaults, V = s.settings;
  const $ = function (id) { return document.getElementById(id); };
  function field(key, label, opts) {
    opts = opts || {};
    const ph = esc(D[key] || '');
    const input = opts.area
      ? '<textarea id="bd-' + key + '" rows="' + (opts.rows || 4) + '" maxlength="' + opts.max + '" placeholder="' + ph + '">' + esc(V[key]) + '</textarea>'
      : '<input id="bd-' + key + '" maxlength="' + opts.max + '" value="' + esc(V[key]) + '" placeholder="' + ph + '">';
    return '<label>' + esc(label) + input + (opts.hint ? '<span class="hint">' + opts.hint + '</span>' : '') + '</label>';
  }
  const chips = '<div class="bd-chips"><span class="muted small">Insert:</span>' + s.placeholders.map(function (p) {
    return '<button type="button" class="chip" data-ph="' + esc(p) + '">{' + esc(p) + '}</button>'; }).join('') + '</div>';
  const logoBox = function () {
    return '<div class="bd-logo">' + (s.logo ? '<img src="/api/branding/logo?v=' + encodeURIComponent(s.v) + '" alt="Logo">'
      : '<span class="muted">No logo</span>') + '</div>';
  };
  root.innerHTML =
    '<div class="grid two">' +
    card('blue', 'tag', 'Organisation', '<div class="card-body form-grid">' +
      field('name', 'Name', { max: 80, hint: 'Shown with the logo in the top bar, on the sign-in page and on the block and warning pages.' }) +
      field('contact', 'How to reach IT', { max: 160, hint: 'Used on the block page when there is no request form, and as {contact}. For example: the IT office, room 12, extension 214.' }) +
      '<label>Logo<div class="bd-logo-row" id="bd-logo-wrap">' + logoBox() + '<div class="btn-col">' +
        '<label class="btn ghost file-btn">' + icon('upload') + 'Choose a picture<input type="file" id="bd-file" accept="image/png,image/jpeg,image/gif,image/webp"></label>' +
        '<button type="button" class="btn ghost" id="bd-logo-del"' + (s.logo ? '' : ' hidden') + '>' + icon('x') + 'Remove</button></div></div>' +
        '<span class="hint">PNG, JPEG, GIF or WebP, up to 256 KB. A wide logo about 400 pixels across with a transparent background looks best in both Dark and Light.</span></label>' +
      '<label>Block and warning pages<select id="bd-theme">' + [['', 'The box\'s default (Dark)'], ['dark', 'Dark'], ['light', 'Light'], ['auto', 'Follow the device (Auto)']].map(function (o) {
        return '<option value="' + o[0] + '"' + (V.theme === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>'; }).join('') + '</select></label>' +
      '<p class="form-error" id="bd-logo-err" hidden></p></div>') +
    card('teal', 'send', 'Emails', '<div class="card-body form-grid">' +
      '<p>Alerts, the summary report and test messages.</p>' +
      field('email_from_name', 'Sender name', { max: 80, hint: 'Shown as who the email is from, for example "Northfield IT". The address stays the one under Alerts.' }) +
      field('email_tag', 'Subject tag', { max: 40, hint: 'Subjects start with [tag box-name], for example [' + esc(V.email_tag || D.email_tag) + ' ' + esc(s.box) + '].' }) +
      field('email_footer', 'Footer', { area: true, rows: 3, max: 600, hint: 'Under every email. {box}, {organisation} and {contact} are filled in.' }) +
      '<div class="btn-row"><button type="button" class="btn ghost" id="bd-email-prev">' + icon('search') + 'Preview</button></div>' +
      '<pre class="sm-preview" id="bd-email-text" hidden></pre></div>') +
    '</div><div class="grid one">' +
    card('red', 'shieldx', 'Block and warning pages', '<div class="card-body bd-pages"><div class="form-grid">' +
      '<p>What people see when a site is blocked or set to Warn. Leave a box empty for the standard text. ' +
      'Plain text: a blank line starts a new paragraph.</p>' +
      '<h3 class="bd-h">Block page</h3>' + field('block_title', 'Title', { max: 120 }) +
      field('block_text', 'Message', { area: true, max: 1500, hint: 'Shown under the details (category, policy, device, time), before the access request form.' }) +
      '<h3 class="bd-h">Warning page (categories set to Warn)</h3>' + field('warn_title', 'Title', { max: 120 }) +
      field('warn_text', 'Message', { area: true, max: 1500, hint: 'Shown before the Continue button.' }) + chips +
      '</div><div class="bd-preview"><div class="seg text" id="bd-kind"><button type="button" data-k="block" class="on">Block page</button>' +
      '<button type="button" data-k="warn">Warning page</button></div>' +
      '<iframe id="bd-frame" title="Preview" sandbox referrerpolicy="no-referrer"></iframe>' +
      '<p class="hint">Preview with your changes, before saving (sample site and device).</p></div></div>') +
    '</div><div class="btn-row bd-save"><button type="button" class="btn" id="bd-save">' + icon('check') + 'Save</button>' +
    '<p class="form-error" id="bd-err" hidden></p><p class="form-ok" id="bd-ok" hidden></p></div>';

  const KEYS = Object.keys(V);
  function draft() {
    const d = {};
    KEYS.forEach(function (k) { const el = $('bd-' + k); if (el) d[k] = el.value; });
    return d;
  }
  let kind = 'block', last = null, timer2 = null;
  function b64(o) {
    const bytes = new TextEncoder().encode(JSON.stringify(o));
    let bin = ''; bytes.forEach(function (x) { bin += String.fromCharCode(x); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function preview() {
    const d = draft();
    const th = d.theme === 'light' || d.theme === 'dark' ? d.theme
      : d.theme === 'auto' ? (document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark') : 'dark';
    const url = '/api/branding/preview?kind=' + kind + '&theme=' + th + '&v=' + encodeURIComponent(s.v) + '&d=' + b64(d);
    if (url !== last) { last = url; $('bd-frame').src = url; }
  }
  preview();
  root.addEventListener('input', function () { clearTimeout(timer2); timer2 = setTimeout(preview, 300); });
  $('bd-theme').addEventListener('change', preview);
  $('bd-kind').addEventListener('click', function (ev) {
    const b = ev.target.closest('button'); if (!b) return;
    kind = b.dataset.k;
    this.querySelectorAll('button').forEach(function (x) { x.classList.toggle('on', x === b); });
    preview();
  });
  // placeholders go into the message box last used (block or warning)
  let lastText = $('bd-block_text');
  ['block_title', 'block_text', 'warn_title', 'warn_text'].forEach(function (k) {
    $('bd-' + k).addEventListener('focus', function () { lastText = this; });
  });
  root.querySelector('.bd-chips').addEventListener('mousedown', function (ev) { ev.preventDefault(); });
  root.querySelector('.bd-chips').addEventListener('click', function (ev) {
    const b = ev.target.closest('[data-ph]'); if (!b) return;
    const el = lastText, t = '{' + b.dataset.ph + '}';
    const a = el.selectionStart ?? el.value.length, z = el.selectionEnd ?? el.value.length;
    if (!el.value && el.placeholder) el.value = el.placeholder;  // start from the standard text
    el.setRangeText(t, Math.min(a, el.value.length), Math.min(z, el.value.length), 'end');
    el.focus(); preview();
  });
  function msg(ok, err) { $('bd-ok').textContent = ok || ''; $('bd-ok').hidden = !ok; $('bd-err').textContent = err || ''; $('bd-err').hidden = !err; }
  $('bd-save').addEventListener('click', async function () {
    try {
      s = await api('/api/branding', { method: 'PUT', body: draft() });
      msg('Saved. Block and warning pages use it right away.');
      loadBrand();
    } catch (e) { msg('', e.message); }
  });
  $('bd-email-prev').addEventListener('click', async function () {
    // (shows the saved settings: save first)
    try {
      const p = await api('/api/branding/email-preview');
      $('bd-email-text').textContent = 'From: ' + p.from + '\nSubject: ' + p.subject + '\n\n' + p.text;
      $('bd-email-text').hidden = false;
    } catch (e) { msg('', e.message); }
  });
  async function logoDone(r) { s.logo = r.logo; s.v = r.v; $('bd-logo-wrap').firstChild.outerHTML = logoBox(); $('bd-logo-del').hidden = !s.logo; last = null; preview(); loadBrand(); }
  $('bd-file').addEventListener('change', function () {
    const f = this.files[0], err = $('bd-logo-err');
    err.hidden = true;
    if (!f) return;
    if (f.size > 256 * 1024) { err.textContent = 'The logo can be at most 256 KB. Make it smaller (about 400 pixels wide is plenty).'; err.hidden = false; return; }
    const rd = new FileReader();
    rd.onload = async function () {
      try { await logoDone(await api('/api/branding/logo', { method: 'PUT', body: { data: String(rd.result).split(',')[1] || '' } })); }
      catch (e) { err.textContent = e.message; err.hidden = false; }
    };
    rd.readAsDataURL(f);
    this.value = '';
  });
  $('bd-logo-del').addEventListener('click', async function () {
    try { await logoDone(await api('/api/branding/logo', { method: 'DELETE' })); }
    catch (e) { $('bd-logo-err').textContent = e.message; $('bd-logo-err').hidden = false; }
  });
}

// HTTPS block and warning pages shown with the inspection CA on the box's own address (inspection.py blockpages)
function inspBlockpages(b) {
  if (!b) return '';
  return '<p class="st-cur"><b>HTTPS block pages</b> ' + (b.count
    ? '<span class="badge b-ok">Working</span> <span class="muted">last shown ' + esc(ago(b.last).toLowerCase()) + ', ' +
      esc(num(b.count)) + ' in the last day</span>'
    : '<span class="badge">None yet</span> <span class="muted">none shown in the last day</span>') + '</p>' +
    (b.count ? '' : '<p class="hint">Inspected devices see the block page (and the warning page with Continue) for a ' +
      'blocked HTTPS site, with no certificate error. None so far: nobody in an inspected group opened a blocked site, ' +
      'or their DNS does not come from this box.</p>');
}

// Devices and programs that turn down the inspection certificate (certreject.py): only real rejections, with the
// evidence; a site several devices reject is suggested for Don't inspect (an administrator confirms, with a reason)
// the agents' check of the inspection CA on each PC (agentident.py), by policy group: inspected groups first
async function agentCaCard(slot) {
  if (!slot) return;
  let r;
  try { r = await api('/api/agent/ca'); } catch (e) { return; }
  if (!r.checked) return;
  const CAB = { no: ['b-bad', 'Not installed'], incomplete: ['b-warn', 'Chain incomplete'], old: ['b-plain', 'Not checked since the CA changed'] };
  const rows = r.groups.map(function (g) {
    const bad = g.no + g.incomplete;
    return '<tr><td>' + (g.group ? esc(g.group) : '<span class="muted">(not known yet)</span>') + (g.inspected ? ' <span class="badge b-info">Inspected</span>' : '') +
      '</td><td class="num">' + esc(num(g.yes)) + '</td><td class="num">' + (g.no ? '<span class="badge b-bad">' + esc(num(g.no)) + '</span>' : '0') +
      '</td><td class="num">' + (g.incomplete ? '<span class="badge b-warn">' + esc(num(g.incomplete)) + '</span>' : '0') + '</td><td class="num">' + esc(num(g.old)) + '</td></tr>' +
      (g.pcs.length && (bad || g.inspected) ? '<tr class="ca-pcs"><td colspan="5">' + g.pcs.map(function (p) {
        const b = CAB[p.result] || ['b-plain', p.result];
        return '<div><a href="#/device?ip=' + encodeURIComponent(p.ip) + '">' + esc(p.computer || p.ip) + '</a> <span class="badge ' + b[0] + '">' + esc(b[1]) +
          '</span>' + (p.why ? ' <span class="muted small">' + esc(p.why) + '</span>' : '') + '</div>';
      }).join('') + '</td></tr>' : '');
  }).join('');
  slot.innerHTML = card('green', 'shield', 'Inspection CA on PCs (agent)', '<div class="card-body">' +
    '<p class="hint">Each PC with the agent checks whether it trusts this CA (its trusted roots, Group Policy copies included; no revocation ' +
    'check): when it starts, once a day and when the CA changes. PCs without it see certificate warnings when their group is inspected. ' +
    '<a href="#/devices?ca=missing">Devices without it</a></p><div class="table-wrap"><table class="rej-table ca-table"><thead><tr><th>Policy group</th>' +
    '<th class="num">Installed</th><th class="num">Not installed</th><th class="num">Chain incomplete</th><th class="num">Not checked yet</th></tr></thead><tbody>' +
    rows + '</tbody></table></div></div>', null, 'agent_ca');
}

async function rejectionsCard(slot, admin, after) {
  if (!slot) return;
  let r;
  try { r = await api('/api/inspection/rejections'); } catch (e) { return; }
  const sites = r.sites.length ? '<table class="rej-table"><thead><tr><th>Site</th><th>Devices</th><th>Times</th><th></th></tr></thead><tbody>' +
    r.sites.slice(0, 15).map(function (x) {
      return '<tr><td class="mono">' + esc(x.site) + (x.sure ? '' : ' <span class="badge b-plain" title="Hung up after our certificate, without saying why">Likely</span>') +
        '</td><td>' + esc(num(x.devices.length)) + '</td><td>' + esc(num(x.count)) + '</td><td>' +
        (x.suggest ? '<span class="badge b-warn">Suggested: don\u2019t inspect</span>' + (admin ? ' <button type="button" class="btn ghost small-btn" data-noinsp="' +
          esc(x.site) + '">Don\u2019t inspect…</button>' : '') : '') + '</td></tr>';
    }).join('') + '</tbody></table>' : '<p class="muted">None in the last day.</p>';
  const devs = r.devices.length ? '<ul class="rej-devs">' + r.devices.slice(0, 15).map(function (d) {
    return '<li><a href="#/device?ip=' + encodeURIComponent(d.ip) + '">' + esc(d.name || d.ip) + '</a> <span class="muted">' + esc(num(d.count)) +
      (d.count === 1 ? ' time' : ' times') + ' · ' + esc(d.sites.join(', ')) + '</span>' +
      (d.many ? ' <span class="badge b-warn" title="It turns down our certificate on many sites">May not have the CA</span>' : '') + '</li>';
  }).join('') + '</ul>' : '';
  slot.innerHTML = card('red', 'lock', 'Rejected certificate (last day)', '<div class="card-body">' +
    '<p class="hint">Devices and programs that got the inspection certificate and turned it down (a program with its own trust store, ' +
    'or a PC without the CA). Counted only when the device says it does not trust it, or hangs up right after it ' + esc(num(r.likely_min)) +
    ' times or more. A site ' + esc(num(r.suggest_at)) + ' or more devices reject is suggested for Don\u2019t inspect.</p>' + sites + devs +
    '<p class="form-error" id="rej-err"></p></div>', null, 'cert_rejected');
  slot.querySelectorAll('[data-noinsp]').forEach(function (b) {
    b.addEventListener('click', async function () {
      const why = prompt('Don\u2019t inspect ' + b.dataset.noinsp + ' (and everything under it)?\n\nWhy? (goes to the Admin log)', '');
      if (why === null) return;
      try { await api('/api/inspection/rejections/exempt', { method: 'POST', body: { site: b.dataset.noinsp, reason: why } }); after(); }
      catch (e) { document.getElementById('rej-err').textContent = e.message; }
    });
  });
}

// ---- intrusion detection (Suricata) ----
const SEV = { 1: ['High', 'b-bad'], 2: ['Medium', 'b-warn'], 3: ['Low', 'b-plain'] };
function timeShort(t) {
  const d = new Date(t * 1000);
  return (Date.now() - d < 86400000 ? '' : d.toLocaleDateString(...LOC({ month: 'short', day: 'numeric' })) + ' ') +
    d.toLocaleTimeString(...LOC({ hour: 'numeric', minute: '2-digit' }));
}
// silence an intrusion rule (a known false positive): on this device or everywhere, or (reputation-list rules, names
// ending in "group N") every group of that rule on this device. Replaces the button with the choices.
function idsFamily(sig) {
  const m = /^(ET \S.{2,250}?\S)\s+group\s+\d+$/.exec(String(sig || '').trim());
  return m ? m[1] : null;
}
// IP-reputation lists only (ids.py REPUTATION): every group of all of them can be silenced on one device at once
const IDS_REPUTATION = ['ET CINS Active Threat Intelligence Poor Reputation IP', 'ET DROP Dshield Block Listed Source',
  'ET DROP Spamhaus DROP Listed Traffic Inbound', 'ET COMPROMISED Known Compromised or Hostile Host Traffic', 'ET 3CORESec Poor Reputation IP'];
function idsReputation(sig) {
  const f = idsFamily(sig);
  return !!f && IDS_REPUTATION.some(function (r) { return f === r || f.indexOf(r + ' ') === 0; });
}
const SEV_WORD = { 1: 'High', 2: 'Medium', 3: 'Low', 4: 'Info' };
let FIREWALLS = null;   // this box's gateways: one address standing for many machines
function silenceChooser(btn, sid, device, sig, done, t, sev) {
  const fam = device ? idsFamily(sig) : null;
  const rep = device && idsReputation(sig);
  const box = document.createElement('span');
  box.className = 'silence-pick';
  box.innerHTML = '<span class="muted small">Silence:</span>' + (device ? '<button type="button" class="btn ghost small-btn" data-w="dev">' +
    'This device</button>' : '') + '<button type="button" class="btn ghost small-btn" data-w="all">Everywhere</button>' +
    (fam ? '<button type="button" class="btn ghost small-btn" data-w="fam" title="Every ' + esc(fam) + ' rule (all group numbers) ' +
      'on this device">All groups on this device</button>' : '') +
    (rep ? '<button type="button" class="btn ghost small-btn" data-w="rep" title="Every IP-reputation rule (CINS, DShield, Spamhaus DROP, ' +
      'Known Compromised, 3CORESec), all groups, on this device. Still alerts when a hit is more severe than ' + (SEV_WORD[sev] || 'Medium') +
      ', this device opened the connection, or the listed address really connected.">All IP-reputation rules on this device</button>' : '') +
    '<button type="button" class="link-btn small" data-w="no">Cancel</button><span class="silence-warn" hidden></span>';
  btn.parentNode.style.position = 'relative';
  btn.after(box);
  btn.disabled = true;
  const warn = box.querySelector('.silence-warn');
  (FIREWALLS ? Promise.resolve(FIREWALLS) : api('/api/ids/silence').then(function (r) { FIREWALLS = r.firewall || []; return FIREWALLS; }, function () { return []; }))
    .then(function (fw) {
      if (device && fw.indexOf(device) >= 0) {
        warn.hidden = false;
        warn.textContent = device + ' is the firewall: it stands for every machine behind it, so silencing it here silences them all.';
      }
    });
  box.querySelectorAll('button').forEach(function (b) {
    b.addEventListener('click', async function (ev) {
      ev.stopPropagation();
      if (b.dataset.w === 'no') { box.remove(); btn.disabled = false; return; }
      try {
        await api('/api/ids/silence', { method: 'POST', body: { sid: Number(sid), device: b.dataset.w === 'all' ? null : device,
          sig: sig || '', family: b.dataset.w === 'fam', reputation: b.dataset.w === 'rep', sev: sev ? Number(sev) : null,
          t: t ? Number(t) : null } });
      } catch (e) { alert(e.message); return; }
      done();
    });
  });
}
// How much of the traffic intrusion detection saw in the last hour (the kernel drops what it cannot keep up with).
function idsKeeping(c) {
  if (!c) return '<span class="muted">No figures yet (they come once a minute)</span>';
  const span = c.minutes >= 55 ? 'last hour' : 'last ' + c.minutes + ' min';
  if (!c.drops) return '<span class="badge b-ok">Yes</span> <span class="muted small">' + esc(num(c.packets)) + ' packets, none missed (' + span + ')</span>';
  return '<span class="badge ' + (c.pct >= 5 ? 'b-bad' : c.pct >= 1 ? 'b-warn' : 'b-ok') + '">Missed ' + esc(c.pct) + '%</span> ' +
    '<span class="muted small">' + esc(num(c.drops)) + ' of ' + esc(num(c.packets + c.drops)) + ' packets (' + span + ')</span>';
}

// connection records read against connections Suricata ended: what the "really connected" check (silence all
// IP-reputation rules on a device) may have missed
function idsChecks(f) {
  if (!f) return '<span class="muted">No figures yet (they come once a minute)</span>';
  const span = f.minutes >= 55 ? 'last hour' : 'last ' + f.minutes + ' min';
  if (!f.missed) return '<span class="badge b-ok">All read</span> <span class="muted small">' + esc(num(f.ended)) + ' connections (' + span + ')</span>';
  return '<span class="badge ' + (f.pct >= 5 ? 'b-bad' : f.pct >= 1 ? 'b-warn' : 'b-ok') + '">Missed ' + esc(f.pct) + '%</span> ' +
    '<span class="muted small">' + esc(num(f.missed)) + ' of ' + esc(num(f.ended)) + ' connections (' + span + ')</span>';
}

async function idsPage(main) {
  const f = { hours: 24, sev: 0, quiet: false, device: '', scanner: true, page: 0, key: '' };
  // how many alerts a page shows (remembered in this browser)
  f.per = (function () { try { return Number(localStorage.getItem('ids-per')) || 25; } catch (e) { return 25; } })();
  if ([25, 50, 100].indexOf(f.per) < 0) f.per = 25;
  async function draw() {
    let s, r, q;
    try {
      s = await api('/api/ids');
      q = '?hours=' + f.hours + (f.sev ? '&sev=' + f.sev : '') + (f.quiet ? '' : '&quiet=false') +
        (f.device ? '&device=' + encodeURIComponent(f.device) : '') + (f.scanner ? '' : '&scanner=false');
      r = await api('/api/ids/alerts' + q);
    } catch (e) { return; }
    if (q !== f.key) { f.key = q; f.page = 0; }  // other filters: back to the first page
    const root = document.getElementById('ids-root');
    if (!root) return;
    const on = s.enabled;
    const state = !on ? '<span class="badge b-plain">Off</span>' : s.updating && !s.rules.count
      ? '<span class="badge b-info">Downloading rules…</span>' : s.state === 'active' ? '<span class="badge b-ok">Watching</span>'
      : '<span class="badge b-bad">' + esc(s.state === 'activating' ? 'Starting' : 'Not running') + '</span>';
    const nm = function (ip, a) {
      if (a && a.vpn_user !== undefined) {  // a VPN tunnel address: the person who had it when the alert fired
        return '<a href="#/device?ip=' + encodeURIComponent(ip) + '">' + esc(a.vpn_user ? 'VPN: ' + a.vpn_user : 'VPN user') + '</a> <span class="muted small mono">' +
          esc(ip) + '</span>';
      }
      const n = r.names[ip] || {};
      return '<a href="#/device?ip=' + encodeURIComponent(ip) + '">' + esc(n.name || ip) + '</a>' +
        (n.name ? ' <span class="muted small mono">' + esc(ip) + '</span>' : '') +
        (n.user ? '<div class="sub">' + icon('user') + esc(n.user) + '</div>' : '');
    };
    const settings = card('blue', 'sliders', 'Settings', '<div class="card-body form-grid"><dl class="kv"><dt>State</dt><dd>' +
      state + '</dd><dt>Watching</dt><dd>' + esc(s.interface ? 'LAN port ' + s.interface : 'No bridge yet') + '</dd><dt>Rules</dt><dd>' +
      (s.rules.count ? esc(num(s.rules.count)) + ' · updated ' + esc(ago(s.rules.updated).toLowerCase()) : 'Not downloaded') +
      (s.update_failed ? ' <span class="badge b-bad">Last update failed</span>' : '') + '</dd>' + (on ? '<dt>Keeping up</dt><dd>' +
      idsKeeping(s.capture) + '</dd><dt>Connection checks</dt><dd>' + idsChecks(s.flows) + '</dd>' : '') + '</dl>' +
      (on && s.capture && s.capture.pct >= 1 ? '<p class="hint">Packets it ' +
      'could not keep up with go through unchecked (traffic itself is never slowed). Fewer rules, less traffic on this ' +
      'port or a faster box help; Status shows the box\u2019s load.</p>' : '') +
      (on && s.flows && s.flows.pct >= 1 ? '<p class="hint">Connection checks tell whether an address on an IP-reputation ' +
      'list really got through to a device whose IP-reputation rules are silenced. Missed connections were not checked, ' +
      'so such a hit stays silent. The box was too busy to read them all; detection itself carried on.</p>' : '') +
      '<label>Your own networks (HOME_NET)<textarea id="ids-home" rows="3" class="mono" spellcheck="false">' +
      esc(s.home.join('\n')) + '</textarea></label><p class="hint">Addresses of your devices, one per line. Rules use ' +
      'it to tell inside from outside.</p><div class="btn-row"><button type="button" class="btn ghost" id="ids-save">' +
      icon('check') + 'Save</button>' + (on ? '<button type="button" class="btn ghost" id="ids-update"' + (s.updating ? ' disabled' : '') +
      '>' + icon('refresh') + (s.updating ? 'Updating…' : 'Update rules now') + '</button>' : '') + '</div></div>', null, 'ids');
    let body;
    if (!on) {
      body = '<div class="grid two">' + card('purple', 'bug', 'Intrusion detection', '<div class="card-body"><p>Watches a copy ' +
        'of the traffic on the LAN port with Suricata and the free Emerging Threats Open rules, and reports attacks, ' +
        'infected devices calling home, exploits and scans. It only watches: it is not in the traffic path, so it never ' +
        'slows down or stops traffic, and filtering keeps working if it stops.</p><p class="muted">Uses about 600 MB of ' +
        'memory' + (s.memory ? ' (this box has ' + esc(bytes(s.memory)) + ')' : '') + ' and some processor time. The rules ' +
        'download once a day from Emerging Threats.</p><div class="btn-row"><button type="button" class="btn" id="ids-on"' +
        (s.interface ? '' : ' disabled') + '>' + icon('shield') + 'Turn on intrusion detection</button></div>' +
        (s.interface ? '' : '<p class="hint">Set up the bridge first (Status page).</p>') + '</div>') + settings + '</div>';
    } else {
      const bs = r.by_sev;
      const sl = (s.silenced || []);
      const SIL_SHOWN = 5;  // the rest behind "Show all" (a long list buries the cards under it)
      const silencedCard = card('amber', 'belloff', 'Silenced rules', '<div class="card-body">' + (sl.length ? '<ul class="silenced-list">' +
        (f.allSilenced ? sl : sl.slice(0, SIL_SHOWN)).map(function (x) {
          return '<li><div><b>' + esc(x.reputation ? 'IP-reputation rules (CINS, DShield, Spamhaus DROP, Known Compromised, 3CORESec)' :
              x.family || x.sig || 'Rule ' + x.sid) + '</b><div class="sub">' +
            (x.reputation ? '<span class="badge b-plain">All groups</span> Still alerts if more severe than ' + esc(SEV_WORD[x.sev] || 'Medium') +
              ', the device opens the connection, or the address really connects · ' :
              x.family ? '<span class="badge b-plain">All groups</span> ' : 'Rule ' + esc(x.sid) + ' · ') +
            (x.device ? 'on ' + esc(/^vpn:/.test(x.device) ? 'VPN: ' + x.device.slice(4) : (r.names[x.device] || {}).name || x.device) : 'everywhere') +
            ' · by ' + esc(x.user) + ', ' +
            esc(ago(x.t).toLowerCase()) + '</div></div>' + (ME.role === 'admin' ? '<button type="button" class="btn ghost small-btn" data-unsilence="' +
            esc(x.family || x.reputation ? '' : x.sid) + '" data-ufam="' + esc(x.family || '') + '" data-urep="' + (x.reputation ? '1' : '') +
            '" data-udev="' + esc(x.device || '') + '">' + icon('undo') + 'Undo</button>' : '') + '</li>';
        }).join('') + '</ul>' + (sl.length > SIL_SHOWN ? '<button type="button" class="link-btn small" id="ids-sil-all">' +
          (f.allSilenced ? 'Show fewer' : 'Show all ' + esc(num(sl.length))) + '</button>' : '') : '<p class="muted">None. Known false positives (a phone system tripping a router rule) can be ' +
        'silenced from an alert: still listed here, never raised as an alert.</p>') + '</div>',
        sl.length ? '<span class="muted small">' + esc(num(sl.length)) + '</span>' : null, 'ids_silence');
      const pages = Math.max(1, Math.ceil(r.alerts.length / f.per));
      if (f.page >= pages) f.page = pages - 1;
      const first = f.page * f.per;
      const rows = r.alerts.slice(first, first + f.per).map(function (a) {
        const sv = SEV[a.sev] || SEV[3];
        return '<tr' + (a.quiet ? ' class="dim"' : '') + '><td class="nowrap">' + esc(timeShort(a.t)) + '<div><span class="badge ' +
          sv[1] + '">' + sv[0] + '</span></div></td><td><b>' + esc(a.sig) + '</b><div class="sub">' + esc(a.cat) + ' · rule ' + esc(a.sid) +
          (a.scanner ? ' · <span class="badge b-info" title="A trusted scanner\u2019s scan of an inside address: not raised as an alert">Trusted scanner</span>' : '') +
          (a.silenced ? ' · <span class="badge b-plain" title="Not raised as an alert (Silenced rules)">Silenced</span>' :
            a.escalated ? ' · <span class="badge b-warn" title="IP-reputation rules are silenced on this device, but this hit still alerts">Alerted: ' +
              esc(a.escalated) + '</span>' : a.scanner ? '' : ME.role === 'admin' && !a.quiet ?
            ' · <button type="button" class="link-btn small" data-silence="' + esc(a.sid) + '" data-sdev="' + esc(a.device || '') +
            '" data-ssig="' + esc(a.sig) + '" data-st="' + esc(a.t) + '" data-ssev="' + esc(a.sev) + '">Silence…</button>' : '') + '</div></td><td>' + (a.device ? nm(a.device, a) : '<span class="muted">-</span>') +
          (a.via ? '<div class="sub' + (a.match === 'name' || a.match === 'direct' || a.match === 'dnslog' ? '' : ' via-unsure') + '">' + esc(viaText(Object.assign({ via_name: (r.names[a.via] || {}).name }, a))) +
            (a.also && a.also.length && a.match !== 'dnslog' ? ' · also ' + esc(a.also.map(function (ip) { return (r.names[ip] || {}).name || ip; }).join(', ')) : '') + '</div>' +
            (dnslogList(a) ? '<details class="others"><summary class="sub">Who asked</summary>' + dnslogList(a) + '</details>' : '') : '') +
          '</td><td class="mono small">' + (a.qname ? esc(a.qname) + '<div class="sub">' : '') +
          esc((a.other || '') + ((a.via || a.device) === a.src ? ':' + (a.dport || '') : ':' + (a.sport || ''))) + (a.qname ? '</div>' : '') + '<div class="sub">' +
          esc([a.proto, a.app].filter(Boolean).join(' · ')) + '</div></td></tr>';
      }).join('');
      const chips = '<div class="seg text" id="ids-hours">' + [[24, '24 hours'], [168, '7 days']].map(function (x) {
        return '<button type="button" data-h="' + x[0] + '" class="' + (f.hours === x[0] ? 'on' : '') + '">' + x[1] + '</button>';
      }).join('') + '</div><select id="ids-sev"><option value="0">All severities</option>' + [1, 2, 3].map(function (v) {
        return '<option value="' + v + '"' + (f.sev === v ? ' selected' : '') + '>' + SEV[v][0] + '</option>';
      }).join('') + '</select><label class="check-row"><input type="checkbox" id="ids-quiet"' + (f.quiet ? ' checked' : '') +
        '> Include ordinary activity (ET INFO, ET POLICY)</label>' + ((r.scanners || []).length ? '<label class="check-row">' +
        '<input type="checkbox" id="ids-scanner"' + (f.scanner ? ' checked' : '') + '> Show trusted scanner alerts</label>' : '') + (f.device ? '<button type="button" class="chip" id="ids-dev">' +
        esc((r.names[f.device] || {}).name || f.device) + icon('x') + '</button>' : '');
      const table = r.alerts.length ? '<div class="table-wrap"><table class="ids-table"><thead><tr><th>Time</th><th>Rule</th>' +
        '<th>Device</th><th>Other side</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
        '<div class="ids-foot"><span class="muted small">' + esc(num(first + 1)) + '\u2013' +
        esc(num(Math.min(first + f.per, r.alerts.length))) + ' of ' + esc(num(r.alerts.length)) +
        (r.total > r.alerts.length ? ' (the newest of ' + esc(num(r.total)) + ')' : '') + '</span><span id="ids-pager"></span>' +
        '<label class="ids-per muted small">Show <select id="ids-per">' + [25, 50, 100].map(function (n) {
          return '<option value="' + n + '"' + (f.per === n ? ' selected' : '') + '>' + n + '</option>';
        }).join('') + '</select></label></div>'
        : '<p class="empty">' + (s.state === 'active' ? 'No alerts in this time.' : 'No alerts yet.') + '</p>';
      const tops = '<div class="card-body"><h3 class="sub-head">Rules seen most</h3><ol class="top-list">' +
        (r.top_rules.map(function (x) {
          return '<li><span class="badge ' + (SEV[x.sev] || SEV[3])[1] + '">' + esc(num(x.count)) + '</span> ' + esc(x.sig) +
            (x.addresses > 1 ? ' <span class="muted small">' + esc(num(x.addresses)) + ' addresses</span>' : '') + '</li>';
        }).join('') || '<li class="muted">None</li>') + '</ol><h3 class="sub-head">Devices</h3><ol class="top-list">' +
        (r.top_devices.map(function (x) {
          return '<li><button type="button" class="link-btn" data-dev="' + esc(x.ip) + '">' +
            esc((r.names[x.ip] || {}).name || x.ip) + '</button> <span class="muted">' + esc(num(x.count)) + '</span></li>';
        }).join('') || '<li class="muted">None</li>') + '</ol></div>';
      body = '<div class="grid stats">' + statCard('red', 'bug', num(bs['1'] || 0), 'High severity') +
        statCard('amber', 'alert', num(bs['2'] || 0), 'Medium') + statCard('blue', 'info', num(bs['3'] || 0), 'Low') +
        '</div><div id="scan-slot"></div><div class="filters ids-filters">' + chips + '</div>' + (r.scanners || []).map(function (x) {
          return '<p class="notice scan-note">' + icon('search') + '<span><b>Trusted scanner:</b> <a href="#/device?ip=' +
            encodeURIComponent(x.ips[0]) + '">' + esc(x.name || x.ips[0]) + '</a> · ' + esc(x.always ? 'always on' : 'on ' + x.window_text) +
            (x.always ? '' : ' (' + (x.active ? 'on now' : 'off now') + ')') + ' · ' + esc(num(x.quieted)) + ' alert' + (x.quieted === 1 ? '' : 's') +
            ' quieted in ' + esc(f.hours === 24 ? '24 h' : '7 days') + helpTip('trusted_scanner') + '</span></p>';
        }).join('') + '<div class="grid ids-grid">' +
        card('red', 'bug', 'Alerts', '<div class="card-body flush">' + table + '</div>',
          '<span class="muted small">' + esc(num(r.total)) + '</span>') +
        '<div class="stack">' + card('purple', 'chart', 'Summary', tops) + silencedCard + settings +
        '<div class="btn-row"><button type="button" class="btn ghost" id="ids-off">Turn off intrusion detection</button></div></div></div>';
    }
    // virus scanning sits under the counts, above the long alert list (its own element, kept across redraws)
    const scanEl = document.getElementById('scan-root');
    if (scanEl && root.contains(scanEl)) scanEl.remove();
    root.innerHTML = body;
    const slot = document.getElementById('scan-slot');
    if (scanEl) { if (slot) slot.replaceWith(scanEl); else root.after(scanEl); }
    const pg = document.getElementById('ids-pager');
    if (pg && r.alerts.length > f.per) {
      pg.appendChild(pager(f.page, (f.page + 1) * f.per < r.alerts.length, function (n) {
        f.page = n; draw();
        const t = document.querySelector('.ids-grid');
        if (t) t.scrollIntoView({ block: 'start' });
      }, Math.ceil(r.alerts.length / f.per)));
    }
    wire(s);
  }
  function homes() { return document.getElementById('ids-home').value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean); }
  async function put(enabled) {
    try { await api('/api/ids', { method: 'PUT', body: { enabled: enabled, home: homes() } }); } catch (e) { alert(e.message); }
    draw();
  }
  function wire(s) {
    const on = function (id, ev, fn) { const el = document.getElementById(id); if (el) el.addEventListener(ev, fn); };
    on('ids-on', 'click', function () { put(true); });
    on('ids-off', 'click', function () { if (confirm('Turn off intrusion detection?')) put(false); });
    on('ids-save', 'click', function () { put(s.enabled); });
    on('ids-update', 'click', async function () { try { await api('/api/ids/update', { method: 'POST' }); } catch (e) { alert(e.message); } draw(); });
    on('ids-sev', 'change', function (ev) { f.sev = Number(ev.target.value); draw(); });
    on('ids-quiet', 'change', function (ev) { f.quiet = ev.target.checked; draw(); });
    on('ids-scanner', 'change', function (ev) { f.scanner = ev.target.checked; draw(); });
    on('ids-dev', 'click', function () { f.device = ''; draw(); });
    on('ids-sil-all', 'click', function () { f.allSilenced = !f.allSilenced; draw(); });
    on('ids-per', 'change', function (ev) {
      f.per = Number(ev.target.value); f.page = 0;
      try { localStorage.setItem('ids-per', String(f.per)); } catch (e) { /* not kept */ }
      draw();
    });
    document.querySelectorAll('[data-silence]').forEach(function (b) {
      b.addEventListener('click', function () { silenceChooser(b, b.dataset.silence, b.dataset.sdev, b.dataset.ssig, draw, b.dataset.st, b.dataset.ssev); });
    });
    document.querySelectorAll('[data-unsilence]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try {
          await api('/api/ids/silence?' + (b.dataset.urep ? 'reputation=1' : b.dataset.ufam ? 'family=' + encodeURIComponent(b.dataset.ufam) :
            'sid=' + encodeURIComponent(b.dataset.unsilence)) +
            (b.dataset.udev ? '&device=' + encodeURIComponent(b.dataset.udev) : ''),
            { method: 'DELETE' });
        } catch (e) { alert(e.message); }
        draw();
      });
    });
    document.querySelectorAll('#ids-hours [data-h]').forEach(function (b) {
      b.addEventListener('click', function () { f.hours = Number(b.dataset.h); draw(); });
    });
    document.querySelectorAll('[data-dev]').forEach(function (b) {
      b.addEventListener('click', function () { f.device = b.dataset.dev; draw(); });
    });
  }
  // virus scanning (ClamAV): its own card under intrusion detection
  async function drawScan() {
    let v;
    try { v = await api('/api/scan'); } catch (e) { return; }
    const root = document.getElementById('scan-root');
    if (!root) return;
    const db = v.version && v.version.database ? 'Version ' + esc(v.version.database) +
      (v.version.database_date ? ' · ' + esc(ago(v.version.database_date).toLowerCase()) : '') : '';
    const downloading = v.updater === 'active' && v.missing && v.missing.length;
    const state = !v.enabled ? '<span class="badge b-plain">Off</span>' : v.running ? '<span class="badge b-ok">Scanning</span>'
      : downloading ? '<span class="badge b-info">Downloading the virus database…</span>'
      : v.missing && !v.missing.length ? '<span class="badge b-info">Starting (loading the database takes a minute or two)…</span>'
      : '<span class="badge b-bad">Not running (files pass unscanned)</span>';
    // turned on, not answering: what is missing, and what freshclam last said
    const why = v.enabled && !v.running && v.missing ? '<div class="scan-why"><p>' + (v.missing.length
      ? 'Waiting for the virus database: ' + esc(v.missing.join(' and ')) + ' not downloaded yet. ' +
        (v.updater === 'active' ? 'The updater (freshclam) is running; the first download can take several minutes.'
          : '<b>The updater (freshclam) is not running</b>, so it will not arrive by itself. Try again; if it stops again, its ' +
            'last lines below say why (often the firewall blocking database.clamav.net).')
      : 'The database is in; the scanner (clamd) ' + (v.state === 'active' || v.state === 'activating' ? 'is loading it.' :
        'is not running (' + esc(v.state) + '). Try again.')) + '</p>' +
      (v.log && v.log.length ? '<div class="field-label">freshclam, last lines</div><pre class="scan-log">' + esc(v.log.join('\n')) + '</pre>' : '') +
      '</div>' : '';
    const low = v.memory_mb && v.memory_mb < v.need_mb;
    const about = '<p>Scans files people download with ClamAV, the free open-source virus scanner, and blocks the ones ' +
      'with a virus (in audit mode they are only reported). It sees plain HTTP through the proxy and HTTPS in groups with ' +
      'HTTPS inspection.</p><p class="muted">Files up to ' + esc(v.max_mb) + ' MB are held and scanned before they are ' +
      'delivered; bigger files, and files from trusted download sites (Policy, Downloads), pass straight through. If the ' +
      'scanner stops, files pass unscanned and the wall screen says so.</p>';
    const kv = '<dl class="kv"><dt>State</dt><dd>' + state + '</dd>' + (v.enabled ? '<dt>Virus database</dt><dd>' +
      (db || '<span class="muted">Not loaded yet</span>') + '</dd><dt>Engine</dt><dd>' + esc(v.version ? 'ClamAV ' + v.version.engine : '-') +
      '</dd>' : '') + '<dt>Memory</dt><dd>About ' + esc(v.need_mb / 1024) + ' GB' + (v.memory_mb ? ' (this box has ' +
      esc((v.memory_mb / 1024).toFixed(1)) + ' GB)' : '') + (low ? ' <span class="badge b-warn">Low</span>' : '') + '</dd></dl>';
    const btn = v.enabled ? (v.running ? '' : '<button type="button" class="btn" id="scan-retry">' + icon('refresh') + 'Try again</button>') +
      '<button type="button" class="btn ghost" id="scan-off">Turn off virus scanning</button>'
      : '<button type="button" class="btn" id="scan-on">' + icon('shield') + 'Turn on virus scanning</button>';
    const found = v.recent.length ? '<div class="table-wrap"><table><thead><tr><th>Time</th><th>Device</th><th>File</th>' +
      '<th>Virus</th></tr></thead><tbody>' + v.recent.map(function (x) {
        return '<tr><td class="nowrap">' + esc(timeShort(x.t)) + '</td><td><a href="#/device?ip=' + encodeURIComponent(x.client) + '">' +
          esc(x.name || x.client) + '</a></td><td><b>' + esc(x.file || '-') + '</b><div class="sub">' + esc(x.site) + '</div></td><td class="mono small">' +
          esc(x.virus) + '<div class="sub">' + actionBadge(x.action) + '</div></td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="empty">' + (v.enabled ? 'No viruses found in the last 7 days.' : 'Off.') + '</p>';
    root.innerHTML = '<div class="grid two">' + card('green', 'shield', 'Virus scanning', '<div class="card-body">' + about + kv + why +
      '<div class="btn-row">' + btn + '</div></div>', null, 'scan') +
      card('red', 'bug', 'Viruses found', '<div class="card-body flush">' + found + '</div>',
        '<span class="muted small">Last 7 days</span>') + '</div>';
    async function put(on, force) {
      try { await api('/api/scan', { method: 'PUT', body: { enabled: on, force: !!force } }); } catch (e) {
        if (e.status === 409 && confirm(e.message)) return put(on, true);
        if (e.status !== 409) alert(e.message);
      }
      drawScan();
    }
    const b1 = document.getElementById('scan-on'), b2 = document.getElementById('scan-off');
    if (b1) b1.addEventListener('click', function () { put(true); });
    const b3 = document.getElementById('scan-retry');
    if (b3) b3.addEventListener('click', async function () {
      b3.disabled = true;
      try { await api('/api/scan/retry', { method: 'POST' }); } catch (e) { alert(e.message); }
      drawScan();
    });
    if (b2) b2.addEventListener('click', function () { if (confirm('Turn off virus scanning?')) put(false); });
  }
  let ibDays = 30, ibKnown = false;
  async function drawInbound() {
    let d;
    try { d = await api('/api/inbound?days=' + ibDays); } catch (e) { return; }
    const el = document.getElementById('ib-root');
    if (!el) return;
    const admin = ME.role === 'admin';
    const shown = d.open.filter(function (r) { return ibKnown || !r.known; });
    const hidden = d.open.length - shown.length;
    const risky = d.open.filter(function (r) { return r.risky && !r.known; }).length;
    const row = function (r) {
      return '<tr class="' + (r.known ? 'dim' : '') + '"><td><a href="#/device?ip=' + encodeURIComponent(r.ip) + '" data-device="' +
        esc(r.ip) + '">' + esc(r.name || r.ip) + '</a>' + (r.name ? ' <span class="muted small mono">' + esc(r.ip) + '</span>' : '') +
        (r.user ? '<div class="sub">' + icon('user') + esc(r.user) + '</div>' : '') + '</td>' +
        '<td><span class="mono">' + esc(r.proto.toUpperCase() + ' ' + r.port) + '</span>' +
        '<div class="sub">' + esc(r.service || 'Unknown service') + '</div></td>' +
        '<td>' + (r.known ? '<span class="badge b-plain" title="' + esc('Marked by ' + r.known.user + (r.known.note ? ': ' + r.known.note : '')) +
          '">Expected</span>' : r.risky ? '<span class="badge b-warn" title="A service that is rarely meant to be reachable from the internet">Worth a look</span>'
          : '<span class="badge b-info">Usual</span>') + '</td>' +
        '<td class="num">' + esc(num(r.count)) + '</td>' +
        '<td>' + esc(ago(r.last)) + '<div class="sub">first ' + esc(ago(r.first)) + '</div></td>' +
        '<td class="mono small ib-src">' + r.sources.slice(0, 3).map(esc).join('<br>') + '</td>' +
        '<td class="num">' + (admin ? '<button type="button" class="btn ghost small-btn" data-ib="' + esc(r.ip + '|' + r.proto + '|' + r.port) +
          '" data-ibk="' + (r.known ? '0' : '1') + '">' + (r.known ? icon('undo') + 'Undo' : icon('check') + 'Expected') + '</button>' : '') + '</td></tr>';
    };
    el.innerHTML = card(risky ? 'amber' : 'blue', 'globe', 'Open to the internet',
      '<div class="card-body"><p class="muted small ib-intro">Devices here that answer connections started from the internet ' +
      '(a port forward on the firewall). ' + (d.open.length ? (risky ? '<b>' + risky + ' worth a look:</b> services that are rarely meant ' +
        'to face the internet. Close the forward on the firewall if it is not needed; mark it Expected if it is.' :
        'Nothing unusual.') : d.watching ? 'Nothing has come in from the internet in the last ' + ibDays + ' days.' :
        'The filter is not running, so nothing is counted yet.') + '</p></div>' +
      (shown.length ? '<div class="table-wrap"><table class="fixed ib-table"><thead><tr><th>Device</th><th class="w-port">Port</th>' +
        '<th class="w-st"></th><th class="num w-n">Connections</th><th class="w-ago">Last</th><th class="w-src">From</th><th class="w-act"></th></tr></thead><tbody>' +
        shown.map(row).join('') + '</tbody></table></div>' : '') +
      (hidden || ibKnown ? '<div class="card-body"><button type="button" class="link-btn" id="ib-known">' +
        (ibKnown ? 'Hide the expected ones' : 'Show ' + hidden + ' expected') + '</button></div>' : ''),
      '<div class="seg text" id="ib-days">' + [7, 30, 90].map(function (n) {
        return '<button type="button" data-d="' + n + '" class="' + (n === ibDays ? 'on' : '') + '">' + n + ' days</button>';
      }).join('') + '</div>', 'inbound');
    el.querySelectorAll('#ib-days [data-d]').forEach(function (b) {
      b.addEventListener('click', function () { ibDays = +b.dataset.d; drawInbound(); });
    });
    const kb = document.getElementById('ib-known');
    if (kb) kb.addEventListener('click', function () { ibKnown = !ibKnown; drawInbound(); });
    el.querySelectorAll('[data-ib]').forEach(function (b) {
      b.addEventListener('click', async function () {
        const p = b.dataset.ib.split('|'), on = b.dataset.ibk === '1';
        const note = on ? prompt('Expected. A note for the other administrators (optional), e.g. "mail server"', '') : '';
        if (note === null) return;
        b.disabled = true;
        try { await api('/api/inbound/known', { method: 'POST', body: { ip: p[0], proto: p[1], port: +p[2], known: on, note: note || '' } }); }
        catch (e) { alert(e.message); }
        drawInbound();
      });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Intrusions' + helpTip('ids') + '</h1></div><div id="ids-root"><p class="muted">Loading…</p></div>' +
    '<div id="scan-root"></div><div id="ib-root"></div>';
  modeNote('ids');
  await Promise.all([draw(), drawScan(), drawInbound()]);
  timer = setInterval(function () { draw(); drawScan(); drawInbound(); }, 20000);
}

// ---- what the way this box is connected (Settings, Network) means for a page ----
const MODE_NOTES = {
  dns: { ids: 'This box is a DNS server only: traffic does not pass through it, so intrusion detection, the port scan check and ' +
      'connections from the internet see nothing. They need in line, gateway on a stick or watch only.',
    policy: 'This box is a DNS server only: categories, site lists, safe search and the block page work by name; app rules by ' +
      'greeting, port rules, download rules and HTTPS inspection need the traffic to pass through the box.' },
  watch: { policy: 'Watch only: nothing is blocked, Live or not. What a policy would block or warn about is logged ' +
      'as Would block.' },
  gateway: {}
};
async function modeNote(page) {
  let c;
  try { c = await api('/api/settings/connection'); } catch (e) { return; }
  const t = (MODE_NOTES[c.mode] || {})[page];
  const head = document.querySelector('#main .page-head');
  if (!t || !head || document.getElementById('mode-note')) return;
  head.insertAdjacentHTML('afterend', '<p class="notice" id="mode-note">' + icon('info') + ' ' + esc(t) +
    ' <a href="#/settings?tab=network">Settings, Network</a></p>');
}

// ---- assistant: questions in plain language, answered from this box's own lookups ----
const ASSIST = { turns: [], pending: null, models: null };
function assistFormat(t) {
  // plain text from the model: paragraphs, "- " lists, **bold**; everything escaped first
  const inline = function (x) { return esc(x).replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>'); };
  return String(t || '').split(/\n{2,}/).map(function (para) {
    const lines = para.split('\n');
    if (lines.every(function (l) { return /^\s*([-*•]|\d+[.)])\s+/.test(l); })) {
      const ol = /^\s*\d/.test(lines[0]);
      return (ol ? '<ol>' : '<ul>') + lines.map(function (l) {
        return '<li>' + inline(l.replace(/^\s*([-*•]|\d+[.)])\s+/, '')) + '</li>';
      }).join('') + (ol ? '</ol>' : '</ul>');
    }
    return '<p>' + lines.map(inline).join('<br>') + '</p>';
  }).join('');
}
function assistSteps(steps) {
  if (!steps || !steps.length) return '';
  return '<details class="as-steps"' + '><summary>' + icon('search') + 'Looked up ' + esc(steps.length) +
    (steps.length === 1 ? ' thing' : ' things') + '</summary><ol>' + steps.map(function (st) {
      const args = Object.keys(st.input || {}).filter(function (k) { return st.input[k] !== '' && st.input[k] !== 0; })
        .map(function (k) { return k + ' ' + st.input[k]; }).join(', ');
      const what = '<b>' + esc(st.label) + '</b>' + (args ? ' <span class="muted">(' + esc(args) + ')</span>' : '');
      return '<li>' + (st.link ? '<a href="' + esc(st.link) + '">' + what + '</a>' : what) +
        (st.rows != null ? ' <span class="muted small">· ' + esc(num(st.rows)) + ' rows</span>' : '') +
        (st.error ? ' <span class="err-text small">· ' + esc(st.error) + '</span>' : '') + '</li>';
    }).join('') + '</ol></details>';
}
function dollars(x) {  // a rough cost: cents below a dollar
  return x < 0.01 ? 'under 1¢' : x < 1 ? Math.round(x * 100) + '¢' : '$' + x.toFixed(2);
}
function assistTurn(t) {
  const j = t.job || {};
  const running = j.status === 'running';
  const body = running ? '<div class="as-working"><span class="spinner"></span>' + (j.steps && j.steps.length
    ? 'Looking up: ' + esc(j.steps[j.steps.length - 1].label) + '…' : 'Thinking…') + '</div>'
    : (j.answer ? '<div class="as-answer">' + assistFormat(j.answer) + '</div>' : '') +
      (j.error ? '<p class="form-error">' + esc(j.error) + '</p>' : '');
  const foot = running ? '' : '<div class="as-foot muted small">' + (j.hidden ? icon('lock') + 'Names and addresses hidden · ' : '') +
    esc(num((j.usage || {}).input || 0)) + ' in' + ((j.usage || {}).cached ? ' (+' + esc(num(j.usage.cached)) + ' cached)' : '') +
    ' / ' + esc(num((j.usage || {}).output || 0)) + ' out tokens' + (j.cost != null ? ' · about ' + esc(dollars(j.cost)) : '') + '</div>';
  return '<div class="as-turn"><div class="as-q">' + icon('user') + '<span>' + esc(t.q) + '</span></div><div class="as-a">' +
    body + assistSteps(j.steps) + foot + '</div></div>';
}
async function assistantPage(main) {
  let s;
  const EXAMPLES = ['Which devices used the most data today, and on what?', 'What was blocked in the last hour, and on which devices?',
    'Has anything unusual happened on the network this week?'];
  async function load() {
    try { s = await api('/api/assistant'); } catch (e) { return; }
    draw();
  }
  function settingsCard() {
    const models = ASSIST.models;
    const opts = (models || (s.model ? [{ id: s.model, name: s.model }] : [])).map(function (m) {
      return '<option value="' + esc(m.id) + '"' + (m.id === s.model ? ' selected' : '') + '>' + esc(m.name) +
        (m.name !== m.id ? ' (' + esc(m.id) + ')' : '') + '</option>';
    }).join('');
    return card('blue', 'sliders', 'Settings', '<div class="card-body form-grid">' +
      (s.installed ? '' : '<p class="form-error">The client library is not installed on this box. Run the installer again ' +
        '(it needs to reach the Python package index once).</p>') +
      '<label>API key<input type="password" id="as-key" autocomplete="off" spellcheck="false" placeholder="' +
      esc(s.has_key ? 'Saved key ' + s.key_hint + ' (type to replace)' : 'Paste the organisation\'s API key') + '"></label>' +
      '<p class="hint">An API key from the Anthropic Console, paid per use. It is not the same as a chat subscription. ' +
      'It stays on this box.</p>' +
      '<label>Model<div class="link-row"><select id="as-model">' + (opts || '<option value="">Load the list first</option>') +
      '</select><button type="button" class="btn ghost" id="as-load">' + icon('refresh') + 'Load models</button></div></label>' +
      '<p class="hint">The models this key may use, as the API lists them.</p>' +
      '<label>Effort<select id="as-effort">' + [['', 'Model default'], ['low', 'Low (fastest, cheapest)'],
        ['medium', 'Medium'], ['high', 'High (most careful)']].map(function (x) {
        return '<option value="' + x[0] + '"' + (s.effort === x[0] ? ' selected' : '') + '>' + x[1] + '</option>';
      }).join('') + '</select></label>' +
      '<div class="grid two st-inner"><label>Price, input<input type="number" id="as-pin" min="0" max="1000" step="0.01" ' +
        'placeholder="$ per million tokens" value="' + (s.price_in || '') + '"></label><label>Price, output<input type="number" ' +
        'id="as-pout" min="0" max="1000" step="0.01" placeholder="$ per million tokens" value="' + (s.price_out || '') + '"></label></div>' +
      '<p class="hint">Optional, just for a rough cost under each answer: the chosen model\'s prices in dollars per million ' +
        'tokens, from the vendor\'s price list. Cached input is counted at a tenth of the input price. The Console\'s usage page ' +
        'has the real bill.' + (s.month && s.month.questions ? ' This month: ' + esc(num(s.month.questions)) +
        (s.month.questions === 1 ? ' question' : ' questions') + (s.month.cost != null ? ', about ' + esc(dollars(s.month.cost)) : '') + '.' : '') + '</p>' +
      '<label class="switch-row"><span><b>Hide names and addresses</b><small class="muted">User names, device names and local ' +
      'addresses are replaced with placeholders before anything is sent, and put back in the answer here.</small></span>' +
      '<input type="checkbox" class="switch" id="as-mask"' + (s.mask ? ' checked' : '') + '></label>' +
      '<div class="btn-row"><button type="button" class="btn" id="as-save">' + icon('check') + (s.enabled ? 'Save' : 'Save and turn on') +
      '</button>' + (s.enabled ? '<button type="button" class="btn ghost" id="as-off">Turn off</button>' : '') +
      (s.has_key ? '<button type="button" class="btn ghost" id="as-forget">Remove the key</button>' : '') +
      '<span class="save-msg" id="as-msg"></span></div>' +
      '<p class="form-error" id="as-err" hidden></p></div>', null, 'assistant');
  }
  function draw() {
    const root = document.getElementById('as-root');
    if (!root) return;
    const about = '<p>Ask about your network in plain language. The answer comes from lookups on this box (activity, ' +
      'devices, reports, users, policy, intrusion alerts), and each lookup is listed with a link to the same view here.</p>' +
      '<p class="muted">Only the results of those lookups are sent to the model, never the logs themselves. The assistant ' +
      'can only read: it cannot change anything.</p>';
    if (!s.enabled) {
      root.innerHTML = '<div class="grid two">' + card('purple', 'message', 'Assistant', '<div class="card-body">' + about +
        '<p class="muted">Off. To turn it on, add the organisation\'s API key and choose a model.</p></div>') + settingsCard() + '</div>';
    } else {
      const turns = ASSIST.turns.map(assistTurn).join('');
      const busy = ASSIST.pending != null;
      root.innerHTML = '<div class="grid as-grid">' + card('purple', 'message', 'Ask', '<div class="card-body">' +
        (turns ? '<div class="as-thread">' + turns + '</div>' : '<div class="as-empty">' + about + '<div class="as-examples">' +
          EXAMPLES.map(function (q) { return '<button type="button" class="chip" data-ex="' + esc(q) + '">' + esc(q) + '</button>'; }).join('') +
          '</div></div>') +
        '<form id="as-form" class="as-form"><textarea id="as-q" rows="2" maxlength="2000" placeholder="Ask about devices, sites, users, ' +
        'blocks…"' + (busy ? ' disabled' : '') + '></textarea><div class="btn-row"><button type="submit" class="btn" id="as-ask"' +
        (busy ? ' disabled' : '') + '>' + icon('send') + 'Ask</button>' + (ASSIST.turns.length && !busy ? '<button type="button" ' +
        'class="btn ghost" id="as-new">New conversation</button>' : '') + '</div></form></div>',
        s.model ? '<span class="muted small mono">' + esc(s.model) + '</span>' : '') + '<div class="stack">' + settingsCard() + '</div></div>';
      const th = root.querySelector('.as-thread');
      if (th) th.lastElementChild.scrollIntoView({ block: 'nearest' });
    }
    wire();
  }
  function err(m) { const e = document.getElementById('as-err'); if (e) { e.textContent = m; e.hidden = !m; } }
  function form() {
    return { key: document.getElementById('as-key').value.trim(), model: document.getElementById('as-model').value,
      effort: document.getElementById('as-effort').value, mask: document.getElementById('as-mask').checked,
      price_in: parseFloat(document.getElementById('as-pin').value) || 0, price_out: parseFloat(document.getElementById('as-pout').value) || 0 };
  }
  async function save(enabled, extra) {
    try {
      s = await api('/api/assistant', { method: 'PUT', body: Object.assign(form(), { enabled: enabled }, extra || {}) });
      draw();
      const m = document.getElementById('as-msg');
      if (m) { m.className = 'save-msg ok'; m.textContent = !s.enabled ? 'Turned off.' : extra && extra.forget_key ? 'Key removed.' : 'Saved.'; }
    } catch (e) { err(e.message); }
  }
  async function ask(q) {
    q = q.trim();
    if (!q || ASSIST.pending) return;
    const history = ASSIST.turns.filter(function (t) { return t.job && t.job.status === 'done' && t.job.answer; }).slice(-6)
      .map(function (t) { return { q: t.q, a: t.job.answer }; });
    const turn = { q: q, job: { status: 'running', steps: [] } };
    ASSIST.turns.push(turn);
    try {
      turn.job = await api('/api/assistant/ask', { method: 'POST', body: { question: q, history: history } });
      ASSIST.pending = turn;
    } catch (e) { turn.job = { status: 'error', error: e.message, steps: [] }; }
    draw();
    poll();
  }
  function poll() {
    stopTimer();
    if (!ASSIST.pending) return;
    timer = setInterval(async function () {
      const t = ASSIST.pending;
      if (!t) { stopTimer(); return; }
      try { t.job = await api('/api/assistant/jobs/' + encodeURIComponent(t.job.id)); }
      catch (e) { t.job = Object.assign({}, t.job, { status: 'error', error: e.message }); }
      if (t.job.status !== 'running') { ASSIST.pending = null; stopTimer(); }
      if (document.getElementById('as-root')) draw();
    }, 1000);
  }
  function wire() {
    const on = function (id, ev, fn) { const el = document.getElementById(id); if (el) el.addEventListener(ev, fn); };
    on('as-load', 'click', async function () {
      err('');
      const b = document.getElementById('as-load');
      b.disabled = true;
      try { ASSIST.models = (await api('/api/assistant/models', { method: 'POST', body: { key: document.getElementById('as-key').value.trim() } })).models; }
      catch (e) { err(e.message); b.disabled = false; return; }
      const keep = form();
      draw();
      document.getElementById('as-key').value = keep.key;
    });
    on('as-save', 'click', function () { save(true); });
    on('as-off', 'click', function () { save(false); });
    on('as-forget', 'click', function () { if (confirm('Remove the saved API key? The assistant turns off.')) save(false, { forget_key: true }); });
    on('as-new', 'click', function () { ASSIST.turns = []; draw(); });
    on('as-form', 'submit', function (ev) { ev.preventDefault(); ask(document.getElementById('as-q').value); });
    on('as-q', 'keydown', function (ev) {
      if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); ask(ev.target.value); }
    });
    document.querySelectorAll('[data-ex]').forEach(function (b) { b.addEventListener('click', function () { ask(b.dataset.ex); }); });
  }
  main.innerHTML = '<div class="page-head"><h1>Assistant' + helpTip('assistant') + '</h1></div><div id="as-root"><p class="muted">Loading…</p></div>';
  await load();
  poll();
}

// ---- sites: one policy on several boxes ----
async function sitesPage(main) {
  let code = null;
  async function draw() {
    let s;
    try { s = await api('/api/sync'); } catch (e) { return; }
    if (!document.getElementById('sites-root')) return;
    const box = s.box;
    const fp = (box.pin || '').match(/.{1,4}/g) || [];
    const me = card('blue', 'server', 'This box', '<div class="card-body form-grid"><dl class="kv"><dt>Name</dt><dd>' +
      esc(box.name) + '</dd><dt>Key</dt><dd class="mono small">' + esc(fp.slice(0, 8).join(' ')) + '<br>' +
      esc(fp.slice(8).join(' ')) + '</dd></dl><label>Address the other boxes use to reach this one<div class="link-row">' +
      '<input id="s-url" class="mono" spellcheck="false" placeholder="https://10.1.0.5:8443" value="' +
      esc(box.url || location.origin) + '"><button type="button" class="btn ghost" id="s-url-save">' + icon('check') +
      'Save</button></div></label><p class="hint">' + (box.url ? '' : '<b>Not saved yet.</b> ') + 'Use the management ' +
      'address or name the other sites can reach (over your VPN or WAN). Port 8443 must be open between the boxes.</p></div>',
      null, 'sites');
    const codeBox = code ? '<div class="join-code"><div class="field-label">Join code (works once, for one hour)</div>' +
      '<textarea readonly rows="4" class="mono" id="s-code">' + esc(code) + '</textarea><div class="btn-row">' +
      '<button type="button" class="btn ghost" id="s-copy">' + icon('copy') + 'Copy</button></div><p class="hint">Paste it on ' +
      'the other box, under Sites, Join another box. It contains this box\'s address and key, and a one-time secret.</p></div>' : '';
    const add = '<button type="button" class="btn" id="s-code-go"' + (box.url ? '' : ' disabled') + '>' + icon('plus') +
      'Make a join code</button>' + codeBox;
    let body;
    if (!s.joined) {
      body = '<div class="grid two">' + me + card('green', 'globe', 'Join sites', '<div class="card-body">' +
        '<p class="muted">Boxes in a sites group share one policy: groups, categories, protection switches, Always allow and ' +
        'Always block. A change on any box reaches the others within seconds. Each site keeps its own addresses for each ' +
        'group, its mode (audit, warn, block) and its certificate, and keeps filtering on its own if the others are down.</p>' +
        '<div class="field-label">Start a group, or let another box join this one</div>' + add +
        '<div class="field-label">Join another box</div><textarea id="s-join" rows="3" class="mono" spellcheck="false" ' +
        'placeholder="join1.…"></textarea><div class="btn-row"><button type="button" class="btn" id="s-join-go"' +
        (box.url ? '' : ' disabled') + '>' + icon('plug') + 'Join</button></div><p class="hint">This box then uses the shared ' +
        'policy instead of its own. Its addresses for groups with the same name are kept.</p></div>') + '</div>';
    } else {
      const v = s.version;
      const rows = s.members.map(function (m) {
        const st = m.me ? '<span class="badge b-info">This box</span>' : m.error && (!m.last_ok || m.last_try > m.last_ok)
          ? '<span class="badge b-bad" title="' + esc(m.error) + '">Not reachable</span>' + (m.last_ok ? '<div class="sub">Last connected ' +
            esc(ago(m.last_ok).toLowerCase()) + '</div>' : '') + '<div class="sub err-text">' + esc(m.error) + '</div>' +
            (m.current ? '' : '<div class="sub wrap">Does not have the latest policy yet. It gets it as soon as it can be reached ' +
              '(tried every ' + esc(s.retry) + ' s).</div>')
          : m.last_ok ? (m.current ? '<span class="badge b-ok">Up to date</span>' : '<span class="badge b-warn">Catching up</span>') +
            '<div class="sub">Connected ' + esc(ago(m.last_ok).toLowerCase()) + '</div>'
            : '<span class="badge b-plain">Waiting</span>';
        return '<tr><td><b>' + esc(m.name) + '</b></td><td class="mono small">' + esc(m.url) + '</td><td>' + st + '</td><td>' +
          (m.me ? '' : '<button type="button" class="icon-btn small" data-rm="' + esc(m.id) + '" data-name="' + esc(m.name) +
            '" title="Remove this box from the group">' + icon('x') + '</button>') + '</td></tr>';
      }).join('');
      body = (s.error ? '<p class="form-error">' + esc(s.error) + '</p>' : '') + '<div class="grid sites-grid">' +
        card('green', 'globe', 'Sites in this group', '<div class="card-body flush"><div class="table-wrap"><table><thead><tr>' +
          '<th>Box</th><th>Address</th><th>Status</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div></div>' +
          '<div class="card-body"><dl class="kv"><dt>Shared policy</dt><dd>Version ' + esc(v.counter) + ', changed ' +
          esc(ago(v.t).toLowerCase()) + (v.by === 'join' ? ' when a box joined, on ' : v.by === 'sync' ? ' (a box\'s address or key), on ' :
            ' by ' + esc(v.by) + ' on ') + esc(v.box) + '</dd><dt>Groups</dt><dd>' +
          esc(s.groups.join(', ')) + '</dd><dt>Device names</dt><dd>' + esc(num(s.devices || 0)) + ' shared' +
          '<div class="sub muted small">Names of devices the box knows by hardware (MAC) address. Names given to an ' +
          'address only stay at this site.</div></dd></dl><div class="btn-row"><button type="button" class="btn ghost" id="s-now">' +
          icon('refresh') + 'Check now</button><button type="button" class="btn btn-danger" id="s-leave">Leave the group</button>' +
          '</div></div>', '<span class="muted small">' + esc(s.members.length) + ' boxes</span>', 'sites') +
        '<div class="stack">' + me + card('teal', 'plus', 'Add a site', '<div class="card-body">' + add + '</div>') + '</div></div>';
    }
    document.getElementById('sites-root').innerHTML = body;
    wire(s);
  }
  function wire(s) {
    const on = function (id, fn) { const el = document.getElementById(id); if (el) el.addEventListener('click', fn); };
    async function act(fn) { try { await fn(); } catch (e) { alert(e.message); } draw(); }
    on('s-url-save', function () { act(function () { return api('/api/sync/url', { method: 'PUT', body: { url: document.getElementById('s-url').value } }); }); });
    on('s-code-go', function () { act(async function () { code = (await api('/api/sync/code', { method: 'POST' })).code; }); });
    on('s-copy', function () {
      const t = document.getElementById('s-code'); t.select();
      (navigator.clipboard ? navigator.clipboard.writeText(t.value) : Promise.reject()).catch(function () { document.execCommand('copy'); });
      document.getElementById('s-copy').innerHTML = icon('check') + 'Copied';
    });
    on('s-join-go', function () {
      if (!confirm('Join? This box will use the shared policy instead of its own (its addresses for each group are kept).')) return;
      act(function () { return api('/api/sync/join', { method: 'POST', body: { code: document.getElementById('s-join').value } }); });
    });
    on('s-now', function () { act(function () { return api('/api/sync/now', { method: 'POST' }); }); });
    on('s-leave', function () {
      if (!confirm('Leave the sites group? This box keeps the policy it has now, but changes no longer come and go.')) return;
      act(function () { return api('/api/sync/leave', { method: 'POST' }); });
    });
    document.querySelectorAll('[data-rm]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!confirm('Remove ' + b.dataset.name + ' from the group? The shared key changes, so it stops getting changes. ' +
          'It keeps filtering with the policy it has.')) return;
        act(function () { return api('/api/sync/members/' + encodeURIComponent(b.dataset.rm), { method: 'DELETE' }); });
      });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Sites' + helpTip('sites') + '</h1></div><div id="sites-root"><p class="muted">Loading…</p></div>';
  await draw();
  timer = setInterval(draw, 15000);
}

// ---- the box's certificate (Status page; drawn apart from the 15 s refresh so typing is not lost) ----
const CERT_KINDS = { letsencrypt: ["Let's Encrypt", 'b-ok'], own: ['Your own', 'b-info'], builtin: ['Built-in (self-signed)', 'b-warn'] };
async function certCard(wrap, tab) {
  let c;
  try { c = await api('/api/cert'); } catch (e) { return; }
  if (!document.body.contains(wrap)) return;
  const cur = c.current, le = c.letsencrypt, job = c.job || {};
  tab = tab || (cur.kind === 'builtin' ? 'letsencrypt' : cur.kind);
  const kind = CERT_KINDS[cur.kind] || CERT_KINDS.builtin;
  const days = cur.not_after ? Math.floor((cur.not_after * 1000 - Date.now()) / 86400000) : null;
  const exp = days === null ? '-' : esc(new Date(cur.not_after * 1000).toLocaleDateString(...LOC())) + ' <span class="badge ' +
    (days < 14 ? 'b-bad' : days < 30 ? 'b-warn' : 'b-plain') + '">' + esc(days < 0 ? 'expired' : days === 0 ? 'today' : 'in ' + days + (days === 1 ? ' day' : ' days')) + '</span>';
  const issuer = (cur.issuer || '').match(/CN=([^,]+)/), issuerOrg = (cur.issuer || '').match(/(?:^|,)O=([^,]+)/);
  // "Let's Encrypt (YE2)": the organisation as well as the bare intermediate name, when it adds something
  const stg = /\(STAGING\)/.test(cur.issuer || ''), unstg = function (x) { return x.replace(/\(STAGING\)\s*/g, '').replace(/\\/g, ''); };
  const issuerText = issuer && issuerOrg && issuer[1].indexOf(issuerOrg[1]) < 0
    ? unstg(issuerOrg[1]) + (stg ? ' test service' : '') + ' (' + unstg(issuer[1]) + ')' : issuer ? issuer[1] : cur.issuer || '-';
  const now = '<dl class="kv"><dt>In use</dt><dd><span class="badge ' + kind[1] + '">' + esc(kind[0]) + '</span></dd>' +
    '<dt>Names</dt><dd>' + esc((cur.names || []).join(', ') || '-') + '</dd><dt>Issued by</dt><dd>' +
    esc(cur.self_signed ? 'This box' : issuerText) + '</dd><dt>Expires</dt><dd>' + exp + '</dd>' +
    (cur.kind === 'letsencrypt' ? '<dt>Renewal</dt><dd>Automatic, about 30 days before it expires</dd>' : '') + '</dl>';
  let status = '';
  if (job.running) status = '<div class="cert-job"><span class="badge b-info">Asking Let\'s Encrypt…</span> <span class="muted">' +
    esc(job.name) + '. This takes a minute or two (the DNS record has to reach the internet first).</span></div>';
  else if (job.finished && Date.now() / 1000 - job.finished < 900) status = '<div class="cert-job"><span class="badge ' +
    (job.ok ? 'b-ok">Done' : 'b-bad">Failed') + '</span> ' + esc(job.message) + (job.ok || !job.log || !job.log.length ? '' :
    '<pre class="mono code cert-log">' + esc(job.log.join('\n')) + '</pre>') + '</div>';
  const tabs = [['letsencrypt', "Let's Encrypt"], ['own', 'Upload your own'], ['builtin', 'Built-in']];
  let form;
  if (tab === 'letsencrypt') {
    const r2 = le.rfc2136, cf = le.cloudflare, gd = le.godaddy || {};
    form = '<div class="form-grid cert-form"><label>The box\'s name<input id="le-name" class="mono" placeholder="filter.example.com" ' +
      'value="' + esc(le.name) + '" maxlength="253" spellcheck="false"></label>' +
      '<label>Email for expiry notices (optional)<input id="le-email" type="email" value="' + esc(le.email) + '" maxlength="254"></label>' +
      '<label>Your public DNS is at<select id="le-provider"><option value="cloudflare">Cloudflare</option>' +
      '<option value="godaddy"' + (le.provider === 'godaddy' ? ' selected' : '') + '>GoDaddy</option>' +
      '<option value="rfc2136"' + (le.provider === 'rfc2136' ? ' selected' : '') + '>A DNS server with dynamic updates (RFC 2136: BIND, Knot, PowerDNS)</option>' +
      '</select></label><div id="le-cf" class="form-grid"' + (le.provider === 'cloudflare' || !le.provider ? '' : ' hidden') + '><label>Cloudflare API token' +
      '<input id="le-token" type="password" autocomplete="off" placeholder="' + (cf.saved ? 'Saved (leave empty to keep it)' : 'Zone · DNS · Edit') + '"></label>' +
      '<p class="hint">Make one in Cloudflare under My Profile, API Tokens, with Zone, DNS, Edit for this zone only.</p></div>' +
      '<div id="le-gd" class="form-grid"' + (le.provider === 'godaddy' ? '' : ' hidden') + '><div class="two-col">' +
      '<label>GoDaddy API key<input id="le-gdkey" type="password" autocomplete="off" class="mono" placeholder="' +
      (gd.saved ? 'Saved (leave empty to keep it)' : 'Production key') + '"></label>' +
      '<label>Secret<input id="le-gdsecret" type="password" autocomplete="off" class="mono" placeholder="' +
      (gd.saved ? 'Saved' : 'Shown once, with the key') + '"></label></div>' +
      '<p class="hint">Make a Production key at developer.godaddy.com (API Keys). The box checks it before asking Let\'s Encrypt. ' +
      'GoDaddy only lets some accounts use its DNS API; if yours is refused, the box says so. The other ways then: move the ' +
      'domain\'s DNS to Cloudflare (free), or upload a certificate from your own certificate authority.</p></div>' +
      '<div id="le-r2" class="form-grid"' + (le.provider === 'rfc2136' ? '' : ' hidden') + '><div class="two-col">' +
      '<label>DNS server<input id="le-server" class="mono" value="' + esc(r2.server) + '" placeholder="ns1.example.com"></label>' +
      '<label>Port<input id="le-port" type="number" min="1" max="65535" value="' + esc(r2.port) + '"></label></div>' +
      '<div class="two-col"><label>TSIG key name<input id="le-key" class="mono" value="' + esc(r2.key_name) + '"></label>' +
      '<label>Algorithm<select id="le-alg">' + ['hmac-sha256', 'hmac-sha512', 'hmac-sha384', 'hmac-sha224', 'hmac-sha1', 'hmac-md5']
        .map(function (a) { return '<option' + (a === r2.algorithm ? ' selected' : '') + '>' + a + '</option>'; }).join('') +
      '</select></label></div><label>TSIG secret<input id="le-secret" type="password" autocomplete="off" class="mono" placeholder="' +
      (r2.saved ? 'Saved (leave empty to keep it)' : 'base64, from the key file') + '"></label></div>' +
      '<label class="check-row"><input type="checkbox" id="le-staging"' + (le.staging ? ' checked' : '') + '> Try it first with ' +
      'Let\'s Encrypt\'s test service (browsers will not trust that certificate)</label>' +
      '<div class="btn-row"><button type="button" class="btn" id="le-go"' + (job.running ? ' disabled' : '') + '>' + icon('lock') +
      'Get the certificate</button></div><p class="hint">Uses the DNS-01 check, so the box does not need to be reachable from the ' +
      'internet. The name must point to this box in your own DNS. DNS credentials stay on this box and are never shown again.</p></div>';
  } else if (tab === 'own') {
    form = '<div class="form-grid cert-form"><label>Certificate (PEM, with any intermediate certificates after it)' +
      '<textarea id="own-cert" rows="5" class="mono" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>' +
      '<label>Private key (PEM, not password-protected)<textarea id="own-key" rows="4" class="mono" spellcheck="false" ' +
      'placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label><div class="btn-row"><button type="button" class="btn" id="own-go">' +
      icon('check') + 'Use this certificate</button></div><p class="hint">For example from your company\'s certificate ' +
      'authority (AD CS). You renew it yourself.</p></div>';
  } else {
    form = '<div class="cert-form"><p class="muted">The self-signed certificate made when the box was installed. Browsers ' +
      'show a warning until you trust it.</p>' + (cur.kind === 'builtin' ? '' : '<div class="btn-row"><button type="button" ' +
      'class="btn ghost" id="bi-go">' + icon('refresh') + 'Use the built-in certificate</button></div>') + '</div>';
  }
  wrap.innerHTML = card('teal', 'lock', 'Box certificate', '<div class="card-body cert-body"><div>' + now + status + '</div><div>' +
    '<div class="seg text" id="cert-tabs">' + tabs.map(function (t) {
      return '<button type="button" data-ct="' + t[0] + '" class="' + (t[0] === tab ? 'on' : '') + '">' + esc(t[1]) + '</button>';
    }).join('') + '</div>' + form + '</div></div>', null, 'cert');
  const KEYNOTE = '\n\nThe web interface restarts. If the key changes, download the domain controller script again ' +
    '(Logged-on users page) and install it on each domain controller.';
  wrap.querySelectorAll('[data-ct]').forEach(function (b) {
    b.addEventListener('click', function () { certCard(wrap, b.dataset.ct); });
  });
  const prov = document.getElementById('le-provider');
  if (prov) prov.addEventListener('change', function () {
    document.getElementById('le-cf').hidden = prov.value !== 'cloudflare';
    document.getElementById('le-r2').hidden = prov.value !== 'rfc2136';
    document.getElementById('le-gd').hidden = prov.value !== 'godaddy';
  });
  function v(id) { return document.getElementById(id).value; }
  async function go(path, body, msg) {
    if (!confirm(msg + KEYNOTE)) return;
    try { await api(path, { method: 'POST', body: body }); } catch (e) { alert(e.message); return; }
    certCard(wrap, tab);
  }
  const leGo = document.getElementById('le-go');
  if (leGo) leGo.addEventListener('click', function () {
    go('/api/cert/letsencrypt', { name: v('le-name'), email: v('le-email'), provider: v('le-provider'), token: v('le-token'),
      server: v('le-server'), port: Number(v('le-port')) || 53, key_name: v('le-key'), algorithm: v('le-alg'),
      secret: v('le-provider') === 'godaddy' ? v('le-gdsecret') : v('le-secret'), gd_key: v('le-gdkey'),
      staging: document.getElementById('le-staging').checked },
    'Get a Let\'s Encrypt certificate for ' + v('le-name') + '?');
  });
  const ownGo = document.getElementById('own-go');
  if (ownGo) ownGo.addEventListener('click', function () {
    go('/api/cert/upload', { cert: v('own-cert'), key: v('own-key') }, 'Use this certificate for the web interface?');
  });
  const biGo = document.getElementById('bi-go');
  if (biGo) biGo.addEventListener('click', function () {
    go('/api/cert/builtin', {}, 'Go back to the built-in self-signed certificate? Let\'s Encrypt renewals stop.');
  });
  if (job.running) setTimeout(function () { if (document.body.contains(wrap)) certCard(wrap, tab); }, 3000);
}

// ---- wall screen (settings and alerts; the screen itself is wall.html) ----
function attentionStrip(w) {
  if (!w || !w.alerts.length) return '';
  const crit = w.alerts.filter(function (a) { return a.level === 'critical'; }).length;
  const n = w.alerts.length;
  return '<a class="attention ' + (crit ? 'st-critical' : 'st-warning') + '" href="#/wall">' + icon('alert') + '<span><b>' +
    esc(n + (n === 1 ? ' thing needs' : ' things need') + ' attention') + '</b>' + (crit ? ' · ' + esc(crit + ' critical') : '') +
    '</span><span class="go">See them</span></a>';
}
const WALL_MODES = [
  ['off', 'Off', 'Only signed-in administrators can see the wall screen.'],
  ['key', 'With its link', 'Anyone with the link below can see the wall screen, without signing in. The link has a ' +
    'secret key in it; make a new key to stop old links working.'],
  ['open', 'Anyone on the network', 'Anyone who can reach this web interface can open /wall without signing in.'],
];
// warn and audit modes: say what really happened
// what really happened, in place of "blocked" (before any ": file" after it): warned, monitored or audit only
function modeTitle(a, t) {
  const b = / blocked(?=:|$)/;
  if (a.continued) return t.replace(b, ': continued past the warning');
  if (a.warned) return t.replace(b, ': warning shown');
  if (a.monitored) return t.replace(b, ' allowed (monitored)');
  if (a.audit) return t.replace(b, ' (would be blocked)');
  return t;
}
function everyText(secs) { return secs >= 90 ? Math.round(secs / 60) + ' min' : secs + ' s'; }
const ALERT_TITLES = {
  security: function (a) { return catName(a.category) + ' site blocked'; },
  adult: function () { return 'Adult site blocked'; },
  bypass: function (a) { return a.category === 'doh' ? 'Encrypted DNS blocked' : 'VPN or proxy blocked'; },
  blocked: function (a) { return (a.category === 'deny-list' ? 'Always-blocked site' : catName(a.category) + ' site') + ' blocked'; },
  new_device: function (a) { return 'New device on the network' + (a.waiting ? ' (waiting to be let in)' : ''); },
  request: function (a) { return 'Asks for ' + a.site + (a.who ? ' (' + a.who + ')' : ''); },
  ids: function (a) { return 'Intrusion alert: ' + a.signature; },
  search: function (a) { return 'Worrying search (' + (a.topic_label || a.topic) + ')' +
    (a.terms && a.terms.length ? ': \u201c' + a.terms[0] + '\u201d' : ''); },
  remote: function (a) { return 'Remote-control program: ' + (a.app_name || a.app) + (a.blocked ? ' (blocked)' : ''); },
  dns_tunnel: function (a) { return 'Possible data hidden in DNS (' + num(a.count) + ' random names)'; },
  beacon: function (a) { return 'Regular check-ins every ' + everyText(a.every) + ' for ' + a.hours + ' h'; },
  lookalike: function (a) { return 'Look-alike site (' + a.why + ')'; },
  big_upload: function (a) { return 'Big upload: ' + bytes(a.bytes) + (a.night ? ', mostly at night' : ''); },
  first_vpn: function (a) { return 'First use of ' + a.app_name + (a.vpn_user ? ' by this VPN user' : ' on this device'); },
  server_browse: function (a) { return 'A server is browsing: ' + (a.sites || [a.site]).slice(0, 3).join(', '); },
  iot_browse: function (a) { return 'An IoT device is browsing: ' + (a.sites || [a.site]).slice(0, 3).join(', '); },
  download: function (a) { return catName(a.category) + ' blocked' + (a.files && a.files.length ? ': ' + a.files[0] : ''); },
  virus: function (a) { return 'Virus ' + (a.audit ? 'found' : 'blocked') + (a.viruses && a.viruses.length ? ': ' + a.viruses[0] : '') +
    (a.files && a.files.length ? ' in ' + a.files[0] : ''); },
  service: function (a) { return a.service + ' is not running'; }, unfiltered: function () { return 'Filtering is OFF'; },
  lists_old: function () { return 'Category lists are out of date'; },
  flapping: function (a) { return 'Bypass relays flapping: ' + a.count + ' link drops in the last hour'; },
  memory: function (a) { return 'Low on memory: ' + a.available_mb + ' MB free'; },
  hardware: function (a) { return a.title; },
  files: function (a) { return 'Filter short of open files: ' + a.open + ' of ' + a.limit; },
  audit: function () { return 'Audit only: the policy is not enforced'; },
  cert_rejected: function (a) { return 'Inspection certificate rejected: ' + num(a.devices) + ' device(s), ' + num(a.sites) +
    ' site(s) in the last day' + (a.suggest ? ', ' + a.suggest + ' suggested for Don\u2019t inspect' : ''); },
  ca_missing: function (a) { return 'Inspection CA missing on ' + num(a.count) + ' PC(s)' +
    (a.groups && a.groups.length ? ' in ' + a.groups.join(', ') : '') + (a.incomplete ? ', ' + a.incomplete + ' with an incomplete chain' : ''); },
  ids_drops: function (a) { return 'Intrusion detection is not keeping up: missed ' + a.pct + '% of the traffic in the last hour'; },
  ids_flows_missed: function (a) { return 'Connection checks missed ' + a.pct + '% of connections in the last hour'; },
};
// where a box-wide alert is fixed (no device to open)
const ALERT_PAGES = { cert_rejected: ['#/settings?tab=inspection', 'Inspection'], ca_missing: ['#/settings?tab=inspection', 'Inspection'],
  ids_drops: ['#/intrusions', 'Intrusions'], ids_flows_missed: ['#/intrusions', 'Intrusions'] };
const LEVEL_BADGE = { critical: ['Critical', 'b-bad'], serious: ['Serious', 'b-serious'], warning: ['Warning', 'b-warn'], info: ['Info', 'b-info'] };
async function wallPage(main) {
  let set;
  async function drawSettings() {
    try { set = await api('/api/wall/settings'); } catch (e) { return; }
    const link = location.origin + '/wall' + (set.mode === 'key' ? '#key=' + encodeURIComponent(set.key) : '');
    const mode = WALL_MODES.find(function (m) { return m[0] === set.mode; });
    document.getElementById('wall-settings').innerHTML =
      '<div class="card-body"><p class="muted wall-intro">A big, simple screen for the IT office or a NOC: it shows ' +
      'what needs attention right now, refreshes itself and never signs out.</p>' +
      '<div class="field-label">Who can see it</div><div class="seg text" id="wall-mode">' + WALL_MODES.map(function (m) {
        return '<button type="button" data-mode="' + m[0] + '" class="' + (m[0] === set.mode ? 'on' : '') + '">' + esc(m[1]) + '</button>';
      }).join('') + '</div><p class="hint">' + esc(mode[2]) + '</p>' +
      '<div class="field-label">Keep an alert up for' + helpTip('wall_keep') + '</div><div class="seg text" id="wall-keep">' + set.keep_choices.map(function (h) {
        return '<button type="button" data-h="' + h + '" class="' + (h === set.keep_hours ? 'on' : '') + '">' + (h === 1 ? '1 hour' : h + ' hours') + '</button>';
      }).join('') + '</div><p class="hint">After it was last seen. One that keeps happening stays; one that stopped goes by itself. Problems with the box stay until fixed.</p>' +
      (set.mode === 'off' ? '' : '<div class="field-label">Link for the wall screen</div><div class="link-row">' +
        '<input readonly class="mono" id="wall-link" value="' + esc(link) + '">' +
        '<button type="button" class="btn ghost" id="wall-copy">' + icon('copy') + 'Copy</button>' +
        '<a class="btn" href="' + esc(link) + '" target="_blank" rel="noopener">' + icon('external') + 'Open</a></div>' +
        (set.mode === 'key' ? '<button type="button" class="btn ghost small-btn" id="wall-newkey">' + icon('refresh') +
          'Make a new key</button>' : '') +
        '<p class="hint">For a light screen add <span class="mono">' + (set.mode === 'key' ? '&amp;' : '#') +
        'theme=light</span> to the end of the link. On the kiosk, press F11 or the full-screen button.</p>') + '</div>';
    document.querySelectorAll('#wall-keep [data-h]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { await api('/api/wall/keep', { method: 'PUT', body: { hours: Number(b.dataset.h) } }); } catch (e) { alert(e.message); }
        drawSettings();
      });
    });
    document.querySelectorAll('#wall-mode [data-mode]').forEach(function (b) {
      b.addEventListener('click', async function () {
        if (b.dataset.mode === 'open' && !confirm('Anyone who can reach this web interface will see device names and ' +
          'the sites in the alerts, without signing in. Continue?')) return;
        try { await api('/api/wall/settings', { method: 'PUT', body: { mode: b.dataset.mode } }); } catch (e) { alert(e.message); }
        drawSettings();
      });
    });
    const copy = document.getElementById('wall-copy');
    if (copy) copy.addEventListener('click', function () {
      const inp = document.getElementById('wall-link');
      inp.select();
      (navigator.clipboard ? navigator.clipboard.writeText(inp.value) : Promise.reject()).catch(function () { document.execCommand('copy'); });
      copy.innerHTML = icon('check') + 'Copied';
    });
    const nk = document.getElementById('wall-newkey');
    if (nk) nk.addEventListener('click', async function () {
      if (!confirm('Make a new key? Wall screens using the old link stop working until they get the new one.')) return;
      try { await api('/api/wall/key', { method: 'POST' }); } catch (e) { alert(e.message); }
      drawSettings();
    });
  }
  async function drawAlerts() {
    let w;
    try { w = await api('/api/wall/feed'); } catch (e) { return; }
    const el = document.getElementById('wall-alerts');
    if (!el) return;
    const q = new URLSearchParams(location.hash.split('?')[1] || '');
    const only = (q.get('devices') || '').split(',').filter(Boolean);
    if (only.length) {
      w.alerts = w.alerts.filter(function (a) { return only.indexOf(a.device) >= 0; });
      const note = '<p class="wall-only muted small">Only ' + esc(q.get('who') ? q.get('who') + "'s computers" : only.join(', ')) +
        ' · <a href="#/wall">show all</a></p>';
      el.dataset.only = note;
    } else delete el.dataset.only;
    const rows = w.alerts.map(function (a) {
      const lv = LEVEL_BADGE[a.level];
      let t = (ALERT_TITLES[a.kind] || function () { return a.kind; })(a);
      t = modeTitle(a, t);
      const who = a.device ? '<button class="link-btn" data-device="' + esc(a.device) + '">' + esc(a.name || devLabel(a.device)) + '</button>' +
        (a.user ? '<div class="sub">' + esc(a.user) + '</div>' : '') : a.mac ? esc(a.mac) :
        ALERT_PAGES[a.kind] ? '<a href="' + ALERT_PAGES[a.kind][0] + '">' + esc(ALERT_PAGES[a.kind][1]) + '</a>' : '';
      const dl = dnslogList(a);
      const via = a.via ? (dl ? '<details class="others"><summary class="sub">' + esc(viaText(a)) + '</summary>' + dl + '</details>' :
        '<div class="sub' + (a.match === 'name' || a.match === 'direct' || a.match === 'dnslog' ? '' : ' via-unsure') + '">' + esc(viaText(a)) + '</div>') : '';
      const ot = a.kind === 'ids' ? othersText(a) : '';
      const others = ot ? '<details class="others"><summary class="sub">' + esc(ot) + '</summary>' + othersList(a, function (t) { return ago(t); }) +
        '</details>' : '';
      return '<tr><td><span class="badge ' + lv[1] + '">' + esc(lv[0]) + '</span></td><td class="what">' + esc(t) +
        (a.site ? '<div class="sub">' + esc(a.site) + (a.site !== a.other && a.kind === 'ids' && a.other ? ' · ' + esc(a.other) : '') + '</div>' : '') + (a.escalated ? '<div class="sub">IP-reputation rules are silenced here; alerted anyway: ' + esc(a.escalated) + '</div>' : '') + others + via + '</td><td class="site">' + who + '</td><td class="num">' +
        (a.box ? '' : esc(num(a.count))) + '</td><td>' + esc(a.box ? 'Now' : ago(a.last)) + '</td><td class="num">' +
        (a.box ? '<span class="muted small">Until fixed</span>' : '<button type="button" class="btn ghost small-btn" data-handled="' +
          esc(a.id) + '">' + icon('check') + 'Handled</button>' + (a.kind === 'ids' && a.sid && ME.role === 'admin' ?
          '<button type="button" class="btn ghost small-btn" data-silence="' + esc(a.sid) + '" data-sdev="' + esc(a.device || '') +
          '" data-ssig="' + esc(a.signature || '') + '" data-st="' + esc(a.last || '') + '" data-ssev="' + esc(a.sev || '') + '" title="Silence this rule (a known false positive)" aria-label="Silence this rule">' +
          icon('belloff') + '</button>' : '')) + '</td></tr>';
    }).join('');
    el.innerHTML = (el.dataset.only || '') + (w.alerts.length ? '<div class="table-wrap"><table class="fixed alerts-table"><thead><tr><th class="w-lvl">Level</th>' +
      '<th>What</th><th class="w-dev">Device</th><th class="num w-n">Times</th><th class="w-ago">Last</th><th class="w-act"></th></tr></thead><tbody>' +
      rows + '</tbody></table></div>' : '<p class="empty">Nothing needs attention. Alerts from the last 24 hours show here ' +
      'until they are marked as handled.</p>');
    document.getElementById('wall-count').textContent = w.alerts.length ? w.alerts.length + ' open' : '';
    document.getElementById('wall-all').hidden = !w.alerts.some(function (a) { return !a.box; });
    el.querySelectorAll('[data-silence]').forEach(function (b) {
      b.addEventListener('click', function () { silenceChooser(b, b.dataset.silence, b.dataset.sdev, b.dataset.ssig, drawAlerts, b.dataset.st, b.dataset.ssev); });
    });
    el.querySelectorAll('[data-handled]').forEach(function (b) {
      b.addEventListener('click', async function () {
        b.disabled = true;
        try { await api('/api/wall/handled', { method: 'POST', body: { id: b.dataset.handled } }); } catch (e) { alert(e.message); }
        drawAlerts();
      });
    });
    linkDevices(el);
  }
  function drawLevels() {
    const el = document.getElementById('wall-levels');
    const lv = set.levels;
    const opts = [['off', 'No alert'], ['info', 'Info'], ['warning', 'Warning'], ['serious', 'Serious'], ['critical', 'Critical']];
    const names = { new_device: 'A new device joins the network', request: 'Someone asks for a blocked site', 'deny-list': 'Always-block lists (Policy)',
      search_self_harm: 'Self-harm or suicide', search_violence: 'Violence or weapons', search_extremism: 'Extremism',
      search_drugs: 'Drugs', search_own: 'Your watch words (Reports, Searches)',
      ids: 'Intrusion detection (Critical: serious rules critical, others as warnings)',
      remote_tool: 'Remote-control program in use (AnyDesk, ScreenConnect...: often used in scams)',
      dns_tunnel: 'Data hidden in DNS (many long random lookups under one domain)',
      beacon: 'Regular check-ins to a rarely used server (malware calling home)',
      lookalike: 'Look-alike site (imitates your domains, or mixes alphabets)',
      big_upload: 'Big upload to one site', first_vpn: 'First use of a VPN, proxy, Tor or tunnel on a device',
      server_browse: 'A server browses personal sites (social networks, games, gambling...: someone is using it as a PC)',
      iot_browse: 'An IoT device browses personal sites (it may not be what it seems)',
      download: 'A download stopped by the download rules (Policy, Downloads)',
      virus: 'A file with a virus (virus scanning, Intrusions page)' };
    const THREATS = ['dns_tunnel', 'beacon', 'lookalike', 'big_upload', 'first_vpn', 'server_browse', 'iot_browse'];
    function row(c) {
      return '<div class="level-row"><span><b>' + esc(names[c] || catName(c)) + '</b>' + (CAT_HELP[c] && !names[c] ?
        '<small class="muted">' + esc(CAT_HELP[c]) + '</small>' : '') + (c === 'remote_tool' ? '<small class="muted it-note">' +
        ((set.it_tool_names || []).length ? 'Not for your IT tools: ' + esc(set.it_tool_names.join(', ')) + ' (still alerts where a group warns or blocks it). ' :
          'Your own IT company\'s tool can be ticked as your IT tool so it raises no alert. ') +
        '<a href="#/policy">Policy, Remote access</a></small>' : '') + '</span><select data-level="' + esc(c) + '" class="lv-' +
        esc(lv[c]) + '">' + opts.map(function (o) {
          return '<option value="' + o[0] + '"' + (lv[c] === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
        }).join('') + '</select></div>';
    }
    const keys = Object.keys(lv);
    const sec = keys.filter(function (c) { return SECURITY_CATS.indexOf(c) >= 0 || c === 'ids' || c === 'remote_tool' || c === 'download' || c === 'virus'; });
    const thr = keys.filter(function (c) { return THREATS.indexOf(c) >= 0; });
    const srch = keys.filter(function (c) { return c.indexOf('search_') === 0; });
    const other = keys.filter(function (c) { return SECURITY_CATS.indexOf(c) < 0 && c !== 'new_device' && c !== 'request' && c !== 'ids' && c !== 'remote_tool' && c !== 'download' && c !== 'virus' && THREATS.indexOf(c) < 0 &&
      c.indexOf('search_') !== 0; });
    el.innerHTML = '<div class="card-body"><p class="muted wall-intro">Choose what shows up on the wall screen and the ' +
      'Dashboard, and how loud. Problems with the box itself (a service down, filtering off) always show.</p>' +
      '<div class="levels"><div><h3 class="sub-head">Security</h3>' + sec.map(row).join('') + '<h3 class="sub-head">Devices</h3>' +
      row('new_device') + row('request') + '<h3 class="sub-head">Worrying searches <small class="muted">(with HTTPS inspection)</small></h3>' +
      srch.map(row).join('') + '</div><div><h3 class="sub-head">Threat detection <small class="muted">(nothing is blocked)</small></h3>' +
      thr.map(row).join('') + '<h3 class="sub-head">Blocked sites</h3>' + other.map(row).join('') + '</div></div>' +
      '<p class="save-msg" id="lv-msg"></p></div>';
    el.querySelectorAll('[data-level]').forEach(function (sel) {
      sel.addEventListener('change', async function () {
        const body = {}; body[sel.dataset.level] = sel.value;
        const m = document.getElementById('lv-msg');
        try {
          set = await api('/api/wall/levels', { method: 'PUT', body: { levels: body } });
          sel.className = 'lv-' + sel.value;
          m.textContent = 'Saved.'; m.className = 'save-msg ok';
          drawAlerts();
        } catch (e) { m.textContent = e.message; m.className = 'save-msg bad'; }
      });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Wall screen</h1></div><div class="grid one">' +
    card('blue', 'tv', 'Wall screen', '<div id="wall-settings"><p class="empty">Loading…</p></div>', null, 'wall') +
    card('red', 'alert', 'Needs attention', '<div class="card-body flush" id="wall-alerts"><p class="empty">Loading…</p></div>',
      '<span id="wall-count"></span><button type="button" class="btn ghost small-btn" id="wall-all" hidden>' + icon('check') +
      'Mark all handled</button>', 'wall_alerts') +
    card('purple', 'sliders', 'What raises an alert', '<div id="wall-levels"><p class="empty">Loading…</p></div>', null, 'alert_levels') +
    card('red', 'bug', 'Threat detection', '<div id="detect-set"><p class="empty">Loading…</p></div>', null, 'detect') +
    '</div>';
  document.getElementById('wall-all').addEventListener('click', async function () {
    if (!confirm('Mark everything shown as handled? Anything new still shows up.')) return;
    try { await api('/api/wall/handled', { method: 'POST', body: {} }); } catch (e) { alert(e.message); }
    drawAlerts();
  });
  await Promise.all([drawSettings(), drawAlerts()]);
  if (set) drawLevels();
  drawDetect();
  async function drawDetect() {
    const el = document.getElementById('detect-set');
    let d;
    try { d = await api('/api/detect/settings'); } catch (e) { el.innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; return; }
    const ro = ME.role === 'admin' ? '' : ' disabled';
    el.innerHTML = '<div class="card-body form-grid detect-form"><p class="muted">Signs of trouble in the traffic the filter already ' +
      'sees. Nothing is blocked; set how loud each one is above.</p>' +
      '<label>Your domains and brands to protect<textarea id="dt-domains" rows="3" spellcheck="false" placeholder="example.com&#10;examplebank.com"' + ro + '>' +
      esc(d.domains.join('\n')) + '</textarea><span class="hint">Sites whose names imitate these raise a Look-alike alert (examp1e.com, ' +
      'example-login.com, example.co). Your own domains and the bank or suppliers your staff use. Names mixing alphabets ' +
      '(a Cyrillic "а" in a Latin name) are always reported.</span></label>' +
      '<label>Big upload: alert above<span class="inline-num"><input id="dt-gb" type="number" min="0.1" max="1000" step="0.1" value="' +
      esc(d.upload_gb) + '"' + ro + '> GB sent by one device to one site in a day</span><span class="hint">Microsoft 365, Google ' +
      'Workspace and the other protected apps are left out (backups to OneDrive are normal).</span></label>' +
      '<label>Ignore these sites<textarea id="dt-ignore" rows="3" spellcheck="false" placeholder="backup.example.com"' + ro + '>' +
      esc(d.ignore.join('\n')) + '</textarea><span class="hint">For any of the checks: your own backup service, a monitoring ' +
      'tool that checks in every minute, an antivirus that makes long lookups.</span></label>' +
      '<label>DNS servers that look up for others<textarea id="dt-res" rows="3" spellcheck="false" class="mono" placeholder="192.0.2.10"' +
      ro + '>' + esc((d.resolvers || []).join('\n')) + '</textarea><span class="hint">Addresses, one per line: your domain ' +
      'controllers, a NAS that answers DNS. PCs ask them and they ask the internet, so the filter sees their lookups. A lookup ' +
      'through one is credited to the device that connected to that name within 30 seconds (shown "via" the server, with the ' +
      'match: by name, or likely by address). Nobody matched: "PC unknown". Only the alerts change; nothing is added to the ' +
      'DNS path.</span>' + ((d.suggest || []).length && !ro ? '<span class="via-sug">' + d.suggest.map(function (x) {
        return '<button type="button" class="btn ghost small-btn" data-addres="' + esc(x.ip) + '" title="' + esc(x.why) + '">' +
          icon('plus') + esc(x.ip) + ' <span class="muted small">' + esc(x.why) + '</span></button>';
      }).join('') + '</span>' : '') + '</label>' +
      '<p class="form-error" id="dt-err" hidden></p>' + (ro ? '' : '<div class="btn-row"><button type="button" class="btn" id="dt-save">' +
      icon('check') + 'Save</button><span class="save-msg" id="dt-msg"></span></div>') + '</div>';
    el.querySelectorAll('[data-addres]').forEach(function (x) {
      x.addEventListener('click', function () {
        const ta = document.getElementById('dt-res');
        const have = ta.value.split(/[\s,]+/).filter(Boolean);
        if (have.indexOf(x.dataset.addres) < 0) ta.value = have.concat([x.dataset.addres]).join('\n');
        x.remove();
      });
    });
    const b = document.getElementById('dt-save');
    if (b) b.addEventListener('click', async function () {
      const er = document.getElementById('dt-err'); er.hidden = true;
      const lines = function (id) { return document.getElementById(id).value.split(/[\s,]+/).filter(Boolean); };
      try {
        await api('/api/detect/settings', { method: 'PUT', body: { domains: lines('dt-domains'), ignore: lines('dt-ignore'),
          upload_gb: Number(document.getElementById('dt-gb').value), resolvers: lines('dt-res') } });
        const m = document.getElementById('dt-msg'); m.textContent = 'Saved.'; m.className = 'save-msg ok';
        drawAlerts();
      } catch (e) { er.textContent = e.message; er.hidden = false; }
    });
  }
  timer = setInterval(drawAlerts, 15000);
}

start();

// ---- review blocks before switching to Block (see wsaweb/review.py) ----
async function reviewPage(main) {
  const f = { days: 7, all: false };
  const admin = ME.role === 'admin';
  async function draw() {
    let r;
    try { r = await api('/api/review?days=' + f.days); } catch (e) {
      main.innerHTML = '<div class="page-head"><h1>Review blocks</h1></div><p class="form-error">' + esc(e.message) + '</p>'; return;
    }
    const audit = r.mode === 'audit';
    const left = function (x) { return !x.kept && x.groups.some(function (g) { return x.allowed.indexOf(g) < 0; }); };
    const list = r.sites.filter(function (x) { return f.all || left(x); });
    const rows = list.map(function (x) {
      const open = x.groups.filter(function (g) { return x.allowed.indexOf(g) < 0; });
      const who = x.people.length ? x.people.slice(0, 3).map(function (u) { return esc(u.split('\\').pop()); }).join(', ') +
        (x.people.length > 3 ? ' +' + (x.people.length - 3) : '') : '';
      let act;
      if (x.kept) {
        act = '<span class="badge b-plain">Kept blocked</span> <button type="button" class="link-btn small" data-unkeep="' + esc(x.site) +
          '">Undo</button>';
      } else if (!open.length) {
        act = '<span class="badge b-ok">Allowed</span>';
      } else {
        act = open.map(function (g) {
          return '<button type="button" class="btn ghost small-btn" data-allow="' + esc(x.site) + '" data-group="' + esc(g) + '"' +
            (x.security ? ' data-sec="1"' : '') + '>' + icon('check') + 'Allow' + (x.groups.length > 1 || r.groups.length > 1 ?
              ' for ' + esc(g) : '') + '</button>';
        }).join(' ') + ' <button type="button" class="btn ghost small-btn" data-keep="' + esc(x.site) + '">' + icon('ban') +
          'Keep blocked</button>';
      }
      return '<tr' + (left(x) ? '' : ' class="dim"') + '><td><a href="#/activity?site=' + encodeURIComponent(x.site) + '">' +
        esc(x.site) + '</a><div class="sub"><span class="badge ' + (x.security ? 'b-bad' : 'b-warn') + '">' + esc(catName(x.category)) +
        '</span>' + (x.security ? ' <span class="muted small">security: best kept blocked</span>' : '') + '</div></td>' +
        '<td class="num">' + esc(num(x.hits)) + '</td><td>' + esc(num(x.devices)) + (x.devices === 1 ? ' device' : ' devices') +
        (who ? '<div class="sub">' + who + '</div>' : '') + '</td><td>' + esc(ago(x.last)) + '</td><td class="actions">' +
        (admin ? act : '') + '</td></tr>';
    }).join('');
    const seg = '<div class="seg text" id="rv-days">' + [[1, 'Today'], [7, '7 days'], [30, '30 days']].map(function (d) {
      return '<button type="button" data-d="' + d[0] + '" class="' + (f.days === d[0] ? 'on' : '') + '">' + d[1] + '</button>';
    }).join('') + '</div>';
    main.innerHTML = '<div class="page-head"><h1>Review blocks' + helpTip('review') + '</h1><div class="head-actions">' + seg +
      '<label class="id-switch"><span>Show what is decided</span><input type="checkbox" class="switch" id="rv-all"' +
      (f.all ? ' checked' : '') + '></label></div></div>' +
      '<div class="review-head card accent-' + (r.todo ? 'amber' : 'green') + '"><div class="card-body"><b>' +
      (r.todo ? esc(num(r.todo)) + (r.todo === 1 ? ' site' : ' sites') + ' left to decide' : 'Nothing left to decide') + '</b>' +
      '<p class="muted">' + (audit ? 'Audit only is on, so nothing below was blocked: these are the sites that would have been. '
        : 'These sites were blocked. ') + 'For each: <b>Allow</b> it for its group if it is needed for work, or <b>Keep blocked</b> ' +
      'if it is meant to be. When the list is empty, switching ' + (audit ? 'to Block' : 'on') + ' surprises nobody.' +
      (audit ? ' <a href="#/policy">Policy</a> has the switch.' : '') + '</p></div></div>' +
      card('amber', 'list', audit ? 'Would be blocked' : 'Blocked', '<div class="card-body flush">' + (list.length ?
        '<div class="table-wrap"><table class="review-table"><thead><tr><th>Site</th><th class="num">Times</th><th>Who</th><th>Last</th>' +
        '<th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<p class="empty">' + (r.sites.length ?
          'All decided. Turn on "Show what is decided" to see them.' : 'Nothing ' + (audit ? 'would have been' : 'was') +
          ' blocked in this time.') + '</p>') + '</div>', '<span class="muted small">most first</span>') +
      '<p class="form-error" id="rv-err" hidden></p>';
    const err = function (m) { const e = document.getElementById('rv-err'); e.textContent = m; e.hidden = !m; };
    main.querySelectorAll('#rv-days [data-d]').forEach(function (b) {
      b.addEventListener('click', function () { f.days = Number(b.dataset.d); draw(); });
    });
    document.getElementById('rv-all').addEventListener('change', function (ev) { f.all = ev.target.checked; draw(); });
    main.querySelectorAll('[data-allow]').forEach(function (b) {
      b.addEventListener('click', async function () {
        if (b.dataset.sec && !confirm(b.dataset.allow + ' is in a security category (malware, phishing and the like). ' +
          'Allow it anyway for ' + b.dataset.group + '?')) return;
        b.disabled = true;
        try { await api('/api/review/allow', { method: 'POST', body: { site: b.dataset.allow, groups: [b.dataset.group] } }); }
        catch (e) { err(e.message); b.disabled = false; return; }
        draw();
      });
    });
    main.querySelectorAll('[data-keep],[data-unkeep]').forEach(function (b) {
      b.addEventListener('click', async function () {
        const site = b.dataset.keep || b.dataset.unkeep;
        try { await api('/api/review/keep', { method: 'POST', body: { site: site, keep: !!b.dataset.keep } }); }
        catch (e) { err(e.message); return; }
        draw();
      });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Review blocks</h1></div><p class="muted">Loading…</p>';
  await draw();
}

// ---- users (from the domain controllers' logon events; see wsaweb/users.py) ----
// one row per person (A-Z): their computers and the servers they signed in through, one line each; today's numbers.
// A click opens the row for the rest (/api/users/people/{key}).
function hourBars(h, w, ht, axis) {
  const m = Math.max.apply(null, h) || 1, bw = w / 24;
  let s = '<svg class="u-spark" width="' + w + '" height="' + (ht + (axis ? 14 : 0)) + '" role="img" aria-label="Lookups by hour">';
  h.forEach(function (v, i) {
    if (!v) return;
    const bh = Math.max(2, v / m * ht);
    s += '<rect x="' + (i * bw + 0.6).toFixed(1) + '" y="' + (ht - bh).toFixed(1) + '" width="' + (bw - 1.2).toFixed(1) +
      '" height="' + bh.toFixed(1) + '" rx="1.5"><title>' + String(i).padStart(2, '0') + ':00 · ' + num(v) + ' lookups</title></rect>';
  });
  s += '<line x1="0" x2="' + w + '" y1="' + (ht - 0.5) + '" y2="' + (ht - 0.5) + '"></line>';
  if (axis) [0, 6, 12, 18, 24].forEach(function (x) {
    s += '<text x="' + (x / 24 * w) + '" y="' + (ht + 12) + '" text-anchor="' + (x === 0 ? 'start' : x === 24 ? 'end' : 'middle') + '">' +
      String(x).padStart(2, '0') + '</text>';
  });
  return s + '</svg>';
}
function topBars(top) {
  const m = top.length ? top[0][1] : 1;
  return top.map(function (x) {
    return '<a class="u-top" href="#/activity?site=' + encodeURIComponent(x[0]) + '"><span>' + esc(x[0]) + '</span><span class="mono muted">' +
      esc(num(x[1])) + '</span><i><b data-w="' + Math.max(2, Math.round(x[1] / m * 100)) + '"></b></i></a>';
  }).join('');
}
function hm(t) { return new Date(t * 1000).toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' })); }
function placeLine(x) {
  const pc = x.kind === 'computer';
  return '<div class="u-pl' + (x.current ? '' : ' old') + '"><span class="u-ic ' + (pc ? 'pc' : 'srv') + '" title="' +
    (pc ? 'Their computer' : 'A server they signed in through') + '">' + (pc ? '■' : '◆') + '</span>' +
    '<a href="#/device?ip=' + encodeURIComponent(x.ip) + '">' + esc(x.device || x.ip) + '</a>' +
    (x.device ? ' <span class="muted small mono">' + esc(x.ip) + '</span>' : '') +
    (x.role === 'iot' ? ' <span class="badge b-info">IoT</span>' : '') +
    ' <span class="muted small">' + esc(x.t >= Date.now() / 1000 - 86400 ? hm(x.t) : ago(x.t).toLowerCase()) +
    '</span>' + roleSelect(x.ip, x.role, x.mac_known) + '</div>';
}
function personStats(p) {
  const s = p.today || { lookups: 0, blocked: 0, would: 0, sites: 0, bytes: 0 };
  const bl = s.blocked + s.would;
  return '<div class="u-mini"><div><b>' + esc(num(s.lookups)) + '</b><span>lookups</span></div><div><b class="' + (bl ? 'warn' : '') + '">' +
    esc(num(bl)) + '</b><span>' + (s.would && !s.blocked ? 'would block' : 'blocked') + '</span></div><div><b>' + esc(num(s.sites)) +
    '</b><span>sites</span></div><div><b>' + esc(bytes(s.bytes)) + '</b><span>data</span></div></div>';
}
function lsPersonHtml(r) {
  if (!r || !r.enabled) return '';
  const list = r.error ? '<p class="form-error small">' + esc(r.error) + '</p>' : !r.assets.length
    ? '<p class="muted small">No computer in Lansweeper has them as the last user.</p>'
    : '<div class="u-ls small">' + r.assets.map(function (a) {
      const what = [a.manufacturer, a.model].filter(Boolean).join(' ');
      return '<div>' + (a.url && /^https:\/\//.test(a.url) ? '<a target="_blank" rel="noopener noreferrer" href="' + esc(a.url) + '">' +
        esc(a.name || a.key) + '</a>' : '<b>' + esc(a.name || a.key) + '</b>') +
        (a.name ? ' <a class="u-find" href="' + devSearchHref(a.name) + '" title="Find it under Devices">' + icon('search') + '</a>' : '') +
        (what ? ' <span class="muted">' + esc(what) + '</span>' : '') +
        (a.ip ? ' <span class="mono muted">' + esc(a.ip) + '</span>' : '') + '</div>';
    }).join('') + '</div>';
  return '<div class="u-sec">Their computers in Lansweeper</div>' + list;
}
function personDetail(p) {
  const s = p.today || {}, pcs = p.places.filter(function (x) { return x.kind === 'computer'; });
  const pc = pcs.filter(function (x) { return x.current; })[0] || pcs[0];
  const cats = (s.categories || []).map(function (c) {
    return '<span class="badge b-warn">' + esc(catName(c[0])) + '</span> ' + esc(num(c[1]));
  }).join(' · ');
  const recent = (s.recent_blocks || []).map(function (e) {
    return '<div><span class="mono muted">' + esc(hm(e.t)) + '</span> ' + esc(e.site) + ' <span class="muted">on ' + esc(e.device) +
      (e.action === 'audit' ? ' (would block)' : '') + '</span></div>';
  }).join('');
  const signins = p.places.map(function (x) {
    return '<div><span class="mono muted">' + esc(x.t >= Date.now() / 1000 - 86400 ? hm(x.t) : ago(x.t)) + '</span> ' +
      (x.kind === 'computer' ? 'at ' : 'through ') + esc(x.device || x.ip) + (x.dc ? ' · reported by ' + esc(x.dc) : '') +
      (x.how ? ' · ' + esc(x.how) : '') + '</div>';
  }).join('');
  const groups = p.groups || [], gshow = groups.slice(0, 12);
  const who = encodeURIComponent(p.names[0]);
  return '<div class="u-det">' +
    '<div><div class="u-sec">Lookups by hour, today</div>' + (s.lookups ? hourBars(s.hours, 420, 80, true) :
      '<p class="muted small">Nothing from a computer of theirs today.</p>') +
    '<div class="u-sec">' + (s.would && !s.blocked ? 'Would block' : 'Blocked') + ' today</div>' +
    (cats ? '<div>' + cats + '</div><div class="u-tl small">' + recent + '</div>' : '<p class="muted small">Nothing.</p>') + '</div>' +
    '<div><div class="u-sec">Sign-ins</div><div class="u-tl">' + signins + '</div>' +
    '<div class="u-sec">Policy</div><p class="small">' + (p.policy ? '<span class="badge b-info">' + esc(p.policy) + '</span> from ' +
      'their sign-in at ' + esc(pc.device || pc.ip) + ' (their AD groups or the device\'s name). Servers keep their own.'
      : pc ? 'The default policy: none of their groups is in a policy group.' :
        'None: they are not at a computer here, only signed in through a server.') + '</p>' +
    lsPersonHtml(p.ls) +
    (groups.length ? '<div class="u-sec">AD groups</div><div class="u-chips">' + gshow.map(function (g) {
      return '<span>' + esc(g) + '</span>'; }).join('') + (groups.length > 12 ? '<span class="muted">+' + (groups.length - 12) + ' more</span>' : '') +
      '</div>' : '') + '</div>' +
    '<div><div class="u-sec">Top sites today</div>' + ((s.top || []).length ? topBars(s.top) : '<p class="muted small">None yet.</p>') +
    '<div class="u-links"><a href="#/activity?who=' + who + '">Activity</a> · <a href="#/reports?user=' + who + '">Reports</a>' +
    (pc ? ' · <a href="#/device?ip=' + encodeURIComponent(pc.ip) + '">Why was it blocked?</a>' : '') + '</div></div></div>';
}
async function usersPage(main) {
  let showOld = false, showSites = false, find = '', LS_ON = false;
  const open = {}, details = {};
  let d = null;
  function shown() {
    const f = find.toLowerCase();
    return d.people.filter(function (p) {
      if (!showSites && p.site) return false;
      if (!showOld && !p.current) return false;
      return !f || p.names.some(function (n) { return n.toLowerCase().indexOf(f) >= 0; }) ||
        p.places.some(function (x) { return (x.device || '').toLowerCase().indexOf(f) >= 0 || x.ip.indexOf(f) >= 0; });
    });
  }
  function personRow(p) {
    const s = p.today, o = !!open[p.key];
    const main1 = p.names[0].indexOf('@') > 0 ? p.key : p.names[0];
    const other = p.names.filter(function (n) { return n !== main1; });
    return '<tr class="u-row' + (o ? ' open' : '') + (p.current ? '' : ' dim') + '" data-key="' + esc(p.key) + '" tabindex="0" aria-expanded="' + o + '">' +
      '<td><div class="u-who"><span class="u-chev">' + (o ? '▾' : '▸') + '</span><span class="u-av">' + esc(main1.slice(0, 2).toUpperCase()) +
      '</span><div><b>' + esc(main1) + '</b>' + (p.domain ? ' <span class="muted small">' + esc(p.domain) + '</span>' : '') +
      (other.length ? '<div class="sub">also ' + esc(other.join(', ')) + '</div>' : '') + '<div class="sub">' +
      (p.policy ? '<span class="badge b-info">' + esc(p.policy) + '</span> ' : p.places.some(function (x) { return x.kind === 'computer'; }) ?
        '<span class="muted">Default policy</span> ' : '<span class="muted">No policy: not at a computer</span> ') +
      (p.alerts ? '<div><a class="badge u-alerts ' + (LEVEL_BADGE[p.alerts.level] || ['', 'b-warn'])[1] + '" href="#/wall?who=' +
        encodeURIComponent(main1) + '&devices=' + encodeURIComponent(p.alerts.devices.join(',')) +
        '" title="Open alerts on their computers (last 24 hours, not marked handled)">' + icon('alert') +
        p.alerts.count + ' alert' + (p.alerts.count === 1 ? '' : 's') + '</a></div>' : '') +
      (p.site ? '<span class="badge b-plain" title="At another site: its traffic passes through this box unfiltered">' + esc(p.site) + '</span> ' : '') +
      '</div></div></div></td>' +
      '<td>' + p.places.map(placeLine).join('') + '</td>' +
      '<td>' + (s && s.lookups ? hourBars(s.hours, 150, 34, false) : '<span class="muted small">Nothing from a computer of theirs today</span>') + '</td>' +
      '<td>' + personStats(p) + '</td><td class="u-tops">' + (s ? topBars(s.top || []) : '') + '</td></tr>' +
      (o ? '<tr class="u-open"><td colspan="5">' + (details[p.key] ? personDetail(details[p.key]) : '<p class="muted">Loading…</p>') + '</td></tr>' : '');
  }
  function drawRows() {
    const tb = document.getElementById('u-people');
    if (!tb) return;
    const list = shown();
    tb.innerHTML = list.length ? list.map(personRow).join('') : '<tr><td colspan="5" class="muted">' +
      (find ? 'Nobody matches.' : 'Nobody signed in.') + '</td></tr>';
    tb.querySelectorAll('tr.u-row').forEach(function (tr) {
      function toggle(ev) {
        if (ev.target.closest('a, select, .role-pick')) return;
        const k = tr.dataset.key;
        open[k] = !open[k];
        drawRows();
        if (open[k]) loadDetail(k);
      }
      tr.addEventListener('click', toggle);
      tr.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(ev); } });
    });
    wireRoles(tb, draw);
  }
  async function loadDetail(k) {
    try { details[k] = await api('/api/users/people/' + encodeURIComponent(k)); } catch (e) { delete open[k]; }
    drawRows();
    if (details[k] && LS_ON) {
      try { details[k].ls = await api('/api/lansweeper/person?name=' + encodeURIComponent(details[k].names[0])); } catch (e) { return; }
      drawRows();
    }
  }
  async function draw() {
    let setup;
    try { d = await api('/api/users/people'); setup = await api('/api/users/setup'); } catch (e) { return; }
    try { LS_ON = (await api('/api/lansweeper')).enabled; } catch (e) { LS_ON = false; }
    Object.keys(open).forEach(function (k) { if (open[k]) loadDetail(k); });
    const here = d.people.filter(function (p) { return !p.site; });
    const nSites = d.people.length - here.length;
    const nOld = (showSites ? d.people : here).filter(function (p) { return !p.current; }).length;
    const nNow = here.filter(function (p) { return p.current; }).length;
    const people = d.people.length ? '<div class="u-find"><input type="search" id="u-find" placeholder="Find a person, computer or address" value="' +
      esc(find) + '"><span class="muted small">A–Z · click a person for more</span></div><div class="table-wrap"><table class="u-table"><thead><tr>' +
      '<th>Person</th><th>Where (one line each)' + helpTip('servers') + '</th><th>Today</th><th>Today\'s numbers</th><th>Top sites</th></tr></thead>' +
      '<tbody id="u-people"></tbody></table></div>'
      : '<p class="empty">' + (d.dcs.length ? 'Nobody has signed in since the domain controllers were connected.'
        : 'No domain controller is connected yet. Set one up below.') + '</p>';
    // servers and addresses where only service accounts signed in: who signed in there, never a policy
    const other = d.servers.concat(d.service).filter(function (u) { return (showSites || !u.site) && (showOld || u.current); });
    const rows = other.map(function (u) {
      const dev = '<a href="#/device?ip=' + encodeURIComponent(u.ip) + '">' + esc(u.device || u.ip) + '</a>' +
        (u.device ? ' <span class="muted small mono">' + esc(u.ip) + '</span>' : '');
      const also = (u.also || []).map(function (a) {
        return '<span title="' + esc((a.dc ? 'Reported by ' + a.dc + ', ' : '') + new Date(a.t * 1000).toLocaleString()) + '">' +
          esc(a.user) + (a.dc ? ' <span class="mono muted">(' + esc(a.dc) + ')</span>' : '') + ' · ' + esc(ago(a.t).toLowerCase()) + '</span>';
      }).map(function (x) { return '<div class="sub">' + x + '</div>'; }).join('');
      return '<tr' + (u.current ? '' : ' class="dim"') + '><td>' + dev + '</td><td>' + (u.server
        ? '<span class="badge b-info" title="On the Servers list: people sign in through it; it never takes their policy">Server</span>' + helpTip('servers')
        : '<span class="badge b-plain" title="Only service accounts signed in here: they never choose a policy">Service accounts</span>') +
        '</td><td>Latest: <b>' + esc(u.user) + '</b>' + (u.dc ? ' <span class="mono muted">(' + esc(u.dc) + ')</span>' : '') + ' · ' +
        esc(ago(u.t).toLowerCase()) + (also ? '<div class="sub">Earlier:</div>' + also : '') +
        '</td><td>' + (u.policy ? '<span class="badge b-info" title="Chosen by its device name">' + esc(u.policy) + '</span>' :
          '<span class="muted">Default</span>') + '</td></tr>';
    }).join('');
    const dcs = d.dcs.length ? '<ul class="dc-list">' + d.dcs.map(function (c) {
      return '<li><span class="badge ' + (!c.ok ? 'b-bad' : c.late ? 'b-warn' : 'b-ok') + '"' + (c.late ? ' title="' + esc(c.late) + '"' : '') + '>' +
        (!c.ok ? 'Not reporting' : c.late ? 'Late' : 'Connected') + '</span>' +
        '<span class="dc-info"><b>' + esc(c.name) + '</b> <span class="muted small">' + esc(c.address || '') +
        ' · last report ' + esc(ago(c.last).toLowerCase()) + ' · ' + esc(num(c.events)) + (c.events === 1 ? ' sign-in' : ' sign-ins') +
        (c.last_event ? ' · sign-ins last received ' + esc(ago(c.last_event).toLowerCase()) : '') +
        '</span>' + (c.late ? '<span class="dc-late">' + icon('alert') + esc(c.late) + '</span>' : '') + '</span>' +
        '<button type="button" class="icon-btn small" data-forget="' + esc(c.name) + '" title="Forget this domain controller">' +
        icon('x') + '</button></li>';
    }).join('') + '</ul>' : '<p class="muted">None yet.</p>';
    const steps = '<ol class="steps"><li>Download the script (it holds this box\'s address, a token and the fingerprint of ' +
      'this box\'s certificate).</li><li>Copy it to each domain controller.</li><li>In an administrator PowerShell there, run:' +
      '<div class="mono code">Unblock-File .\\webfilter-logons.ps1<br>powershell -ExecutionPolicy Bypass -File .\\webfilter-logons.ps1 -Install</div>' +
      '<span class="hint">Unblock-File clears the "downloaded from the internet" mark; without it, a Group Policy that ' +
      'asks for signed scripts refuses it.</span></li>' +
      '<li>It shows up here within a minute. <span class="mono">-Test</span> checks the connection, ' +
      '<span class="mono">-Uninstall</span> removes it.</li></ol><p class="hint">A box at each site? Install each box\'s ' +
      'script on every domain controller (each runs as its own task), then pick this box\'s site in ' +
      '<a href="#/settings?tab=sites">Settings, Sites</a>.</p>';
    main.innerHTML = '<div class="page-head"><h1>Logged-on users' + helpTip('users') + '</h1><div class="head-actions">' +
      (nOld ? '<label class="id-switch"><span>Show earlier sign-ins (' + esc(num(nOld)) + ')</span><input type="checkbox" class="switch" id="u-old"' +
        (showOld ? ' checked' : '') + '></label>' : '') +
      (nSites ? helpTip('other_sites') + '<label class="id-switch"><span>Show other sites (' + esc(num(nSites)) + ')' +
        '</span><input type="checkbox" class="switch" id="u-sites"' + (showSites ? ' checked' : '') + '></label>' : '') + '</div></div>' +
      card('green', 'users', 'People', '<div class="card-body flush">' + people + '</div>',
        '<span class="muted small">' + esc(num(nNow)) + ' now</span>') +
      (rows ? '<div class="u-gap"></div>' + card('purple', 'server', 'Servers and service accounts', '<div class="card-body flush"><div class="table-wrap"><table>' +
        '<thead><tr><th>Device</th><th>What</th><th>Who signed in there</th><th>Policy</th></tr></thead><tbody>' + rows +
        '</tbody></table></div></div>', null, 'servers') : '') +
      '<div class="grid three u-setup">' +
      card('blue', 'server', 'Domain controllers', '<div class="card-body">' + dcs + steps +
        '<div class="btn-row"><a class="btn" href="/api/users/script" download>' + icon('download') + 'Download the script</a>' +
        '<button type="button" class="btn ghost" id="u-token">' + icon('refresh') + 'New token</button></div>' +
        (setup.pin ? '' : '<p class="form-error">Cannot read this box\'s certificate, so the script cannot be made.</p>') +
        '<p class="hint">Reports go to <span class="mono">' + esc(setup.box) + '</span>. Use an address the domain ' +
        'controllers can reach.</p></div>', null, 'users_dc') +
      card('amber', 'lock', 'Service accounts', '<div class="card-body"><p class="muted">One per line, * for any ' +
        'characters (svc-*). Accounts that sign in everywhere (LDAP binds, backups): they are shown under the person ' +
        'signed in at that device and never take their place or choose their policy. Azure AD Connect (MSOL_…) is ' +
        'always a service account.</p><textarea id="u-ignore" rows="5" ' +
        'class="mono" spellcheck="false">' + esc(d.ignore.join('\n')) + '</textarea><div class="btn-row">' +
        '<button type="button" class="btn" id="u-save">' + icon('check') + 'Save</button><span class="save-msg" id="u-msg">' +
        '</span></div></div>') +
      card('purple', 'server', 'Servers (shared sign-ins)', '<div class="card-body"><p class="muted">One per line: an address (192.0.2.20), a ' +
        'subnet, a device name (* for any characters: EXCH*) or a network card (MAC address: what "What it is: Server" on ' +
        'a device adds, on this page or on Devices). Machines many people sign in through: mail, remote desktop, ' +
        'a firewall checking VPN users. Their sign-ins are listed there, but none of them becomes the person at the server, ' +
        'so it never takes their policy. It is still filtered, with the default policy (or a policy group by device name).</p>' +
        '<textarea id="u-servers" rows="4" class="mono" spellcheck="false">' + esc((d.server_list || []).join('\n')) + '</textarea>' +
        '<div class="btn-row"><button type="button" class="btn" id="u-srv-save">' + icon('check') + 'Save</button>' +
        '<span class="save-msg" id="u-srv-msg"></span></div></div>', null, 'servers') + '</div>' +
      '<p class="hint">Each domain controller sends who signed in at which address (logon and Kerberos events). Nothing ' +
      'is installed on the PCs and no password is kept on this box. A sign-in is shown as current for ' + esc(d.ttl / 3600) +
      ' hours, or until someone else signs in at that address.</p>';
    drawRows();
    const fi = document.getElementById('u-find');
    if (fi) fi.addEventListener('input', function () { find = fi.value.trim(); drawRows(); });
    const old = document.getElementById('u-old');
    if (old) old.addEventListener('change', function () { showOld = old.checked; draw(); });
    const st = document.getElementById('u-sites');
    if (st) st.addEventListener('change', function () { showSites = st.checked; draw(); });
    document.getElementById('u-token').addEventListener('click', async function () {
      if (!confirm('Make a new token? Scripts already installed stop reporting until you download the script again and ' +
        'install it on each domain controller.')) return;
      try { await api('/api/users/token', { method: 'POST' }); } catch (e) { alert(e.message); }
      draw();
    });
    document.getElementById('u-srv-save').addEventListener('click', async function () {
      const m = document.getElementById('u-srv-msg');
      try {
        await api('/api/users/servers', { method: 'PUT', body: { servers: document.getElementById('u-servers').value.split('\n') } });
        await draw();
        const m2 = document.getElementById('u-srv-msg'); m2.textContent = 'Saved.'; m2.className = 'save-msg ok';
      } catch (e) { m.textContent = e.message; m.className = 'save-msg bad'; }
    });
    document.getElementById('u-save').addEventListener('click', async function () {
      const m = document.getElementById('u-msg');
      try {
        await api('/api/users/ignore', { method: 'PUT', body: { ignore: document.getElementById('u-ignore').value.split('\n') } });
        m.textContent = 'Saved.'; m.className = 'save-msg ok';
      } catch (e) { m.textContent = e.message; m.className = 'save-msg bad'; }
    });
    main.querySelectorAll('[data-forget]').forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!confirm('Forget ' + b.dataset.forget + '? If its script is still installed, it shows up again at its next report.')) return;
        try { await api('/api/users/dcs/' + encodeURIComponent(b.dataset.forget), { method: 'DELETE' }); } catch (e) { alert(e.message); }
        draw();
      });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Logged-on users</h1></div><p class="muted">Loading…</p>';
  await draw();
  timer = setInterval(function () { if (!main.contains(document.activeElement) || document.activeElement === document.body) draw(); }, 30000);
}

// ---- reports (long-term history, see wsaweb/history.py) ----
const REPORT_RANGES = [[1, '24 hours'], [7, '7 days'], [30, '30 days'], [90, '90 days'], [365, 'A year']];
async function reportsPage(main) {
  const f = { days: 7, client: '', user: '', site: '', category: '', only: '' };
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  Object.keys(f).forEach(function (k) { if (q.get(k)) f[k] = k === 'days' ? (parseInt(q.get(k), 10) || 7) : q.get(k); });
  function query() {
    return Object.keys(f).filter(function (k) { return f[k]; }).map(function (k) {
      return k + '=' + encodeURIComponent(f[k]);
    }).join('&');
  }
  function set(k, v) {
    f[k] = v;
    history.replaceState(null, '', '#/reports?' + query());
    window.scrollTo(0, 0);
    draw();
  }
  async function draw() {
    let r;
    try { r = await api('/api/history?' + query()); } catch (e) {
      main.innerHTML = '<div class="page-head"><h1>Reports</h1></div><p class="form-error">' + esc(e.message) + '</p>'; return;
    }
    // even spacing: fill the buckets with no activity
    const pts = {}, step = r.step;
    r.series.forEach(function (s) { pts[s.t] = s; });
    const hours = [];
    const tz = new Date().getTimezoneOffset() * 60;
    let t0 = step === 86400 ? Math.floor((r.since - tz) / step) * step + tz : Math.floor(r.since / step) * step;
    for (let t = t0; t < r.until; t += step) hours.push(pts[t] || { t: t, lookups: 0, blocks: 0 });
    const tot = r.totals;
    const devName = function (k) { const d = r.devices.find(function (x) { return x.key === k; }); return (d && d.name) || devLabel(k); };
    const chips = [['client', 'Device', devName], ['user', 'User'], ['site', 'Site'], ['category', 'Category', catName],
      ['only', 'Showing', function (v) { return v === 'blocked' ? 'Blocked or warned' : 'Continued past a warning'; }]]
      .filter(function (c) { return f[c[0]]; }).map(function (c) {
        return '<button type="button" class="chip" data-clear="' + c[0] + '">' + esc(c[1]) + ': <b>' +
          esc(c[2] ? c[2](f[c[0]]) : f[c[0]]) + '</b>' + icon('x') + '</button>';
      }).join('');
    const range = '<div class="seg text" id="r-range">' + REPORT_RANGES.map(function (x) {
      return '<button type="button" data-days="' + x[0] + '"' + (x[0] === f.days ? ' class="on"' : '') + '>' + x[1] + '</button>';
    }).join('') + '</div>';
    const filters = '<div class="report-filters"><input id="r-site" placeholder="Site, e.g. example.com" value="' + esc(f.site) +
      '" spellcheck="false"><select id="r-only"><option value="">Everything</option><option value="blocked"' +
      (f.only === 'blocked' ? ' selected' : '') + '>Blocked or warned</option><option value="continued"' +
      (f.only === 'continued' ? ' selected' : '') + '>Continued past a warning</option></select>' + chips + '</div>';
    const n = function (v) { return num(v); };
    const card2 = function (accent, ic, title, items, fmt, nameFmt, link, help) {
      return card(accent, ic, title, '<div class="card-body">' + bars(items, fmt, nameFmt, link) + '</div>', null, help);
    };
    const pair = function (list, field) { return list.map(function (x) { return [x.key, x[field]]; }).filter(function (x) { return x[1] > 0; }); };
    main.innerHTML = '<div class="page-head"><h1>Reports' + helpTip('reports') + '</h1><div class="head-actions">' + range +
      '<a class="btn ghost" href="#/person">' + icon('user') + 'Usage for a person</a>' +
      '<a class="btn ghost" id="r-csv" href="/api/history/csv?' + esc(query()) + '" download>' + icon('download') +
      'Export CSV</a></div></div>' + filters +
      '<div class="grid stats">' +
      statCard('blue', 'globe', num(tot.lookups), 'Lookups') +
      statCard('red', 'shieldx', num(tot.blocks + tot.warns), tot.warns ? 'Blocked or warned' : 'Blocked') +
      statCard('amber', 'data', bytes(tot.bytes), 'Data (HTTPS)') +
      statCard('teal', 'monitor', num(tot.devices), tot.devices === 1 ? 'Device' : 'Devices') +
      (tot.continues ? statCard('purple', 'alert', num(tot.continues), 'Continued past a warning') : '') + '</div>' +
      '<div class="grid one">' + card('blue', 'activity', step === 86400 ? 'Activity by day' : 'Activity by hour',
        hourChart({ hours: hours, bucket_secs: step })) + '</div>' +
      '<div class="grid two">' +
      card2('teal', 'globe', 'Top sites', pair(r.sites, 'lookups'), n, null, 'rsite') +
      card2('red', 'shieldx', 'Most blocked sites', pair(r.blocked_sites, 'blocks'), n, null, 'rsite') +
      card2('green', 'monitor', 'Devices', pair(r.devices, 'lookups'), n, devName, 'rclient') +
      card2('purple', 'users', 'Users', pair(r.users, 'lookups'), n, null, 'ruser', 'users') +
      card2('red', 'tag', 'Blocked categories', r.categories.filter(function (c) { return c.blocks > 0; })
        .map(function (c) { return [c.key, c.blocks]; }), n, catName, 'rcategory') +
      card2('amber', 'data', 'Most data', pair(r.data_sites, 'bytes'), bytes, null, 'rsite') + '</div>' +
      (r.searches && r.searches.count ? '<div class="grid two">' +
        card('purple', 'search', 'Top searches', '<div class="card-body">' + bars(r.searches.top.map(function (x) {
          return [x.key, x.count]; }), n) + '</div>', esc(num(r.searches.count)) + ' in all', 'searches') +
        card('red', 'alert', 'Worrying searches', '<div class="card-body">' + (r.searches.worrying.length ?
          searchList(r.searches.worrying, true) : '<p class="empty">None in this time range.</p>') + '</div>',
          '<button type="button" class="btn ghost small-btn" id="r-watch">' + icon('pencil') + 'Watch words</button>',
          'search_watch') + '</div>' : '') +
      '<p class="hint">Activity is kept for <select id="r-keep" class="inline-select">' + [30, 90, 180, 365, 730, 1095]
        .map(function (d) { return '<option value="' + d + '"' + (d === r.keep_days ? ' selected' : '') + '>' +
          (d % 365 === 0 ? d / 365 + (d === 365 ? ' year' : ' years') : d + ' days') + '</option>'; }).join('') +
      '</select>, summed per hour' + (r.first ? ', since ' + esc(new Date(r.first * 1000).toLocaleDateString(...LOC())) : '') +
      '. New activity shows within a minute.</p>';
    sizeBars(main); sizeChart(main);
    main.querySelectorAll('#r-range [data-days]').forEach(function (b) {
      b.addEventListener('click', function () { set('days', parseInt(b.dataset.days, 10)); });
    });
    ['rsite', 'rclient', 'ruser', 'rcategory'].forEach(function (k) {
      main.querySelectorAll('[data-' + k + ']').forEach(function (b) {
        b.addEventListener('click', function () { set(k.slice(1), b.dataset[k]); });
      });
    });
    main.querySelectorAll('[data-clear]').forEach(function (b) {
      b.addEventListener('click', function () { set(b.dataset.clear, ''); });
    });
    const site = document.getElementById('r-site');
    site.addEventListener('change', function () { set('site', site.value.trim().toLowerCase()); });
    document.getElementById('r-only').addEventListener('change', function (ev) { set('only', ev.target.value); });
    const ww = document.getElementById('r-watch');
    if (ww) ww.addEventListener('click', function () { watchWords(draw); });
    document.getElementById('r-keep').addEventListener('change', async function (ev) {
      const d = parseInt(ev.target.value, 10);
      if (d < r.keep_days && !confirm('Keep activity for ' + ev.target.selectedOptions[0].textContent +
        '? Older activity is deleted within a day.')) { ev.target.value = r.keep_days; return; }
      try { await api('/api/history/keep', { method: 'PUT', body: { days: d } }); } catch (e) { alert(e.message); }
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Reports</h1></div><p class="muted">Loading…</p>';
  await draw();
}

// What counts as a worrying search: the built-in topics (each can be turned off) and the admin's own watch words.
async function watchWords(done) {
  let s;
  try { s = await api('/api/searches/settings'); } catch (e) { alert(e.message); return; }
  const bg = document.createElement('div');
  bg.id = 'watch';
  bg.innerHTML = '<div class="why-back"></div><aside class="why-panel" role="dialog" aria-label="Worrying searches"><div class="card-head">' +
    '<span class="i">' + icon('alert') + '</span><h2>Worrying searches</h2></div><div class="card-body form-grid"><p class="muted">Searches that match show on the wall screen and in alerts (set the level under Alerts), and here in Reports. ' +
    'Whole words and phrases, so “skill” never matches “kill”.</p>' +
    s.topics.map(function (t) {
      return '<label class="check-row"><input type="checkbox" data-topic="' + esc(t.key) + '"' + (t.on ? ' checked' : '') + '> <span><b>' +
        esc(t.label) + '</b> <span class="muted">(' + esc(t.examples.slice(0, 3).join(', ')) + ' and ' + (t.count - 3) +
        ' more)</span></span></label>';
    }).join('') +
    '<label class="check-row"><input type="checkbox" data-topic="own"' + (s.own_on ? ' checked' : '') + '> <b>Your watch words</b></label>' +
    '<label>Your watch words, one per line<textarea id="ww-words" class="mono" rows="6" spellcheck="false" placeholder="One word or phrase a line">' + esc(s.words.join('\n')) +
    '</textarea><span class="hint">Names of local people or places, slang the built-in lists miss.</span></label><p class="form-error" id="ww-err" hidden></p><div class="btn-row"><button type="button" class="btn" id="ww-save">' +
    icon('check') + 'Save</button><button type="button" class="btn ghost" id="ww-cancel">Cancel</button></div></div>';
  document.body.appendChild(bg);
  const close = function () { bg.remove(); };
  bg.querySelector('.why-back').addEventListener('click', close);
  bg.querySelector('#ww-cancel').addEventListener('click', close);
  bg.querySelector('#ww-save').addEventListener('click', async function () {
    const off = [];
    bg.querySelectorAll('[data-topic]').forEach(function (c) { if (!c.checked) off.push(c.dataset.topic); });
    const words = bg.querySelector('#ww-words').value.split('\n').map(function (w) { return w.trim(); }).filter(Boolean);
    try {
      await api('/api/searches/settings', { method: 'PUT', body: { words: words, off: off } });
      close(); done();
    } catch (e) { const er = bg.querySelector('#ww-err'); er.textContent = e.message; er.hidden = false; }
  });
}

// ---- backup: settings to a file and back, the daily backups kept on the box, the previous version ----
async function backupPage(main) {
  let s;
  const KIND = { auto: 'Daily', 'before-restore': 'Before a restore' };
  function draw() {
    const root = document.getElementById('bk-root');
    if (!root) return;
    const kept = s.backups.length ? '<div class="table-wrap"><table><thead><tr><th>Made</th><th>What</th><th class="num">Size</th><th></th></tr></thead><tbody>' +
      s.backups.map(function (b) {
        const id = b.kind + '-' + b.id;
        return '<tr><td>' + esc(when(b.created)) + '</td><td>' + esc(KIND[b.kind] || b.kind) + '</td><td class="num">' + esc(bytes(b.size)) +
          '</td><td class="actions"><a class="btn ghost small-btn" href="/api/backup/file/' + encodeURIComponent(b.file) + '" download>' +
          icon('download') + 'Download</a><button type="button" class="btn ghost small-btn" data-restore="' + esc(id) + '" data-when="' +
          esc(when(b.created)) + '">' + icon('undo') + 'Restore</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="muted pad">None yet. The first one is made tonight.</p>';
    root.innerHTML = '<div class="stack"><div class="grid two">' +
      card('blue', 'download', 'Download a backup', '<div class="card-body form-grid">' +
        '<p>Everything you set up here, in one file: policy, category lists, devices\' names, users, wall screen, intrusion ' +
        'detection, the assistant and the web certificate.</p>' +
        '<label>Passphrase<input type="password" id="bk-pw" autocomplete="new-password" placeholder="Recommended (at least 8 characters)"></label>' +
        '<p class="hint">The file holds secrets (the certificate\'s key, API keys). With a passphrase it is encrypted, and the ' +
        'passphrase is needed to restore it. It is not stored anywhere.</p>' +
        '<div class="btn-row"><button type="button" class="btn" id="bk-dl">' + icon('download') + 'Download</button></div>' +
        '<p class="form-error" id="bk-dl-err" hidden></p></div>', null, 'backup') +
      card('purple', 'upload', 'Restore', '<div class="card-body form-grid">' +
        '<p>Put saved settings back, on this box or on a replacement. The current settings are saved first (under Kept on the box).</p>' +
        '<label>Backup file<input type="file" id="bk-file"></label>' +
        '<label>Passphrase<input type="password" id="bk-rpw" autocomplete="off" placeholder="If it was encrypted"></label>' +
        '<p class="hint">Not restored, because they belong to this box: the bridge ports, the bypass hardware, Sites membership ' +
        'and the block page\'s address.</p>' +
        '<div class="btn-row"><button type="button" class="btn" id="bk-restore">' + icon('upload') + 'Restore</button></div>' +
        '<p class="form-error" id="bk-r-err" hidden></p><p class="form-ok" id="bk-r-ok" hidden></p></div>') +
      '</div>' +
      card('green', 'archive', 'Kept on the box', kept + '<p class="hint pad">A backup of the settings is made every night and the last ' +
        '14 are kept. <button type="button" class="link-btn" id="bk-now">Make one now</button></p>') +
      '<p class="hint">Updates, and going back to an earlier version: <a href="#/settings?tab=updates">Settings, Updates</a>.</p></div>';
    wire();
  }
  function msg(id, m) { const e = document.getElementById(id); if (e) { e.textContent = m || ''; e.hidden = !m; } }
  async function load() {
    try { s = await api('/api/backup'); } catch (e) {
      document.getElementById('bk-root').innerHTML = '<p class="form-error">' + esc(e.message) + '</p>';
      return;
    }
    draw();
  }
  async function restore(body, errId) {
    msg('bk-r-err', ''); msg('bk-r-ok', ''); msg(errId, '');
    try {
      const r = await api('/api/backup/restore', { method: 'POST', body: body });
      await load();
      msg('bk-r-ok', 'Restored ' + r.restored.length + ' settings files' + (r.from_box ? ' (from ' + r.from_box + ')' : '') +
        '. The web interface restarts in a moment.');
    } catch (e) { msg(errId, e.message); }
  }
  function wire() {
    const on = function (id, ev, fn) { const el = document.getElementById(id); if (el) el.addEventListener(ev, fn); };
    on('bk-dl', 'click', async function () {
      msg('bk-dl-err', '');
      const pw = document.getElementById('bk-pw').value;
      const r = await fetch('/api/backup/download', { method: 'POST', credentials: 'same-origin',
        headers: { 'X-WSA': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ passphrase: pw }) });
      if (!r.ok) { const d = await r.json().catch(function () { return {}; }); msg('bk-dl-err', d.detail || ('Error ' + r.status)); return; }
      const name = ((r.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/) || [])[1] || 'filter-settings.tar.gz';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(await r.blob());
      a.download = name;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 10000);
      document.getElementById('bk-pw').value = '';
    });
    on('bk-restore', 'click', function () {
      const f = document.getElementById('bk-file').files[0];
      if (!f) { msg('bk-r-err', 'Choose a backup file first.'); return; }
      if (f.size > 10 * 1024 * 1024) { msg('bk-r-err', 'That file is too big for a settings backup.'); return; }
      if (!confirm('Replace the settings on this box with the ones in ' + f.name + '?')) return;
      const rd = new FileReader();
      rd.onload = function () {
        restore({ data: String(rd.result).split(',')[1] || '', passphrase: document.getElementById('bk-rpw').value }, 'bk-r-err');
      };
      rd.readAsDataURL(f);
    });
    on('bk-now', 'click', async function () {
      try { await api('/api/backup/now', { method: 'POST' }); await load(); } catch (e) { alert(e.message); }
    });
    document.querySelectorAll('[data-restore]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (confirm('Put back the settings from ' + b.dataset.when + '?')) restore({ id: b.dataset.restore }, 'bk-r-err');
      });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Backup' + helpTip('backup') + '</h1></div><div id="bk-root"><p class="muted">Loading…</p></div>';
  await load();
}

// ---- alerts by email and webhook ----
async function alertsPage(main) {
  let s;
  const LV = [['critical', 'Critical only'], ['serious', 'Serious and critical'], ['warning', 'Warnings too']];
  const SEC = [['starttls', 'STARTTLS (usually port 587)'], ['tls', 'TLS (usually port 465)'], ['none', 'None (a relay on the local network, port 25)']];
  const FMT = [['slack', 'Slack, Mattermost, Rocket.Chat'], ['discord', 'Discord'], ['json', 'Other (JSON with every detail)']];
  function opts(list, cur) {
    return list.map(function (x) { return '<option value="' + x[0] + '"' + (x[0] === cur ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join('');
  }
  function sw(id, on, title, sub) {
    return '<label class="switch-row"><span><b>' + title + '</b>' + (sub ? '<small class="muted">' + sub + '</small>' : '') + '</span>' +
      '<input type="checkbox" class="switch" id="' + id + '"' + (on ? ' checked' : '') + '></label>';
  }
  function draw() {
    const root = document.getElementById('al-root');
    if (!root) return;
    const e = s.email, w = s.webhook, last = s.last || {};
    const state = !last.time ? '' : last.ok ? '<span class="badge b-ok">Last sent ' + esc(ago(last.time).toLowerCase()) + '</span>' :
      '<span class="badge b-bad" title="' + esc(last.error || '') + '">Last send failed</span>';
    root.innerHTML = '<div class="stack">' +
      card('red', 'alert', 'What is sent', '<div class="card-body form-grid">' +
        '<p>The alerts the wall screen shows, sent when they first appear: blocked malware and phishing, intrusion alerts, ' +
        'new devices and problems with the box itself. Several at once arrive together in one message.</p>' +
        '<label>Send<select id="al-level">' + opts(LV, s.level) + '</select></label>' +
        '<p class="hint">Which category counts as critical, serious or a warning is set on the Wall screen page.</p>' +
        sw('al-resolved', s.resolved, 'Say when a box problem is fixed', 'For example when a stopped service runs again.') +
        '</div>', state, 'alerts') +
      '<div class="grid two">' +
      card('blue', 'send', 'Email', '<div class="card-body form-grid">' +
        sw('al-e-on', e.enabled, 'Send alerts by email') +
        '<label>Mail server<input id="al-host" value="' + esc(e.host) + '" placeholder="smtp.example.org" spellcheck="false"></label>' +
        '<div class="form-row"><label>Port<input id="al-port" type="number" min="1" max="65535" value="' + esc(e.port) + '"></label>' +
        '<label>Security<select id="al-sec">' + opts(SEC, e.security) + '</select></label></div>' +
        '<label>Account<input id="al-user" value="' + esc(e.user) + '" autocomplete="off" placeholder="Leave empty if the server needs no sign-in"></label>' +
        '<label>Password<input id="al-pw" type="password" autocomplete="new-password" placeholder="' +
          (e.has_password ? 'Saved (type to replace)' : '') + '"></label>' +
        '<label>From<input id="al-from" value="' + esc(e.sender) + '" placeholder="filter@example.org"></label>' +
        '<label>To<input id="al-to" value="' + esc(e.to.join(', ')) + '" placeholder="it@example.org, noc@example.org"></label>' +
        '<p class="hint">The server\'s certificate is always checked.</p>' +
        '<div class="btn-row"><button type="button" class="btn" id="al-save-e">' + icon('check') + 'Save</button>' +
        (e.enabled ? '<button type="button" class="btn ghost" id="al-test-e">' + icon('send') + 'Send a test</button>' : '') + '</div>' +
        '<p class="form-error" id="al-e-err" hidden></p><p class="form-ok" id="al-e-ok" hidden></p></div>') +
      card('purple', 'external', 'Webhook', '<div class="card-body form-grid">' +
        sw('al-w-on', w.enabled, 'Send alerts to a chat or another system') +
        '<label>Address<input id="al-url" value="' + esc(w.url) + '" placeholder="https://hooks.example.com/…" spellcheck="false"></label>' +
        '<label>Format<select id="al-fmt">' + opts(FMT, w.format) + '</select></label>' +
        '<p class="hint">Make an incoming webhook in the chat\'s settings and paste its address. HTTPS only; the certificate is checked.</p>' +
        '<div class="btn-row"><button type="button" class="btn" id="al-save-w">' + icon('check') + 'Save</button>' +
        (w.enabled ? '<button type="button" class="btn ghost" id="al-test-w">' + icon('send') + 'Send a test</button>' : '') + '</div>' +
        '<p class="form-error" id="al-w-err" hidden></p><p class="form-ok" id="al-w-ok" hidden></p></div>') +
      '</div></div>';
    wire();
  }
  function val(id) { return document.getElementById(id).value; }
  function msg(id, m) { const el = document.getElementById(id); if (el) { el.textContent = m || ''; el.hidden = !m; } }
  function body() {
    const pw = val('al-pw');
    return { level: val('al-level'), resolved: document.getElementById('al-resolved').checked,
      email: { enabled: document.getElementById('al-e-on').checked, host: val('al-host').trim(), port: Number(val('al-port')) || 587,
        security: val('al-sec'), user: val('al-user').trim(), password: pw ? pw : null, sender: val('al-from').trim(),
        to: val('al-to').split(/[,;\s]+/).filter(Boolean) },
      webhook: { enabled: document.getElementById('al-w-on').checked, url: val('al-url').trim(), format: val('al-fmt') } };
  }
  async function save(which) {
    ['al-e-err', 'al-w-err', 'al-e-ok', 'al-w-ok'].forEach(function (i) { msg(i, ''); });
    try { s = await api('/api/alerts', { method: 'PUT', body: body() }); draw(); msg('al-' + which + '-ok', 'Saved.'); }
    catch (e) { msg('al-' + which + '-err', e.message); }
  }
  async function test(which, channel) {
    msg('al-' + which + '-err', ''); msg('al-' + which + '-ok', 'Sending…');
    try { await api('/api/alerts/test', { method: 'POST', body: { channel: channel } }); msg('al-' + which + '-ok', 'Sent. Check that it arrived.'); }
    catch (e) { msg('al-' + which + '-ok', ''); msg('al-' + which + '-err', e.message); }
  }
  function wire() {
    const on = function (id, fn) { const el = document.getElementById(id); if (el) el.addEventListener('click', fn); };
    on('al-save-e', function () { save('e'); });
    on('al-save-w', function () { save('w'); });
    on('al-test-e', function () { test('e', 'email'); });
    on('al-test-w', function () { test('w', 'webhook'); });
    const sec = document.getElementById('al-sec');
    sec.addEventListener('change', function () {
      const p = document.getElementById('al-port');
      p.value = { starttls: 587, tls: 465, none: 25 }[sec.value];
    });
    ['al-level', 'al-resolved'].forEach(function (id) {
      document.getElementById(id).addEventListener('change', function () { save('e'); });
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Alerts' + helpTip('alerts') + '</h1></div><div id="al-root"><p class="muted">Loading…</p></div>' +
    '<div id="sm-root" class="sm-root"></div><div id="mg-root" class="sm-root"></div><div id="sg-root" class="sm-root"></div>';
  try { s = await api('/api/alerts'); } catch (e) { return; }
  draw();
  summaryCard(document.getElementById('sm-root'));
  managerCard(document.getElementById('mg-root'));
  siemCard(document.getElementById('sg-root'));
}

// sending events to a syslog server / SIEM (also on the Alerts page)
async function siemCard(root) {
  let s;
  function opts(list, cur) {
    return list.map(function (x) { return '<option value="' + x[0] + '"' + (x[0] === cur ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join('');
  }
  const WHICH = [['off', 'Off'], ['blocked', 'Blocked only'], ['all', 'All']];
  function draw(note) {
    if (!root.isConnected) return;
    const st = s.status || {};
    const badge = !s.enabled ? '<span class="badge b-plain">Off</span>' : st.time && !st.ok
      ? '<span class="badge b-bad" title="' + esc(st.error || '') + '">Not reaching the server</span>'
      : '<span class="badge b-ok">' + (st.sent ? esc(num(st.sent)) + ' sent' : 'On') + '</span>';
    root.innerHTML = card('purple', 'server', 'Syslog / SIEM', '<div class="card-body form-grid">' +
      '<p>Send the filter\'s events to a syslog server or SIEM as they happen (Graylog, Wazuh, Splunk, Elastic, QRadar…).</p>' +
      '<label class="switch-row"><span><b>Send events</b></span><input type="checkbox" class="switch" id="sg-on"' + (s.enabled ? ' checked' : '') + '></label>' +
      '<div class="form-row"><label>Server<input id="sg-host" value="' + esc(s.host) + '" placeholder="siem.example.org" spellcheck="false"></label>' +
      '<div class="sm-at"><label>Port<input id="sg-port" type="number" min="1" max="65535" value="' + esc(s.port) + '"></label>' +
      '<label>Over<select id="sg-tr">' + opts([['udp', 'UDP'], ['tcp', 'TCP'], ['tls', 'TLS']], s.transport) + '</select></label></div></div>' +
      '<label>Format<select id="sg-fmt">' + opts([['rfc5424', 'Syslog (RFC 5424) with the event as JSON'], ['cef', 'CEF (ArcSight, QRadar…)'],
        ['ecs', 'JSON lines with Elastic field names, ECS (Elastic, Logstash, Fluent Bit, Vector, OpenSearch…)'], ['gelf', 'GELF (Graylog)']], s.format) + '</select></label>' +
      '<p class="hint" id="sg-fmt-hint"></p>' +
      '<p class="hint" id="sg-kit"' + (s.format === 'ecs' ? '' : ' hidden') + '>For Elastic: ' +
        '<a href="/api/siem/kit/logstash.conf" download>' + icon('download') + 'Logstash setup</a> (port 5514, into the data stream ' +
        '<span class="mono">logs-cynthology_webfilter-default</span>) and ' +
        '<a href="/api/siem/kit/kibana-dashboard.ndjson" download>' + icon('download') + 'Kibana dashboard</a> ' +
        '(Kibana 8.15 or newer: Stack Management, Saved objects, Import).</p>' +
      '<label id="sg-ca-l"' + (s.transport === 'tls' ? '' : ' hidden') + '>CA certificate (optional)<textarea id="sg-ca" rows="3" class="mono" spellcheck="false" ' +
        'placeholder="-----BEGIN CERTIFICATE----- … (empty: the usual trusted authorities)">' + esc(s.ca) + '</textarea></label>' +
      '<div class="sg-src"><label>Lookups<select id="sg-dns">' + opts(WHICH, s.dns) + '</select></label>' +
      '<label>Connections<select id="sg-flows">' + opts(WHICH, s.flows) + '</select></label>' +
      '<label class="check"><input type="checkbox" id="sg-ids"' + (s.ids ? ' checked' : '') + '> Intrusion alerts</label>' +
      '<label class="check"><input type="checkbox" id="sg-admin"' + (s.admin ? ' checked' : '') + '> Admin log</label></div>' +
      '<p class="hint">Sending starts with new events. With TLS the server\'s certificate is always checked. "All" lookups can be ' +
        'many messages a second on a busy network.</p>' +
      '<div class="btn-row"><button type="button" class="btn" id="sg-save">' + icon('check') + 'Save</button>' +
      (s.host ? '<button type="button" class="btn ghost" id="sg-test">' + icon('send') + 'Send a test</button>' : '') + '</div>' +
      '<p class="form-error" id="sg-err" hidden></p><p class="form-ok" id="sg-ok"' + (note ? '' : ' hidden') + '>' + esc(note || '') + '</p></div>',
      badge, 'siem');
    const $ = function (id) { return document.getElementById(id); };
    function msg(ok, err) { $('sg-ok').textContent = ok || ''; $('sg-ok').hidden = !ok; $('sg-err').textContent = err || ''; $('sg-err').hidden = !err; }
    const HINT = {
      rfc5424: 'Any syslog server. The event is the JSON after the header.',
      cef: 'For SIEMs that read CEF (ArcSight, QRadar, Splunk with the CEF add-on…).',
      ecs: 'One JSON object per line, with Elastic Common Schema field names, so the events line up with your other sources.',
      gelf: 'For a Graylog GELF input (UDP or TCP; usually port 12201).'
    };
    function fmtHint() { $('sg-fmt-hint').textContent = HINT[$('sg-fmt').value] || ''; $('sg-kit').hidden = $('sg-fmt').value !== 'ecs'; }
    fmtHint();
    // the usual port for each format (unless one of your own was typed): syslog 514 / 6514 with TLS, the Logstash
    // setup's 5514, GELF 12201
    function usualPort() {
      if (['514', '6514', '5514', '12201'].indexOf($('sg-port').value) < 0) return;
      const f = $('sg-fmt').value;
      $('sg-port').value = f === 'gelf' ? 12201 : f === 'ecs' ? 5514 : $('sg-tr').value === 'tls' ? 6514 : 514;
    }
    $('sg-fmt').addEventListener('change', function () { fmtHint(); usualPort(); });
    $('sg-tr').addEventListener('change', function () { $('sg-ca-l').hidden = this.value !== 'tls'; usualPort(); });
    $('sg-save').addEventListener('click', async function () {
      try {
        s = await api('/api/siem', { method: 'PUT', body: { enabled: $('sg-on').checked, host: $('sg-host').value.trim(),
          port: Number($('sg-port').value) || 514, transport: $('sg-tr').value, format: $('sg-fmt').value, ca: $('sg-ca').value,
          dns: $('sg-dns').value, flows: $('sg-flows').value, ids: $('sg-ids').checked, admin: $('sg-admin').checked } });
        draw('Saved.');
      } catch (e) { msg('', e.message); }
    });
    if ($('sg-test')) $('sg-test').addEventListener('click', async function () {
      msg('Sending…');
      try {
        const r = await api('/api/siem/test', { method: 'POST' });
        msg(r.udp ? 'Sent over UDP (no answer comes back): check that it arrived.' : 'Sent. Check that it arrived.');
      } catch (e) { msg('', e.message); }
    });
  }
  try { s = await api('/api/siem'); } catch (e) { return; }
  draw();
}

// the summary report by email (on the Alerts page: it uses the same mail server)
async function summaryCard(root) {
  const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
  let s;
  function hourName(h) { return String(h).padStart(2, '0') + ':00'; }
  function draw(note) {
    if (!root.isConnected) return;
    const last = s.last || {};
    const state = !s.enabled ? '<span class="badge b-plain">Off</span>' : last.time && !last.ok
      ? '<span class="badge b-bad" title="' + esc(last.error || '') + '">Last send failed</span>'
      : '<span class="badge b-ok">Next: ' + esc(new Date(s.next * 1000).toLocaleString(...LOC({ weekday: 'short', day: 'numeric', month: 'short',
        hour: '2-digit', minute: '2-digit' }))) + '</span>';
    root.innerHTML = card('teal', 'chart', 'Summary report by email', '<div class="card-body form-grid">' +
      '<p>A short digest of what the filter did: lookups and blocks compared with the period before, the most blocked ' +
      'categories, sites and devices, what changed (new devices, apps seen for the first time, settings changed and by whom), ' +
      'failed sign-ins, waiting access requests and anything not running.</p>' +
      (s.mail_ready ? '' : '<p class="form-error">Set up the mail server under Email above first.</p>') +
      '<label class="switch-row"><span><b>Send a summary report</b></span><input type="checkbox" class="switch" id="sm-on"' +
        (s.enabled ? ' checked' : '') + '></label>' +
      '<div class="form-row sm-when"><label>How often<select id="sm-every"><option value="weekly"' + (s.every === 'weekly' ? ' selected' : '') +
        '>Weekly</option><option value="daily"' + (s.every === 'daily' ? ' selected' : '') + '>Daily</option></select></label>' +
      '<div class="sm-at"><label id="sm-day-l"' + (s.every === 'daily' ? ' hidden' : '') + '>On<select id="sm-day">' + DAYS.map(function (d, i) {
        return '<option value="' + i + '"' + (i === s.weekday ? ' selected' : '') + '>' + d + '</option>'; }).join('') + '</select></label>' +
      '<label>At<select id="sm-hour">' + Array.from({ length: 24 }, function (_, h) {
        return '<option value="' + h + '"' + (h === s.hour ? ' selected' : '') + '>' + hourName(h) + '</option>'; }).join('') + '</select></label></div></div>' +
      '<label>To<input id="sm-to" value="' + esc(s.to.join(', ')) + '" placeholder="' +
        esc(s.alert_recipients.length ? 'Same as the alerts: ' + s.alert_recipients.join(', ') : 'it@example.org') + '"></label>' +
      '<div class="btn-row"><button type="button" class="btn" id="sm-save">' + icon('check') + 'Save</button>' +
      '<button type="button" class="btn ghost" id="sm-preview">' + icon('search') + 'Preview</button>' +
      (s.mail_ready ? '<button type="button" class="btn ghost" id="sm-send">' + icon('send') + 'Send one now</button>' : '') + '</div>' +
      '<p class="form-error" id="sm-err" hidden></p><p class="form-ok" id="sm-ok"' + (note ? '' : ' hidden') + '>' + esc(note || '') + '</p>' +
      '<pre class="sm-preview" id="sm-text" hidden></pre></div>', state, 'summary');
    const $ = function (id) { return document.getElementById(id); };
    function msg(okText, errText) { $('sm-ok').textContent = okText || ''; $('sm-ok').hidden = !okText; $('sm-err').textContent = errText || ''; $('sm-err').hidden = !errText; }
    $('sm-every').addEventListener('change', function () { $('sm-day-l').hidden = this.value === 'daily'; });
    $('sm-save').addEventListener('click', async function () {
      try {
        s = await api('/api/summary', { method: 'PUT', body: { enabled: $('sm-on').checked, every: $('sm-every').value,
          weekday: Number($('sm-day').value), hour: Number($('sm-hour').value), to: $('sm-to').value.split(/[,;\s]+/).filter(Boolean) } });
        draw('Saved.');
      } catch (e) { msg('', e.message); }
    });
    $('sm-preview').addEventListener('click', async function () {
      try { const p = await api('/api/summary/preview'); $('sm-text').textContent = 'Subject: ' + p.subject + '\n\n' + p.text; $('sm-text').hidden = false; }
      catch (e) { msg('', e.message); }
    });
    if ($('sm-send')) $('sm-send').addEventListener('click', async function () {
      msg('Sending…');
      try { await api('/api/summary/send', { method: 'POST' }); msg('Sent. Check that it arrived.'); } catch (e) { msg('', e.message); }
    });
  }
  try { s = await api('/api/summary'); } catch (e) { return; }
  draw();
}

// the monthly summary for managers: plain words, last month
async function managerCard(root) {
  let s;
  function draw(note) {
    if (!root.isConnected) return;
    const last = s.last || {};
    const state = !s.enabled ? '<span class="badge b-plain">Off</span>' : last.time && !last.ok
      ? '<span class="badge b-bad" title="' + esc(last.error || '') + '">Last send failed</span>'
      : '<span class="badge b-ok">Next: ' + esc(new Date(s.next * 1000).toLocaleString(...LOC({ day: 'numeric', month: 'short',
        hour: '2-digit', minute: '2-digit' }))) + '</span>';
    root.innerHTML = card('purple', 'message', 'Monthly summary for managers', '<div class="card-body form-grid">' +
      '<p>Once a month, in plain words, for owners and managers: what the filter stopped last month, the devices worth a ' +
      'look, how staff requests were answered and whether the filter itself is working. No jargon, no tables.</p>' +
      (s.mail_ready ? '' : '<p class="form-error">Set up the mail server under Email above first.</p>') +
      '<label class="switch-row"><span><b>Send the monthly summary</b></span><input type="checkbox" class="switch" id="mg-on"' +
        (s.enabled ? ' checked' : '') + '></label>' +
      '<div class="form-row sm-when"><div class="sm-at"><label>On day<select id="mg-day">' + Array.from({ length: 28 }, function (_, i) {
        return '<option value="' + (i + 1) + '"' + (i + 1 === s.day ? ' selected' : '') + '>' + (i + 1) + '</option>'; }).join('') +
      '</select></label><label>At<select id="mg-hour">' + Array.from({ length: 24 }, function (_, h) {
        return '<option value="' + h + '"' + (h === s.hour ? ' selected' : '') + '>' + String(h).padStart(2, '0') + ':00</option>'; }).join('') +
      '</select></label></div></div>' +
      '<label>To<input id="mg-to" value="' + esc(s.to.join(', ')) + '" placeholder="' +
        esc(s.alert_recipients.length ? 'Same as the alerts: ' + s.alert_recipients.join(', ') : 'manager@example.org') + '"></label>' +
      '<div class="btn-row"><button type="button" class="btn" id="mg-save">' + icon('check') + 'Save</button>' +
      '<button type="button" class="btn ghost" id="mg-preview">' + icon('search') + 'Preview this month so far</button>' +
      (s.mail_ready ? '<button type="button" class="btn ghost" id="mg-send">' + icon('send') + 'Send last month’s now</button>' : '') + '</div>' +
      '<p class="form-error" id="mg-err" hidden></p><p class="form-ok" id="mg-ok"' + (note ? '' : ' hidden') + '>' + esc(note || '') + '</p>' +
      '<pre class="sm-preview" id="mg-text" hidden></pre></div>', state, 'manager_report');
    const $ = function (id) { return document.getElementById(id); };
    function msg(okText, errText) { $('mg-ok').textContent = okText || ''; $('mg-ok').hidden = !okText; $('mg-err').textContent = errText || ''; $('mg-err').hidden = !errText; }
    $('mg-save').addEventListener('click', async function () {
      try {
        s = await api('/api/manager-report', { method: 'PUT', body: { enabled: $('mg-on').checked, day: Number($('mg-day').value),
          hour: Number($('mg-hour').value), to: $('mg-to').value.split(/[,;\s]+/).filter(Boolean) } });
        draw('Saved.');
      } catch (e) { msg('', e.message); }
    });
    $('mg-preview').addEventListener('click', async function () {
      try { const p = await api('/api/manager-report/preview?this_month=1'); $('mg-text').textContent = 'Subject: ' + p.subject + '\n\n' + p.text; $('mg-text').hidden = false; }
      catch (e) { msg('', e.message); }
    });
    if ($('mg-send')) $('mg-send').addEventListener('click', async function () {
      msg('Sending…');
      try { await api('/api/manager-report/send', { method: 'POST' }); msg('Sent. Check that it arrived.'); } catch (e) { msg('', e.message); }
    });
  }
  try { s = await api('/api/manager-report'); } catch (e) { return; }
  draw();
}

// ---- go live: what blocking would stop, per policy group, with Allow buttons ----
async function wouldCard(root) {
  if (!root) return;
  let w;
  try { w = await api('/api/golive/would?hours=24'); } catch (e) { return; }
  if (!document.body.contains(root)) return;
  if (w.mode === 'block' && !w.groups.length) { root.innerHTML = ''; return; }
  const admin = ME.role === 'admin';
  const verb = w.mode === 'warn' ? 'got the warning page' : 'would have been blocked';
  const body = w.groups.length ? w.groups.map(function (g) {
    return '<div class="wb-group"><h3>' + esc(g.group || 'No group') + ' <span class="muted small">' + g.total + ' ' +
      (g.total === 1 ? 'lookup' : 'lookups') + ' · ' + g.devices + ' ' + (g.devices === 1 ? 'device' : 'devices') + ' · ' + g.sites_total + ' ' +
      (g.sites_total === 1 ? 'site' : 'sites') + '</span></h3><div class="table-wrap"><table><thead><tr><th>Site</th><th>Category</th>' +
      '<th class="num">Devices</th><th class="num">Lookups</th><th>Last</th>' + (admin ? '<th></th>' : '') + '</tr></thead><tbody>' +
      g.sites.map(function (x) {
        return '<tr><td class="mono">' + esc(x.site) + '</td><td>' + (x.category ? '<span class="badge ' + (x.threat ? 'b-bad' : 'b-info') + '">' +
          esc(catName(x.category)) + '</span>' : '') + '</td><td class="num">' + x.devices + '</td><td class="num">' + x.count + '</td><td>' +
          esc(ago(x.last)) + '</td>' + (admin ? '<td class="right">' + (x.threat ? '<span class="muted small">Keep blocked</span>' :
          '<button type="button" class="btn ghost small" data-wb-group="' + esc(g.group) + '" data-wb-site="' + esc(x.site) + '">' +
          icon('check') + 'Allow</button>') + '</td>' : '') + '</tr>';
      }).join('') + '</tbody></table></div>' + (g.sites_total > g.sites.length ? '<p class="hint">The ' + g.sites.length +
      ' sites on the most devices. <a href="#/activity?action=audit">See all in Activity</a></p>' : '') + '</div>';
  }).join('') : '<p class="empty">Nothing ' + verb + ' in the last 24 hours.</p>';
  root.innerHTML = card('amber', 'ban', 'What blocking would stop', '<div class="card-body"><p class="muted">Sites that ' + verb +
    ' in the last 24 hours, per policy group. Allow what people need for work before switching to Block: it goes on that group’s ' +
    'Always allow list.</p>' + body + '<p class="form-error" id="wb-err" hidden></p></div>',
    '<span class="badge b-plain">Last 24 h</span>', 'golive');
  root.querySelectorAll('[data-wb-site]').forEach(function (b) {
    b.addEventListener('click', async function () {
      const err = document.getElementById('wb-err');
      err.hidden = true; b.disabled = true;
      try {
        await api('/api/golive/allow', { method: 'POST', body: { group: b.dataset.wbGroup, site: b.dataset.wbSite }, busy: 'Allowing…' });
        b.outerHTML = '<span class="badge b-ok">' + icon('check') + 'Allowed</span>';
      } catch (e) { err.textContent = e.message; err.hidden = false; b.disabled = false; }
    });
  });
}

// ---- access requests from the block page ----
function setRequestCount(n) {
  const el = document.getElementById('req-count');
  if (!el) return;
  el.textContent = n > 99 ? '99+' : String(n);
  el.hidden = !n;
}
async function requestsPage(main) {
  let s, groups = [], okNote = '';
  const STATUS = { allowed: ['Allowed', 'b-ok'], declined: ['Declined', 'b-bad'], pending: ['Waiting', 'b-warn'] };
  function devCell(r) {
    return devLink(r.client) + (r.user ? '<div class="muted small">' + esc(r.user) + '</div>' : '');
  }
  function pendingCard(r) {
    const gopts = groups.map(function (g) {
      return '<option' + (g === r.group ? ' selected' : '') + '>' + esc(g) + '</option>';
    }).join('');
    return '<li class="req"><input type="checkbox" class="req-pick" data-pick="' + esc(r.id) + '" aria-label="Select ' + esc(r.site) + '">' +
      '<div class="req-main"><div class="req-site">' + esc(r.site) +
      (r.category ? ' <span class="badge b-info">' + esc(catName(r.category)) + '</span>' : '') + '</div>' +
      '<div class="req-who">' + (r.who ? '<b>' + esc(r.who) + '</b> · ' : '') + devLink(r.client) +
      (r.user ? ' · ' + esc(r.user) : '') + ' · <span class="muted">' + esc(ago(r.t)) + '</span></div>' +
      '<blockquote>' + esc(r.why) + '</blockquote>' +
      (r.from ? '<p class="muted small req-from">' + icon('info') + 'Was sent here by <b>' + esc(r.from) + '</b></p>' : '') +
      ((r.redirects || []).length ? '<div class="req-also"><span class="muted small">' + esc(r.site) + ' sends people to ' +
        (r.redirects.length === 1 ? 'another site' : 'other sites') + '. Without ' + (r.redirects.length === 1 ? 'it' : 'them') +
        ', the allowed site just ends on a block page:</span>' + r.redirects.map(function (x) {
          return '<label class="check-row"><input type="checkbox" data-also="' + esc(r.id) + '" value="' + esc(x) + '" checked> Also allow <b>' +
            esc(x) + '</b></label>';
        }).join('') + '</div>' : '') +
      ((r.needs || []).length ? '<div class="req-also"><span class="muted small">Its pages also asked for ' + (r.needs.length === 1 ?
        'this name, which was blocked' : 'these names, which were blocked') + ' (What it needed):</span>' + r.needs.map(function (x) {
          return '<label class="check-row"><input type="checkbox" data-also="' + esc(r.id) + '" value="' + esc(x) + '" checked> Also allow <b>' +
            esc(x) + '</b></label>';
        }).join('') + '</div>' : '') + '</div>' +
      '<div class="req-act"><label class="muted small">Allow for<select data-group="' + esc(r.id) + '">' + gopts + '</select></label>' +
      '<label class="muted small">How long' + spanSelect('data-span="' + esc(r.id) + '"') + '</label>' +
      '<div class="btn-row"><button type="button" class="btn" data-allow="' + esc(r.id) + '">' + icon('check') + 'Allow</button>' +
      '<button type="button" class="btn ghost" data-decline="' + esc(r.id) + '">' + icon('x') + 'Decline</button></div></div></li>';
  }
  function bulkBar(pend) {
    if (pend.length < 2) return '';
    return '<div class="req-bulk"><label class="check"><input type="checkbox" id="rq-all"> <span id="rq-n">Select all</span></label>' +
      '<span class="req-bulk-act"><label class="muted small">How long' + spanSelect('id="rq-span"') + '</label>' +
      '<button type="button" class="btn small-btn" id="rq-ballow" disabled>' + icon('check') + 'Allow selected</button>' +
      '<button type="button" class="btn ghost small-btn" id="rq-bdecline" disabled>' + icon('x') + 'Decline selected</button></span>' +
      '<span class="req-bulk-opts"><label class="check muted small"><input type="checkbox" id="rq-same"> Also the other waiting requests for these sites</label>' +
      '<label class="check muted small"><input type="checkbox" id="rq-remember"> When declining: always decline new requests for these sites</label></span>' +
      '<p class="muted small req-bulk-note">Each is allowed for its own policy group.</p></div>';
  }
  function autoCard() {
    const a = s.auto_decline || [];
    if (!a.length) return '';
    return card('red', 'x', 'Always declined', '<div class="pad"><p class="muted small">New requests for these sites are declined at once, ' +
      'and the block page offers no form for them.</p><ul class="chips">' + a.map(function (x) {
        return '<li class="chip">' + esc(x) + '<button type="button" class="icon-btn small" data-unauto="' + esc(x) + '" title="Remove" aria-label="Remove ' +
          esc(x) + '">' + icon('x') + '</button></li>';
      }).join('') + '</ul></div>', null, 'requests');
  }
  function draw() {
    const root = document.getElementById('rq-root');
    if (!root) return;
    const pend = s.items.filter(function (r) { return r.status === 'pending'; });
    const done = s.items.filter(function (r) { return r.status !== 'pending'; });
    setRequestCount(pend.length);
    root.innerHTML = '<div class="stack">' +
      card('blue', 'inbox', 'Waiting for an answer', (pend.length ? bulkBar(pend) + '<ul class="req-list">' + pend.map(pendingCard).join('') + '</ul>'
        : '<p class="empty">Nothing waiting. When someone asks for a blocked site from the block page, it shows up here.</p>') +
        '<p class="form-error pad" id="rq-err" hidden></p>' + (okNote ? '<p class="form-ok pad">' + icon('check') + esc(okNote) + '</p>' : ''),
        '<label class="switch-row inline"><span class="muted small">Offer the form on the block page</span><input type="checkbox" ' +
        'class="switch" id="rq-on"' + (s.enabled ? ' checked' : '') + '></label>', 'requests') +
      card('green', 'list', 'Answered', done.length ? '<div class="table-wrap"><table><thead><tr><th>Asked</th><th>Site</th><th>Device</th>' +
        '<th>Who and why</th><th>Answer</th></tr></thead><tbody>' + done.map(function (r) {
          const st = STATUS[r.status];
          return '<tr><td>' + esc(when(r.t)) + '</td><td>' + esc(r.site) + '</td><td>' + devCell(r) + '</td><td class="wrap">' +
            (r.who ? '<b>' + esc(r.who) + ':</b> ' : '') + esc(r.why) + '</td><td><span class="badge ' + st[1] + '">' + st[0] +
            '</span><div class="muted small">' + esc(r.by || '') + (r.allowed_for ? ' · for ' + esc(r.allowed_for) : '') +
            (r.also && r.also.length ? ' · also ' + esc(r.also.join(', ')) : '') +
            (r.until ? ' · ' + esc(untilText(r.until)) : '') + '</div></td></tr>';
        }).join('') + '</tbody></table></div>' : '<p class="empty">None yet.</p>') + autoCard() + '</div>';
    okNote = '';
    wire();
  }
  async function load() {
    try {
      s = await api('/api/requests');
      groups = (await api('/api/policy')).groups.map(function (g) { return g.name; });
    } catch (e) { return; }
    draw();
  }
  function err(m) { const e = document.getElementById('rq-err'); if (e) { e.textContent = m || ''; e.hidden = !m; } }
  async function decide(id, decision) {
    err('');
    const sel = document.querySelector('[data-group="' + id + '"]');
    const sp = document.querySelector('[data-span="' + id + '"]');
    const also = decision !== 'allow' ? [] : Array.prototype.slice.call(document.querySelectorAll('[data-also="' + id + '"]:checked'))
      .map(function (x) { return x.value; });
    try {
      await api('/api/requests/' + encodeURIComponent(id), { method: 'POST',
        body: { decision: decision, group: decision === 'allow' && sel ? sel.value : '', span: decision === 'allow' && sp ? sp.value : '',
          also: also } });
      await load();
    } catch (e) { err(e.message); }
  }
  // (a note from the last bulk answer shows once)
  function picked() {
    return Array.prototype.map.call(document.querySelectorAll('[data-pick]:checked'), function (x) { return x.dataset.pick; });
  }
  function count() {
    const n = picked().length, all = document.querySelectorAll('[data-pick]').length;
    const lab = document.getElementById('rq-n'); if (!lab) return;
    lab.textContent = n ? n + ' selected' : 'Select all';
    document.getElementById('rq-all').checked = n === all; document.getElementById('rq-all').indeterminate = n > 0 && n < all;
    document.getElementById('rq-ballow').disabled = document.getElementById('rq-bdecline').disabled = !n;
  }
  async function bulk(decision) {
    err('');
    const ids = picked(), same = document.getElementById('rq-same').checked, remember = document.getElementById('rq-remember').checked;
    if (decision === 'decline' && remember && !confirm('Decline these, and every new request for the same sites from now on?')) return;
    try {
      const r = await api('/api/requests/bulk', { method: 'POST', body: { ids: ids, decision: decision, span: document.getElementById('rq-span').value,
        same_site: same, remember: decision === 'decline' && remember } });
      okNote = (decision === 'allow' ? 'Allowed ' : 'Declined ') + r.answered + (r.answered === 1 ? ' request' : ' requests') +
        ' (' + r.sites.join(', ') + ').';
      await load();
    } catch (e) { err(e.message); }
  }
  function wire() {
    document.querySelectorAll('[data-pick]').forEach(function (c) { c.addEventListener('change', count); });
    const all = document.getElementById('rq-all');
    if (all) {
      all.addEventListener('change', function () { document.querySelectorAll('[data-pick]').forEach(function (c) { c.checked = all.checked; }); count(); });
      document.getElementById('rq-ballow').addEventListener('click', function () { bulk('allow'); });
      document.getElementById('rq-bdecline').addEventListener('click', function () { bulk('decline'); });
    }
    document.querySelectorAll('[data-unauto]').forEach(function (b) {
      b.addEventListener('click', async function () {
        try { s.auto_decline = (await api('/api/requests/auto-decline', { method: 'PUT', body: { sites: (s.auto_decline || []).filter(function (x) { return x !== b.dataset.unauto; }) } })).auto_decline; draw(); }
        catch (e) { err(e.message); }
      });
    });
    document.querySelectorAll('[data-allow]').forEach(function (b) {
      b.addEventListener('click', function () { b.disabled = true; decide(b.dataset.allow, 'allow'); });
    });
    document.querySelectorAll('[data-decline]').forEach(function (b) {
      b.addEventListener('click', function () { decide(b.dataset.decline, 'decline'); });
    });
    const on = document.getElementById('rq-on');
    on.addEventListener('change', async function () {
      try { s.enabled = (await api('/api/requests/settings', { method: 'PUT', body: { enabled: on.checked } })).enabled; }
      catch (e) { err(e.message); on.checked = !on.checked; }
    });
  }
  main.innerHTML = '<div class="page-head"><h1>Requests' + helpTip('requests') + '</h1></div><div id="rq-root"><p class="muted">Loading…</p></div>';
  await load();
}

// ---- one person's web use, for their manager: a reason for each view, which goes in the Admin log ----
async function personPage(main) {
  const q = new URLSearchParams(location.hash.split('?')[1] || '');
  main.innerHTML = '<div class="page-head"><h1>Usage for a person' + helpTip('person') + '</h1><div class="head-actions">' +
    '<button type="button" class="btn ghost" id="pu-print" hidden>' + icon('download') + 'Print or save as PDF</button></div></div>' +
    '<div class="stack"><div id="pu-form"></div><div id="pu-out"></div></div>';
  let list = [];
  try { list = (await api('/api/person/people')).people; } catch (e) { /* typed by hand then */ }
  document.getElementById('pu-form').innerHTML = card('purple', 'user', 'Who, and why', '<form class="card-body form-grid pu-form" id="pu-f">' +
    '<label>Person<input name="person" list="pu-people" required value="' + esc(q.get('user') || '') + '" placeholder="DOMAIN\\name" autocomplete="off">' +
    '<datalist id="pu-people">' + list.map(function (p) { return '<option value="' + esc(p.user) + '">'; }).join('') + '</datalist></label>' +
    '<label>Period<select name="days"><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option></select></label>' +
    '<label class="wide">Why you are looking<input name="reason" required minlength="10" maxlength="300" placeholder="For example: their manager asked, ticket 1234"></label>' +
    '<div class="btn-row wide"><button class="btn" type="submit">' + icon('search') + 'Show</button></div>' +
    '<p class="muted small wide">Each view goes in the Admin log with your name, the person and the reason. Time is counted in hours with some ' +
    'use: "3 h" means use in three different hours, not three hours of use.</p><p class="form-error wide" id="pu-err" hidden></p></form>', null, 'person');
  const f = document.getElementById('pu-f');
  f.addEventListener('submit', async function (ev) {
    ev.preventDefault();
    const e = document.getElementById('pu-err'); e.hidden = true;
    last = { person: f.person.value.trim(), days: f.days.value, reason: f.reason.value };
    SHOTS_SEEN = null; // Show again: the newest screenshots, not the ones seen before
    try { await load(); } catch (x) { e.textContent = x.message; e.hidden = false; }
  });
  let last = null;
  async function load(group) {
    if (group !== undefined) last.group = group;
    draw(await api('/api/person/usage?' + new URLSearchParams(last).toString()));
  }
  const MARK = { work: ['Work', 'b-ok'], neutral: ['Neutral', 'b-plain'], not: ['Not work', 'b-warn'] };
  function workCard(w) {
    const admin = ME.role === 'admin';
    const pick = '<select id="pu-wgroup" aria-label="Policy group whose settings count the time">' + w.groups.map(function (g) {
      return '<option' + (g === w.group ? ' selected' : '') + '>' + esc(g) + '</option>';
    }).join('') + '</select>';
    const right = (w.pct === null ? '' : '<span class="badge b-ok">' + esc(w.pct) + '% work</span> ') + pick;
    const note = '<p class="muted small">Time in front, counted by the settings of the group chosen above: pages in Chrome or Edge from the ' +
      'browser extension' + (w.agent ? ', other programs from the Windows agent. Idle and locked time are not counted.' : '. Time in other programs needs the Windows agent (Settings, Agent).') +
      (admin ? ' <button type="button" class="link-btn" id="pu-wedit">What counts as work</button>' : '') + '</p><div id="pu-wset"></div>';
    if (!w.total) {
      return card('green', 'clock', 'Work time', '<div class="card-body"><p class="empty">No time in front reported for this person in ' +
        'this period. It needs the browser extension (Settings, Browser extension) or the Windows agent (Settings, Agent).</p>' + note + '</div>', pick, 'worktime');
    }
    const max = Math.max.apply(null, w.days.map(function (d) { return d.work + d.neutral + d.not; })) || 1;
    const seg = function (d, m) { return d[m] ? '<span class="ws-' + m + '" data-w="' + (100 * d[m] / max).toFixed(1) + '" title="' + esc(MARK[m][0] + ': ' + duration(d[m])) + '"></span>' : ''; };
    const days = '<ul class="wbars">' + w.days.map(function (d) {
      const all = d.work + d.neutral + d.not;
      return '<li><span class="name">' + esc(new Date(d.t * 1000).toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' }))) +
        '</span><span class="wtrack">' + seg(d, 'work') + seg(d, 'neutral') + seg(d, 'not') + '</span><span class="num">' + esc(duration(all)) +
        (all ? ' · ' + esc(Math.round(100 * d.work / all)) + '%' : '') + '</span></li>';
    }).join('') + '</ul>';
    const legend = '<div class="wlegend">' + ['work', 'neutral', 'not'].map(function (m) {
      return '<span><i class="ws-' + m + '"></i>' + esc(MARK[m][0]) + ' <b>' + esc(duration(w.secs[m])) + '</b></span>';
    }).join('') + (w.agent ? '<span class="muted">Idle <b>' + esc(duration(w.idle)) + '</b></span><span class="muted">Locked <b>' + esc(duration(w.locked)) + '</b></span>' : '') + '</div>';
    const rows = w.sites.map(function (x) {
      const why = x.why === 'category' ? (x.category ? 'category ' + catName(x.category) : 'not in a category') : x.why;
      const btn = function (m, label) { return '<button type="button" class="btn ghost small" data-wmark="' + m + '" data-wsite="' + esc(x.site) + '">' + label + '</button>'; };
      return '<tr><td>' + esc(x.site) + '</td><td>' + esc(duration(x.secs)) + '</td><td><span class="badge ' + MARK[x.mark][1] + '">' + esc(MARK[x.mark][0]) +
        '</span> <span class="muted small">' + esc(why) + '</span></td>' + (admin ? '<td class="actions">' +
        (x.mark !== 'work' ? btn('work', 'Count as work') : '') + (x.mark !== 'not' ? btn('not', 'Count as not work') : '') +
        (x.why !== 'category' ? btn('none', 'By category') : '') + '</td>' : '') + '</tr>';
    });
    const prow = (w.apps || []).map(function (x) {
      const why = x.fixed ? 'browser in front, no page reported' : x.why === 'category' ? (x.category ? appKind(x.category) : 'not in the app catalogue') : x.why;
      const btn = function (m, label) { return '<button type="button" class="btn ghost small" data-wmark="' + m + '" data-wapp="' + esc(x.app) + '">' + label + '</button>'; };
      return '<tr><td' + (x.fixed ? ' class="muted"' : ' class="mono"') + '>' + esc(x.fixed ? 'Browser, pages not reported' : x.app) + '</td><td>' + esc(duration(x.secs)) + '</td><td><span class="badge ' + MARK[x.mark][1] + '">' +
        esc(MARK[x.mark][0]) + '</span> <span class="muted small">' + esc(why) + '</span></td>' + (admin ? '<td class="actions">' + (x.fixed ? '' :
        (x.mark !== 'work' ? btn('work', 'Count as work') : '') + (x.mark !== 'not' ? btn('not', 'Count as not work') : '') +
        (x.why !== 'category' ? btn('none', 'By kind') : '')) + '</td>' : '') + '</tr>';
    });
    const head = function (first) { return '<thead><tr><th>' + first + '</th><th>In front</th><th>Counts as</th>' + (admin ? '<th></th>' : '') + '</tr></thead>'; };
    return card('green', 'clock', 'Work time', '<div class="card-body">' + legend + days + note + '</div>' +
      (prow.length ? '<div class="table-wrap"><table>' + head('Program') + '<tbody>' + prow.join('') + '</tbody></table></div>' : '') +
      (rows.length ? '<div class="table-wrap"><table>' + head('Site') + '<tbody>' + rows.join('') + '</tbody></table></div>' : ''), right, 'worktime');
  }
  async function editWork(group) {
    const slot = document.getElementById('pu-wset');
    if (slot.innerHTML) { slot.innerHTML = ''; return; }
    const all = await api('/api/worktime');
    const st = all.groups[group];
    slot.innerHTML = '<form class="form-grid wset" id="pu-wf"><h3 class="wide">What counts as work for ' + esc(group) + '</h3><h4 class="wide">Sites, by category</h4>' +
      all.categories.map(function (c) {
        return '<label>' + esc(c ? catName(c) : 'Not in a category') + '<select name="c:' + esc(c) + '">' + ['work', 'neutral', 'not'].map(function (m) {
          return '<option value="' + m + '"' + (st.marks[c] === m ? ' selected' : '') + '>' + MARK[m][0] + '</option>';
        }).join('') + '</select></label>';
      }).join('') +
      '<label class="wide">Work sites (one per line; the names under each count too)<textarea name="work" rows="6">' + esc(st.work_sites.join('\n')) + '</textarea></label>' +
      '<label class="wide">Not-work sites<textarea name="not" rows="4">' + esc(st.not_sites.join('\n')) + '</textarea></label>' +
      '<p class="muted small wide">A site on a list wins over its category. Most work sites are in no category, so the Work sites list starts with common work tools.</p>' +
      '<h4 class="wide">Programs (Windows agent), by kind in the app catalogue (Settings, Agent)</h4>' +
      all.app_categories.map(function (c) {
        return '<label>' + esc(c.name) + '<select name="a:' + esc(c.id) + '">' + ['work', 'neutral', 'not'].map(function (m) {
          return '<option value="' + m + '"' + (st.app_marks[c.id] === m ? ' selected' : '') + '>' + MARK[m][0] + '</option>';
        }).join('') + '</select></label>';
      }).join('') +
      '<label>Not in the app catalogue<select name="a:">' + ['work', 'neutral', 'not'].map(function (m) {
        return '<option value="' + m + '"' + (st.app_marks[''] === m ? ' selected' : '') + '>' + MARK[m][0] + '</option>';
      }).join('') + '</select></label>' +
      '<label class="wide">Work programs (one per line, for example erp.exe)<textarea name="wapps" rows="3">' + esc(st.work_apps.join('\n')) + '</textarea></label>' +
      '<label class="wide">Not-work programs<textarea name="napps" rows="3">' + esc(st.not_apps.join('\n')) + '</textarea></label>' +
      '<div class="btn-row wide"><button class="btn" type="submit">' + icon('check') + 'Save</button><button class="btn ghost" type="button" id="pu-wcancel">Cancel</button></div>' +
      '<p class="form-error wide" id="pu-werr" hidden></p></form>';
    const wf = document.getElementById('pu-wf');
    document.getElementById('pu-wcancel').addEventListener('click', function () { slot.innerHTML = ''; });
    wf.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const marks = {};
      all.categories.forEach(function (c) { marks[c] = wf.elements['c:' + c].value; });
      const lines = function (t) { return t.split(/[\s,]+/).filter(Boolean); };
      try {
        const am = { '': wf.elements['a:'].value };
        all.app_categories.forEach(function (c) { am[c.id] = wf.elements['a:' + c.id].value; });
        await api('/api/worktime/' + encodeURIComponent(group), { method: 'PUT', body: { marks: marks, work_sites: lines(wf.work.value), not_sites: lines(wf.not.value),
          app_marks: am, work_apps: lines(wf.wapps.value), not_apps: lines(wf.napps.value) } });
        await load();
      } catch (x) { const e = document.getElementById('pu-werr'); e.textContent = x.message; e.hidden = false; }
    });
  }
  function wireWork(w) {
    const g = document.getElementById('pu-wgroup');
    if (g) g.addEventListener('change', function () { load(g.value).catch(function (x) { alert(x.message); }); });
    const ed = document.getElementById('pu-wedit');
    if (ed) ed.addEventListener('click', function () { editWork(w.group).catch(function (x) { alert(x.message); }); });
    document.querySelectorAll('[data-wmark]').forEach(function (b) {
      b.addEventListener('click', async function () {
        b.disabled = true;
        try {
          await api('/api/worktime/' + encodeURIComponent(w.group) + (b.dataset.wapp ? '/app' : '/site'), { method: 'POST',
            body: b.dataset.wapp ? { app: b.dataset.wapp, mark: b.dataset.wmark } : { site: b.dataset.wsite, mark: b.dataset.wmark } });
          await load();
        } catch (x) { b.disabled = false; alert(x.message); }
      });
    });
  }
  function hrs(n) { return num(n) + ' h'; }
  function draw(r) {
    const t = r.totals;
    const out = document.getElementById('pu-out');
    document.getElementById('pu-print').hidden = false;
    if (!t.lookups) { out.innerHTML = '<p class="empty">No use recorded for ' + esc(r.user) + ' in this period.</p>'; return; }
    const table = function (head, rows) {
      return rows.length ? '<div class="table-wrap"><table><thead><tr>' + head.map(function (h) { return '<th>' + h + '</th>'; }).join('') +
        '</tr></thead><tbody>' + rows.join('') + '</tbody></table></div>' : '<p class="empty">None.</p>';
    };
    const dt = function (x) { return new Date(x * 1000).toLocaleDateString(...LOC({ year: 'numeric', month: 'short', day: 'numeric' })); };
    out.innerHTML = '<div class="pu-head"><h2>' + esc(r.user) + '</h2><p class="muted">' + esc(dt(r.since)) + ' to ' + esc(dt(r.until)) +
      ' · looked at by ' + esc(r.viewed_by) + ': ' + esc(r.reason) + '</p></div>' +
      '<div class="grid stats">' + statCard('blue', 'clock', hrs(t.hours), 'Hours with some use') + statCard('teal', 'globe', num(t.sites), 'Sites') +
      statCard('red', 'shieldx', num(t.blocks), 'Blocked or warned') + statCard('purple', 'monitor', num(t.devices), t.devices === 1 ? 'Device' : 'Devices') + '</div>' +
      (r.work ? workCard(r.work) : '') + '<div id="pu-day"></div><div id="pu-shots"></div>' +
      '<div class="grid two">' +
      card('blue', 'chart', 'By day', '<div class="card-body">' + bars(r.days.map(function (d) { return [d.t, d.hours]; }), hrs,
        function (x) { return new Date(x * 1000).toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' })); }) + '</div>') +
      card('teal', 'list', 'By category', '<div class="card-body">' + bars(r.categories.map(function (c) { return [c.category, c.hours]; }), hrs,
        function (x) { return x ? catName(x) : 'Not in a category'; }) + '</div>') + '</div>' +
      card('green', 'globe', 'Sites used most', table(['Site', 'Category', 'Hours', 'Lookups'], r.sites.map(function (x) {
        return '<tr><td>' + esc(x.site) + '</td><td>' + (x.category ? esc(catName(x.category)) : '<span class="muted">-</span>') + '</td><td>' +
          esc(hrs(x.hours)) + '</td><td>' + esc(num(x.lookups)) + '</td></tr>';
      }))) +
      card('red', 'shieldx', 'Blocked or warned', table(['Site', 'Category', 'Attempts', 'Went on (warned)'], r.blocked.map(function (x) {
        return '<tr><td>' + esc(x.site) + '</td><td>' + (x.category ? esc(catName(x.category)) : '-') + '</td><td>' + esc(num(x.attempts)) +
          '</td><td>' + esc(num(x.continued)) + '</td></tr>';
      }))) +
      card('purple', 'monitor', 'Devices', table(['Device', 'Hours'], r.devices.map(function (x) {
        return '<tr><td>' + devLink(x.ip) + (x.name ? ' <span class="muted small">' + esc(x.name) + '</span>' : '') + '</td><td>' + esc(hrs(x.hours)) + '</td></tr>';
      })));
    if (r.work) wireWork(r.work);
    if (r.work && r.work.agent) dayView(document.getElementById('pu-day'), r.work.days, last).catch(function (x) { document.getElementById('pu-day').textContent = x.message; });
    if (ME.role === 'admin') personShots(document.getElementById('pu-shots'), last).catch(function (x) { document.getElementById('pu-shots').textContent = x.message; });
  }
  document.getElementById('pu-print').addEventListener('click', function () { window.print(); });
  if (q.get('user')) f.reason.focus(); else f.person.focus();
}

// ---- Agents: every PC with the agent at a glance (agentdash.py); each view needs a reason, as Usage for a person ----
async function agentsPage(main) {
  main.innerHTML = '<div class="page-head"><h1>Agents' + helpTip('agentdash') + '</h1><div class="head-actions">' +
    '<button type="button" class="btn ghost" id="ad-print" hidden>' + icon('download') + 'Print or save as PDF</button></div></div>' +
    '<div class="stack ad-stack"><div id="ad-form"></div><div id="ad-out"></div></div>';
  let saved = {};
  try { saved = JSON.parse(sessionStorage.getItem('agentdash') || '{}'); } catch (e) { /* none */ }
  document.getElementById('ad-form').innerHTML = card('purple', 'monitor', 'Period, and why', '<form class="card-body form-grid pu-form" id="ad-f">' +
    '<label>Period<select name="days">' + [[1, 'Today'], [7, 'Last 7 days'], [14, 'Last 14 days'], [30, 'Last 30 days']].map(function (o) {
      return '<option value="' + o[0] + '"' + (String(saved.days || 7) === String(o[0]) ? ' selected' : '') + '>' + o[1] + '</option>';
    }).join('') + '</select></label>' +
    '<label class="wide">Why you are looking<input name="reason" required minlength="10" maxlength="300" value="' + esc(saved.reason || '') +
    '" placeholder="For example: monthly review with department heads"></label>' +
    '<div class="btn-row wide"><button class="btn" type="submit">' + icon('search') + 'Show</button></div>' +
    '<p class="muted small wide">Each view goes in the Admin log with your name and the reason. PCs are ranked by the share of their time at the ' +
    'keyboard that counts as work, by the settings of the policy group each PC is in (Usage for a person, What counts as work).</p>' +
    '<p class="form-error wide" id="ad-err" hidden></p></form>', null, 'agentdash');
  const f = document.getElementById('ad-f');
  let order = 'most', last = null;
  async function load() {
    const e = document.getElementById('ad-err'); e.hidden = true;
    last = { days: f.days.value, reason: f.reason.value.trim() };
    try { sessionStorage.setItem('agentdash', JSON.stringify(last)); } catch (x) { /* fine */ }
    try { draw(await api('/api/agentdash?' + new URLSearchParams(last).toString())); }
    catch (x) { e.textContent = x.message; e.hidden = false; }
  }
  f.addEventListener('submit', function (ev) { ev.preventDefault(); load(); });
  const MARK = { work: ['Work', 'b-ok'], neutral: ['Neutral', 'b-plain'], not: ['Not work', 'b-warn'], browser: ['Browser', 'b-info'] };
  function clock(s) {
    if (s === null || s === undefined) return '';
    return new Date(2000, 0, 1, 0, 0, s).toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' }));
  }
  function pctBadge(p) {
    if (p.pct === null) return '<span class="muted">-</span>';
    return '<span class="badge ' + (p.pct >= 60 ? 'b-ok' : p.pct >= 35 ? 'b-plain' : 'b-warn') + '">' + esc(p.pct) + '%</span>';
  }
  function track(s, max) {
    const seg = function (m) { return s[m] ? '<span class="ws-' + m + '" data-w="' + (100 * s[m] / max).toFixed(1) + '" title="' + esc(MARK[m][0] + ': ' + duration(s[m])) + '"></span>' : ''; };
    return '<span class="wtrack">' + seg('work') + seg('neutral') + seg('not') + '</span>';
  }
  function pcRows(r) {
    const ranked = r.pcs.filter(function (p) { return p.ranked; });
    if (order === 'least') ranked.reverse();
    const rest = r.pcs.filter(function (p) { return !p.ranked; });
    const max = Math.max.apply(null, r.pcs.map(function (p) { return p.total; }).concat([1]));
    const groups = manyGroups(r);
    const row = function (p) {
      const who = p.user ? '<a href="#/person?user=' + encodeURIComponent(p.user) + '">' + esc(p.user.split('\\').pop()) + '</a>' +
        (p.users > 1 ? ' <span class="muted small">+' + esc(p.users - 1) + '</span>' : '') : '<span class="muted">-</span>';
      const flags = (p.kept >= 600 ? ' <span class="badge b-warn" title="Idle, but something kept the PC looking used (a mouse jiggler?)">Kept awake ' + esc(duration(p.kept)) + '</span>' : '') +
        (p.silent ? ' <span class="badge b-warn">Agent silent</span>' : '') + (p.off ? ' <span class="badge b-plain">Agent off</span>' : '');
      const top = p.top.length ? '<span class="mono small">' + esc(p.top[0].app) + '</span>' : '';
      return '<tr><td class="num">' + (p.rank ? esc(p.rank) : '') + '</td><td>' + (p.ip ? '<a href="#/device?ip=' + encodeURIComponent(p.ip) + '">' + esc(p.computer || p.ip) + '</a>' : esc(p.computer)) +
        (p.os === 'mac' ? ' <span class="muted small">Mac</span>' : '') + flags + '</td><td>' + who + '</td>' + (groups ? '<td class="muted small">' + esc(p.group) + '</td>' : '') +
        '<td>' + (p.ranked ? pctBadge(p) : '<span class="muted small" title="Under ' + esc(duration(r.rank_min)) + ' at the keyboard: too little to rank">Too little</span>') + '</td>' +
        '<td class="ad-track">' + track(p.secs, max) + '</td><td class="num">' + esc(duration(p.active)) + '<div class="muted small">' + esc(duration(p.per_day)) + ' a day</div></td>' +
        '<td class="num muted">' + esc(duration(p.idle)) + '</td><td class="small">' + (p.start !== null ? esc(clock(p.start)) + '–' + esc(clock(p.end)) : '') + '</td><td>' + top + '</td></tr>';
    };
    return ranked.map(row).join('') + rest.map(row).join('');
  }
  function manyGroups(r) { return r.pcs.some(function (p) { return p.group !== r.pcs[0].group; }); }
  function pcsCard(r) {
    const sw = '<span class="seg-btns"><button type="button" class="btn small' + (order === 'most' ? '' : ' ghost') + '" data-order="most">Most productive first</button>' +
      '<button type="button" class="btn small' + (order === 'least' ? '' : ' ghost') + '" data-order="least">Least productive first</button></span>';
    if (!r.pcs.length) return card('green', 'monitor', 'PCs by work share', '<div class="card-body"><p class="empty">No agent reports in this period.</p></div>', null, 'agentdash');
    return card('green', 'monitor', 'PCs by work share', '<div class="table-wrap"><table class="ad-pcs"><thead><tr><th class="num">#</th><th>PC</th><th>Main user</th>' + (manyGroups(r) ? '<th>Group</th>' : '') +
      '<th>Work</th><th>Work · neutral · not work</th><th class="num">At keyboard</th><th class="num">Idle</th><th>Usual day</th><th>Top program</th></tr></thead><tbody id="ad-rows">' +
      pcRows(r) + '</tbody></table></div><p class="muted small pad">Ranked by the share of time in front that counts as work. A PC needs ' + esc(duration(r.rank_min)) +
      ' at the keyboard in the period to be ranked. A shared PC mixes the people who use it: open the main user for one person.</p>', sw, 'agentdash');
  }
  function appsCard(r) {
    const max = r.apps.length ? r.apps[0].secs : 1;
    return card('teal', 'apps', 'Programs used most, all PCs', '<div class="card-body">' + (r.apps.length ? '<ul class="bars">' + r.apps.map(function (x) {
      const m = MARK[x.mark] || MARK.neutral;
      return '<li><div class="row"><span class="name"><span class="mono">' + esc(x.app) + '</span> <span class="badge ' + m[1] + '">' + esc(m[0]) + '</span>' +
        (x.category && !x.browser ? ' <span class="muted small">' + esc(appKind(x.category)) + '</span>' : '') + '</span><span class="num">' + esc(duration(x.secs)) +
        ' <span class="muted small">' + esc(x.pcs) + ' PC' + (x.pcs === 1 ? '' : 's') + '</span></span></div><div class="track"><div class="fill" data-w="' +
        (100 * x.secs / max).toFixed(1) + '"></div></div></li>';
    }).join('') + '</ul>' : '<p class="empty">Nothing yet.</p>') + '</div>', null, 'agentdash');
  }
  function notCard(r) {
    const rows = r.not_apps.map(function (x) { return ['<span class="mono">' + esc(x.app) + '</span>', x.category ? appKind(x.category) : 'Program', x]; })
      .concat(r.not_sites.map(function (x) { return [esc(x.site), x.category ? catName(x.category) : 'Site', x]; }))
      .sort(function (a, b) { return b[2].secs - a[2].secs; }).slice(0, 12);
    return card('amber', 'clock', 'Not work that takes the most time', rows.length ? '<div class="table-wrap"><table><thead><tr><th>Program or site</th><th>Kind</th>' +
      '<th class="num">Time</th><th class="num">PCs</th></tr></thead><tbody>' + rows.map(function (x) {
        return '<tr><td>' + x[0] + '</td><td class="muted small">' + esc(x[1]) + '</td><td class="num">' + esc(duration(x[2].secs)) + '</td><td class="num">' + esc(x[2].pcs) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="card-body"><p class="empty">No not-work time in this period.</p></div>', null, 'worktime');
  }
  function hoursCard(r) {
    const max = Math.max.apply(null, r.hours.concat([1]));
    let a = r.hours.findIndex(function (h) { return h > 0; }), b = 23 - r.hours.slice().reverse().findIndex(function (h) { return h > 0; });
    if (a < 0) { a = 7; b = 18; }
    a = Math.min(a, 7); b = Math.max(b, 18);
    const cols = [];
    for (let h = a; h <= b; h++) {
      cols.push('<div class="ad-hour" title="' + esc(clock(h * 3600) + ': ' + duration(r.hours[h]) + ' a day, all PCs') + '"><span class="ad-col" data-h="' + (100 * r.hours[h] / max).toFixed(1) +
        '"></span><span class="ad-hl">' + (h % 3 === 0 ? esc(clock(h * 3600).replace(/:00$/, '')) : '') + '</span></div>');
    }
    return card('blue', 'chart', 'Busy hours', '<div class="card-body"><div class="ad-hours">' + cols.join('') + '</div><p class="muted small">Time at the keyboard by hour of the day, all PCs, ' +
      'per day on average.</p></div>', null, 'agentdash');
  }
  function daysCard(r) {
    if (r.days.length < 2) return '';
    const max = Math.max.apply(null, r.days.map(function (d) { return d.work + d.neutral + d.not; })) || 1;
    return card('green', 'chart', 'Work share by day, all PCs', '<div class="card-body"><ul class="wbars">' + r.days.map(function (d) {
      const all = d.work + d.neutral + d.not;
      return '<li><span class="name">' + esc(new Date(d.t * 1000).toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' }))) + '</span>' +
        track(d, max) + '<span class="num">' + esc(duration(all)) + (all ? ' · ' + esc(Math.round(100 * d.work / all)) + '%' : '') + '</span></li>';
    }).join('') + '</ul></div>', null, 'worktime');
  }
  function healthCard(r) {
    const h = r.health;
    const line = function (label, list, cls) {
      return list.length ? '<dt>' + esc(label) + '</dt><dd><span class="badge ' + cls + '">' + esc(list.length) + '</span> ' + list.slice(0, 12).map(esc).join(', ') +
        (list.length > 12 ? ' …' : '') + '</dd>' : '';
    };
    const issues = line('Silent', h.silent, 'b-warn') + line('Turned off', h.off, 'b-plain') + line('Older version', h.behind, 'b-info') +
      line('Mac without Screen Recording', h.screen_off, 'b-warn');
    return card(issues ? 'amber' : 'green', 'server', 'Agent health', '<div class="card-body"><dl class="kv"><dt>Reporting now</dt><dd>' + esc(h.reporting) + ' of ' + esc(h.pcs) +
      ' PCs (in the last hour)</dd><dt>Seen in this period</dt><dd>' + esc(h.in_period) + '</dd>' + issues + '</dl>' + (issues ? '' : '<p class="muted small">No silent, turned-off or out-of-date agents.</p>') +
      (ME.role === 'admin' ? '<div class="btn-row"><a class="btn ghost small" href="#/settings?tab=agent">' + icon('settings') + 'Settings, Agent</a></div>' : '') + '</div>', null, 'agent');
  }
  function draw(r) {
    const out = document.getElementById('ad-out');
    document.getElementById('ad-print').hidden = false;
    const t = r.totals;
    const ranked = r.pcs.filter(function (p) { return p.ranked; });
    const dt = function (x) { return new Date(x * 1000).toLocaleDateString(...LOC({ year: 'numeric', month: 'short', day: 'numeric' })); };
    out.innerHTML = '<div class="pu-head"><p class="muted">' + esc(dt(r.since)) + ' to ' + esc(dt(r.until)) + ' · looked at by ' + esc(r.viewed_by) + ': ' + esc(r.reason) +
      (r.enabled ? '' : ' · <span class="badge b-plain">The agent is turned off in Settings, Agent</span>') + '</p></div>' +
      '<div class="grid stats">' + statCard('blue', 'monitor', r.health.reporting + ' of ' + r.health.pcs, 'PCs reporting now') +
      statCard('teal', 'clock', duration(t.active), 'At the keyboard, all PCs') +
      statCard('green', 'check', t.pct === null ? '-' : t.pct + '%', 'Of it work') +
      statCard(t.kept ? 'amber' : 'purple', 'alert', duration(t.kept), 'Kept awake while idle', 'agentdash') + '</div>' +
      (ranked.length >= 2 ? '<div class="ad-ends">' + endCard('Most productive', ranked.slice(0, 3), 'green') + endCard('Least productive', ranked.slice(-3).reverse(), 'amber') + '</div>' : '') +
      pcsCard(r) + '<div class="grid two">' + appsCard(r) + notCard(r) + '</div><div class="grid two">' + hoursCard(r) + healthCard(r) + '</div>' + daysCard(r);
    out.querySelectorAll('[data-order]').forEach(function (b) {
      b.addEventListener('click', function () { order = b.dataset.order; draw(r); });
    });
    out.querySelectorAll('[data-h]').forEach(function (el) { el.style.height = Math.max(1, 0.85 * Number(el.dataset.h)) + '%'; });
  }
  function endCard(title, list, accent) {
    return '<section class="card accent-' + accent + ' ad-end"><div class="card-head"><h2>' + esc(title) + '</h2></div><ol>' + list.map(function (p) {
      return '<li><a href="#/device?ip=' + encodeURIComponent(p.ip) + '">' + esc(p.computer || p.ip) + '</a> <span class="muted small">' + esc((p.user || '').split('\\').pop()) +
        '</span><span class="right">' + pctBadge(p) + ' <span class="muted small">' + esc(duration(p.active)) + '</span></span></li>';
    }).join('') + '</ol></section>';
  }
  document.getElementById('ad-print').addEventListener('click', function () { window.print(); });
  if (saved.reason && saved.reason.length >= 10) load(); else f.reason.focus();
}

// ---- sign-in: two-step sign-in for your own account; who can sign in (administrators) ----
async function accountsPage(main) {
  main.innerHTML = '<div class="page-head"><h1>Admin accounts' + helpTip('twostep') + '</h1></div>' +
    '<div class="stack"><div id="tf-root"><p class="muted">Loading…</p></div><div id="acc-root"></div></div>';
  function saveCodes(codes) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['Recovery codes for the web filter, account ' + ME.user + '\n' +
      'Each works once, instead of a code from the app.\n\n' + codes.join('\n') + '\n'], { type: 'text/plain' }));
    a.download = 'recovery-codes-' + ME.user + '.txt';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }
  function grouped(secret) { return secret.replace(/(.{4})/g, '$1 ').trim(); }
  async function drawTwoStep(extra) {
    const root = document.getElementById('tf-root');
    let t;
    try { t = await api('/api/auth/totp'); } catch (e) { return; }
    if (!root.isConnected) return;
    let body;
    if (extra && extra.recovery) {
      body = '<div class="pad"><p class="form-ok">' + icon('check') + 'Two-step sign-in is on.</p>' +
        '<p>These recovery codes are shown only now. Each works once, instead of a code from the app, if the phone ' +
        'is lost. Keep them somewhere safe (not on the phone).</p><ul class="codes mono">' +
        extra.recovery.map(function (c) { return '<li>' + esc(c) + '</li>'; }).join('') + '</ul>' +
        '<div class="btn-row"><button type="button" class="btn ghost" id="tf-save">' + icon('download') + 'Save as a file</button>' +
        '<button type="button" class="btn" id="tf-done">Done</button></div></div>';
    } else if (t.on) {
      body = '<div class="pad"><dl class="kv"><dt>Two-step sign-in</dt><dd><span class="badge b-ok">On</span> since ' + esc(when(t.since)) + '</dd>' +
        '<dt>Recovery codes left</dt><dd>' + esc(t.recovery_left) + (t.recovery_left < 3 ? ' <span class="badge b-warn">Few left</span>' : '') + '</dd></dl>' +
        '<form class="inline-form" id="tf-off"><label>Turn it off: a code from the app<input name="code" inputmode="numeric" maxlength="12" required ' +
        'autocomplete="one-time-code" placeholder="123456"></label><button class="btn ghost" type="submit">Turn off</button></form>' +
        '<p class="hint">To move it to a new phone, turn it off and set it up again (new recovery codes too).</p>' +
        '<p class="form-error" id="tf-err" hidden></p></div>';
    } else if (extra && extra.uri) {
      body = '<div class="pad tf-setup"><div class="qr-box">' + QR.svg(extra.uri, 208) + '</div><div>' +
        '<ol class="steps"><li>Open an authenticator app on your phone (any app that does "TOTP" codes).</li>' +
        '<li>Scan this code with it. Or type the key by hand:<div class="mono secret">' + esc(grouped(extra.secret)) + '</div></li>' +
        '<li>Type the 6-digit code the app now shows:</li></ol>' +
        '<form class="inline-form" id="tf-confirm"><input name="code" inputmode="numeric" maxlength="6" required autocomplete="one-time-code" ' +
        'placeholder="123456" aria-label="Code from the app"><button class="btn" type="submit">' + icon('check') + 'Turn on</button>' +
        '<button class="btn ghost" type="button" id="tf-cancel">Cancel</button></form>' +
        '<p class="form-error" id="tf-err" hidden></p></div></div>';
    } else {
      body = '<div class="pad"><p>With two-step sign-in, the password alone is not enough to sign in as <b>' + esc(ME.user) + '</b>: ' +
        'it also takes a code from an app on your phone, which changes every 30 seconds. A stolen or guessed password is then ' +
        'not enough to change the filter.</p><div class="btn-row"><button type="button" class="btn" id="tf-start">' + icon('lock') +
        'Set up two-step sign-in</button></div><p class="form-error" id="tf-err" hidden></p></div>';
    }
    root.innerHTML = card(t.on ? 'green' : 'purple', 'lock', 'Your two-step sign-in', body,
      t.on ? '<span class="badge b-ok">On</span>' : '<span class="badge b-plain">Off</span>', 'twostep');
    wireTwoStep(extra);
  }
  function err(m) { const e = document.getElementById('tf-err'); if (e) { e.textContent = m || ''; e.hidden = !m; } }
  function wireTwoStep(extra) {
    const on = function (id, ev, fn) { const el = document.getElementById(id); if (el) el.addEventListener(ev, fn); };
    on('tf-start', 'click', async function () {
      try { drawTwoStep(await api('/api/auth/totp/start', { method: 'POST' })); } catch (e) { err(e.message); }
    });
    on('tf-cancel', 'click', function () { drawTwoStep(); });
    on('tf-confirm', 'submit', async function (ev) {
      ev.preventDefault();
      try {
        const r = await api('/api/auth/totp/confirm', { method: 'POST', body: { code: ev.target.code.value } });
        drawTwoStep({ recovery: r.recovery });
        drawAccounts();
      } catch (e) { err(e.message); ev.target.code.select(); }
    });
    on('tf-save', 'click', function () { saveCodes(extra.recovery); });
    on('tf-done', 'click', function () { drawTwoStep(); });
    on('tf-off', 'submit', async function (ev) {
      ev.preventDefault();
      try {
        await api('/api/auth/totp/off', { method: 'POST', body: { code: ev.target.code.value } });
        drawTwoStep(); drawAccounts();
      } catch (e) { err(e.message); }
    });
  }
  // domain accounts: the easy way to let people in (no accounts on the box); Settings, Directory sets it up
  function domainCard(d) {
    const on = d.signin;
    const groups = function (g) { return g && g.length ? g.map(esc).join(', ') : '<span class="muted">none</span>'; };
    return card('green', 'server', 'Domain accounts', '<div class="card-body">' + (on
      ? '<p><span class="badge b-ok">On</span> People sign in with their usual domain name and password ' +
        '(<code>name@domain</code>). Their role comes from their Active Directory groups at each sign-in, so taking someone out ' +
        'of the group in AD takes their access away here too.</p><dl class="kv"><dt>Administrators</dt><dd>' + groups(d.admin_groups) +
        '</dd><dt>Help desk</dt><dd>' + groups(d.viewer_groups) + '</dd></dl><p class="hint">Each person shows under Who can sign ' +
        'in after their first sign-in.</p>'
      : '<p>The easiest way to let people in: they sign in with their usual domain name and password, nothing is created ' +
        'on this box. Choose an Active Directory group for administrators (for example IT staff) and, if you like, one for the ' +
        'help desk (look at everything, change nothing). Taking someone out of the group in AD takes their access away here too.</p>') +
      '<div class="btn-row"><a class="btn' + (on ? ' ghost' : '') + '" href="#/settings?tab=directory">' + icon('settings') +
      (on ? 'Change in Settings, Directory' : 'Set it up in Settings, Directory') + '</a></div></div>', null, 'directory_signin');
  }
  async function drawAccounts() {
    const root = document.getElementById('acc-root');
    if (ME.role !== 'admin' || !root) return;
    let r;
    try { r = await api('/api/auth/accounts'); } catch (e) { return; }
    const ROLE = { admin: ['Administrator', 'b-info'], viewer: ['Help desk (read only)', 'b-plain'] };
    root.innerHTML = '<div class="stack">' + card('blue', 'users', 'Who can sign in', '<div class="table-wrap"><table><thead><tr><th>Account</th><th>Role</th>' +
      '<th>Two-step sign-in</th><th></th></tr></thead><tbody>' + r.accounts.map(function (a) {
        const role = ROLE[a.role] || [a.role, 'b-plain'];
        return '<tr><td><b>' + esc(a.user) + '</b>' + (a.user === ME.user ? ' <span class="muted small">(you)</span>' : '') + '</td>' +
          '<td><span class="badge ' + role[1] + '">' + esc(role[0]) + '</span>' + (a.directory ? ' <span class="muted small">directory</span>' : '') + '</td>' +
          '<td>' + (a.totp ? '<span class="badge b-ok">On</span>' : '<span class="muted">Off</span>') + '</td><td class="actions">' +
          (a.totp && a.user !== ME.user ? '<button type="button" class="btn ghost small-btn" data-reset="' + esc(a.user) + '" ' +
            'title="For a lost phone: they sign in with the password alone, then set it up again">' + icon('undo') + 'Reset</button>' : '') +
          '</td></tr>';
      }).join('') + '</tbody></table></div><p class="form-error pad" id="acc-err" hidden></p>' +
      '<p class="hint pad">Accounts are this box\'s own system accounts. Administrators: root and members of the groups ' +
      '<code>sudo</code> or <code>wsa-admin</code>. Help desk: members of <code>wsa-viewer</code>, who can look at everything ' +
      'but change nothing. To add one, on the box: <code>adduser NAME</code>, then <code>adduser NAME wsa-viewer</code> ' +
      '(or <code>wsa-admin</code>).</p>', '', 'accounts') + domainCard(r.directory || {}) + '</div>';
    root.querySelectorAll('[data-reset]').forEach(function (b) {
      b.addEventListener('click', async function () {
        if (!confirm('Turn off two-step sign-in for ' + b.dataset.reset + '? They then sign in with the password alone until they set it up again.')) return;
        try { await api('/api/auth/totp/reset', { method: 'POST', body: { user: b.dataset.reset } }); drawAccounts(); }
        catch (e) { const el = document.getElementById('acc-err'); el.textContent = e.message; el.hidden = false; }
      });
    });
  }
  drawTwoStep();
  drawAccounts();
}

// ---- admin log: who changed what, and sign-ins ----
async function adminLogPage(main) {
  const LABELS = { 'sign-in': 'Sign-in', 'two-step sign-in': 'Two-step sign-in', policy: 'Policy', backup: 'Backup',
    request: 'Access request', alerts: 'Alerts', mode: 'Policy mode', 'device-name': 'Device name', assistant: 'Assistant',
    certificate: 'Certificate', ids: 'Intrusion detection', report: 'Diagnostic report', 'summary report': 'Summary report',
    siem: 'Syslog / SIEM', setup: 'Getting started', branding: 'Branding',
    'it-tool': 'IT tool (no alert)', 'alert-levels': 'Alert levels' };
  function change(c) {  // one policy change
    if (c.change) return 'Group ' + c.group + ' ' + c.change;
    const a = c.from, b = c.to;
    if (Array.isArray(a) || Array.isArray(b)) {
      const A = a || [], B = b || [];
      const plus = B.filter(function (x) { return A.indexOf(x) < 0; }), minus = A.filter(function (x) { return B.indexOf(x) < 0; });
      return c.group + ', ' + c.setting + ': ' + (plus.length ? '+ ' + plus.join(', ') : '') +
        (plus.length && minus.length ? '; ' : '') + (minus.length ? '− ' + minus.join(', ') : '');
    }
    return c.group + ', ' + c.setting + ': ' + val(a) + ' → ' + val(b);
  }
  main.innerHTML = '<div class="page-head"><h1>Admin log' + helpTip('adminlog') + '</h1><span class="muted" id="al-count"></span></div>' +
    '<section class="card accent-blue"><form class="filters" id="al-filters">' +
    '<select name="who"><option value="">Any account</option></select>' +
    '<select name="action"><option value="">Anything</option></select>' +
    '<input type="search" name="q" placeholder="Contains…"></form>' +
    '<div class="table-wrap" id="al-table"><p class="empty">Loading…</p></div>' +
    '<div class="pad" id="al-more" hidden><button type="button" class="btn ghost">Older entries</button></div></section>';
  const f = document.getElementById('al-filters');
  let rows = [], filled = false;
  function val(v) {
    if (Array.isArray(v)) return v.length + (v.length === 1 ? ' change' : ' changes');
    if (v && typeof v === 'object') return Object.keys(v).map(function (k) { return k + ' ' + val(v[k]); }).join(', ');
    if (v === true) return 'yes';
    if (v === false) return 'no';
    return String(v);
  }
  function details(r) {
    if (r.action === 'sign-in') {
      return (r.ok ? '<span class="badge b-ok">OK</span>' : '<span class="badge b-bad">Failed</span>') +
        (r.why ? ' ' + esc(r.why) : '') + (r.ip ? ' <span class="muted">from ' + esc(r.ip) + '</span>' : '') +
        (r.role === 'viewer' ? ' <span class="muted">(help desk)</span>' : '');
    }
    const skip = { t: 1, user: 1, action: 1, changes: 1, id: 1, reverts: 1, undone: 1 };
    let out = Object.keys(r).filter(function (k) { return !skip[k] && !(k === 'before' && r.action === 'shots-settings'); }).map(function (k) {
      return '<span class="muted">' + esc(k) + ':</span> ' + esc(val(r[k]));
    }).join(' · ');
    if (Array.isArray(r.changes) && r.changes.length) {
      out += (out ? '' : r.changes.length + (r.changes.length === 1 ? ' change' : ' changes')) + '<ul class="al-changes">' + r.changes.slice(0, 8).map(function (c) {
        return '<li>' + esc(change(c)) + '</li>';
      }).join('') + (r.changes.length > 8 ? '<li class="muted">and ' + (r.changes.length - 8) + ' more</li>' : '') + '</ul>';
    }
    if (r.reverts) out = '<span class="badge b-info">Undid an earlier change</span> ' + out;
    return out;
  }
  function undoCell(r) {
    if ((r.action !== 'policy' && r.action !== 'shots-settings') || !r.id || r.reverts) return '';
    if (r.undone) return '<span class="badge b-plain">Undone</span>';
    return '<button type="button" class="btn ghost small-btn" data-undo="' + esc(r.id) + '">' + icon('refresh') + 'Undo</button>';
  }
  function draw(more) {
    document.getElementById('al-table').innerHTML = rows.length ? '<table><thead><tr><th>When</th><th>Account</th><th>What</th>' +
      '<th>Details</th><th></th></tr></thead><tbody>' + rows.map(function (r) {
        return '<tr><td class="nowrap">' + esc(when(r.t)) + '</td><td>' + esc(r.user || '') + '</td><td>' +
          esc(LABELS[r.action] || r.action || '') + '</td><td class="wrap">' + details(r) + '</td><td class="nowrap">' + undoCell(r) + '</td></tr>';
      }).join('') + '</tbody></table>' : '<p class="empty">Nothing found.</p>';
    document.querySelectorAll('[data-undo]').forEach(function (b) {
      b.addEventListener('click', async function () {
        const r = rows.find(function (x) { return x.id === b.dataset.undo; });
        const n = r && r.changes ? r.changes.length : 0;
        const shot = r && r.action === 'shots-settings';
        if (!confirm(shot ? 'Undo this change to the screenshot settings? They go back to how they were before it.'
          : 'Undo this policy change' + (n > 1 ? ' (' + n + ' settings)' : '') + '? Lists are merged: anything added since stays.')) return;
        b.disabled = true;
        try {
          const x = await api(shot ? '/api/shots/revert' : '/api/policy/revert', { method: 'POST', body: { id: b.dataset.undo } });
          if (x.skipped && x.skipped.length) alert('Undone, except: ' + x.skipped.join('; ') + '.');
          load();
        } catch (e) { alert(e.message); b.disabled = false; }
      });
    });
    document.getElementById('al-more').hidden = !more;
    document.getElementById('al-count').textContent = rows.length ? rows.length + (more ? '+' : '') + ' entries' : '';
  }
  async function load(older) {
    const q = new URLSearchParams({ limit: '100', who: f.who.value, action: f.action.value, q: f.q.value.trim() });
    if (older && rows.length) q.set('before', rows[rows.length - 1].t);
    let r;
    try { r = await api('/api/adminlog?' + q.toString()); } catch (e) { return; }
    if (!f.isConnected) return;
    if (!filled) {
      filled = true;
      f.who.innerHTML += r.users.map(function (u) { return '<option>' + esc(u) + '</option>'; }).join('');
      f.action.innerHTML += r.actions.map(function (a) { return '<option value="' + esc(a) + '">' + esc(LABELS[a] || a) + '</option>'; }).join('');
    }
    rows = older ? rows.concat(r.rows) : r.rows;
    draw(r.more);
  }
  let typing = null;
  f.addEventListener('change', function () { load(); });
  f.q.addEventListener('input', function () { clearTimeout(typing); typing = setTimeout(load, 300); });
  f.addEventListener('submit', function (ev) { ev.preventDefault(); load(); });
  document.querySelector('#al-more button').addEventListener('click', function () { load(true); });
  load();
}

// ---- getting started: the checklist after installing ----
async function setupPage(main) {
  const NOT_BLOCKING = ['banking'];  // lists used for something else (never decrypted), not for blocking
  main.innerHTML = '<div class="page-head"><h1>Getting started' + helpTip('setup') + '</h1></div><div id="su-root"><p class="muted">Loading…</p></div>';
  function step(n, ok, title, body, accent) {
    return '<section class="card su-step accent-' + (ok ? 'green' : accent || 'blue') + '"><div class="card-head"><span class="su-num' +
      (ok ? ' ok' : '') + '">' + (ok ? icon('check') : n) + '</span><h2>' + esc(title) + '</h2>' +
      '<span class="right">' + (ok ? '<span class="badge b-ok">Done</span>' : '<span class="badge b-plain">To do</span>') + '</span></div>' +
      '<div class="pad">' + body + '</div></section>';
  }
  async function draw() {
    let s, L;
    try { s = await api('/api/setup'); L = (await api('/api/lists')).categories; }
    catch (e) { return; }
    const root = document.getElementById('su-root');
    if (!root) return;
    const blocked = new Set(s.blocked), sec = s.recommended;
    const secOk = sec.every(function (c) { return blocked.has(c) && s.lists.enabled.indexOf(c) >= 0; });
    // the same categories, in the same order, as the Category lists card (Status page)
    const cats = L.map(function (c) { return c.category; }).filter(function (c) { return NOT_BLOCKING.indexOf(c) < 0; });
    const secAll = cats.filter(function (c) { return SECURITY_CATS.indexOf(c) >= 0; });
    sec.forEach(function (c) { if (secAll.indexOf(c) < 0) secAll.unshift(c); });
    const opt = cats.filter(function (c) { return SECURITY_CATS.indexOf(c) < 0; });
    const big = {};
    L.forEach(function (c) { if (c.big && !c.enabled) big[c.category] = c.big; });
    const box = function (c, on) {
      const b = big[c];
      return '<label class="su-cat"' + (b ? ' title="Large: about ' + esc(num(b.domains)) + ' sites, needs about ' + esc(b.memory_mb) +
        ' MB more memory"' : '') + '><input type="checkbox" value="' + esc(c) + '"' + (on ? ' checked' : '') + '><span>' + esc(catName(c)) +
        (b ? ' <span class="muted small">(large)</span>' : '') + '</span></label>';
    };
    const MODES = [['audit', 'Audit only', 'Nothing is blocked yet: see what would be, for a few days.'],
      ['block', 'Live', 'The policy is enforced: each category blocks, warns or monitors as set.']];
    const conMode = s.connection || 'inline';
    const conOk = conMode !== 'inline' || s.bridge.ok;
    const CONN_TEXT = { dns: 'DNS server: devices that use this box as their DNS server are filtered by name. The go-live check ' +
        'above says whether it is answering.', gateway: 'Gateway on a stick: devices that use this box as their gateway go ' +
        'through the filter on its one port.', watch: 'Watch only: a switch mirror port copies the traffic to the box. Nothing is ' +
        'blocked; what would be is logged as Would block, whatever is chosen in step 3.' };
    const all = [conOk, secOk, true, s.alerts, s.twostep, s.backup];
    const left = all.filter(function (x) { return !x; }).length;
    root.innerHTML = '<div id="gl-root"></div><div id="gl-would"></div><p class="su-intro">A few steps to finish setting up this filter. Each one can also be changed later on its own page. ' +
      (left ? '<b>' + left + ' to do.</b>' : '<b>All done.</b>') + '</p><div class="stack">' +
      step(1, conOk, 'How this box is connected', conMode === 'inline' ? (s.bridge.ok
        ? '<p>Traffic passes through the filter between <b>' + esc(s.bridge.wan) + '</b> (to the router) and <b>' + esc(s.bridge.lan) +
          '</b> (to the network). If the box fails, the bypass keeps the network running.</p>'
        : '<p>The filter sits between the router and the rest of the network, as a bridge. ' +
          (s.bridge.wan && !s.bridge.up ? 'Ports chosen: <b>' + esc(s.bridge.wan) + '</b> (router) and <b>' + esc(s.bridge.lan) +
            '</b> (network), but the bridge is not up. On the box, <code>sudo wsa-bridge status</code> says why.' :
          s.bridge.up ? 'The bridge is up but not kept yet: once the network works through it, click <b>Keep the bridge</b> on the <a href="#/status">Status</a> page.'
            : 'Choose its two ports on the <a href="#/status">Status</a> page (<b>Set up the bridge</b>), then keep it once the network works through the box.') +
          '</p><p class="hint">On the box: <code>sudo wsa-bridge apply WAN LAN</code>, then <code>sudo wsa-bridge confirm</code>.</p>') +
        '<p class="hint">No second port, or not ready to go in line yet? Choose DNS server, gateway on a stick or watch only in ' +
        '<a href="#/settings?tab=network">Settings, Network</a>.</p>' : '<p>' + esc(CONN_TEXT[conMode] || conMode) + '</p>' +
        '<div class="btn-row"><a class="btn ghost" href="#/settings?tab=network">' + icon('network') + 'Settings, Network</a></div>') +
      step(2, secOk, 'Block threats', '<p>Choose what to block for <b>' + esc(s.group || 'everyone') + '</b>. The lists are downloaded ' +
        'from their public sources and kept up to date. Security threats are recommended for every network.</p>' +
        '<div class="su-cats"><span class="muted small">Security</span>' + secAll.map(function (c) { return box(c, sec.indexOf(c) >= 0 || blocked.has(c)); }).join('') + '</div>' +
        '<div class="su-cats"><span class="muted small">Content (as your rules require)</span>' + opt.map(function (c) { return box(c, blocked.has(c)); }).join('') + '</div>' +
        '<div class="btn-row"><button type="button" class="btn" id="su-block">' + icon('shield') + (secOk ? 'Update' : 'Download and block') + '</button>' +
        '<span class="muted small" id="su-block-msg"></span></div><p class="form-error" id="su-err" hidden></p>' +
        '<p class="hint">More choices, other groups and site lists: <a href="#/policy">Policy</a>.</p>') +
      step(3, true, 'How strict to start', '<div class="su-modes">' + MODES.map(function (m) {
        return '<button type="button" class="su-mode' + (s.mode === m[0] ? ' on' : '') + '" data-mode="' + m[0] + '"><b>' + m[1] +
          '</b><span>' + m[2] + '</span></button>';
      }).join('') + '</div><p class="hint">A common start: Audit only for a week, check Reports, then Live.</p>') +
      step(4, s.alerts, 'Alerts', '<p>Get an email or a chat message when a device looks infected, a threat is blocked, or the box has a problem.</p>' +
        '<div class="btn-row"><a class="btn ghost" href="#/alerts">' + icon('alert') + (s.alerts ? 'Change alerts' : 'Set up alerts') + '</a></div>', 'amber') +
      step(5, s.twostep, 'Two-step sign-in', '<p>Protect this administrator account with a code from your phone as well as the password.</p>' +
        '<div class="btn-row"><a class="btn ghost" href="#/accounts">' + icon('lock') + (s.twostep ? 'Sign-in settings' : 'Set up two-step sign-in') + '</a></div>', 'purple') +
      step(6, s.backup, 'Keep a copy of the settings', '<p>The box keeps daily backups itself. Download one too, so the settings survive if the box does not.</p>' +
        '<div class="btn-row"><a class="btn ghost" href="#/backup">' + icon('archive') + 'Backup</a></div>', 'teal') +
      '</div><div class="btn-row su-finish"><button type="button" class="btn" id="su-done">' + icon('check') + 'Finish</button>' +
      '<span class="muted small">' + (left ? 'You can finish now and do the rest later.' : '') + '</span></div>';
    wire();
    goLive();
  }
  async function goLive(ev) {
    const btn = ev && ev.currentTarget;
    if (btn) { btn.disabled = true; btn.innerHTML = icon('refresh') + 'Checking…'; btn.classList.add('spinning'); }
    let g;
    const t0 = Date.now();
    try { g = await api('/api/golive'); } catch (e) {
      if (btn) { btn.disabled = false; btn.classList.remove('spinning'); btn.innerHTML = icon('refresh') + 'Check again'; }
      return;
    }
    if (btn) await new Promise(function (r) { setTimeout(r, Math.max(0, 600 - (Date.now() - t0))); });  // long enough to see
    const el = document.getElementById('gl-root');
    if (!el) return;
    const ICON = { ok: 'check', warn: 'alert', bad: 'x', info: 'info' };
    const bad = g.checks.filter(function (c) { return c.state === 'bad'; }).length;
    const warn = g.checks.filter(function (c) { return c.state === 'warn'; }).length;
    const badge = bad ? '<span class="badge b-bad">' + bad + ' to fix</span>'
      : warn ? '<span class="badge b-warn">Ready · ' + warn + ' to look at</span>' : '<span class="badge b-ok">Ready</span>';
    el.innerHTML = '<section class="card gl accent-' + (bad ? 'red' : warn ? 'amber' : 'green') + '"><div class="card-head">' + icon('shield') +
      '<h2>Ready to go live?' + helpTip('golive') + '</h2><span class="right">' + badge +
      ' <button type="button" class="btn ghost" id="gl-again">' + icon('refresh') + 'Check again</button></span></div>' +
      '<ul class="gl-list">' + g.checks.map(function (c) {
        return '<li class="gl-' + c.state + '"><span class="gl-i">' + icon(ICON[c.state] || 'info') + '</span><div><b>' + esc(c.title) +
          '</b><span>' + esc(c.detail) + (c.link ? ' <a href="' + esc(c.link) + '">Open</a>' : '') + '</span></div></li>';
      }).join('') + '</ul><p class="hint gl-foot">' + (bad ? 'Fix the red lines before putting the box inline.'
        : 'Nothing stops going live. Amber lines are worth a look.') + ' <span class="gl-when' + (btn ? ' fresh' : '') + '">Checked ' +
        esc(timeShort(g.time)) + (btn ? ' · just now' : '') + '</span>.</p></section>';
    if (btn) el.querySelectorAll('.gl-list li').forEach(function (li, i) { li.style.animationDelay = (i * 35) + 'ms'; li.classList.add('gl-in'); });
    document.getElementById('gl-again').addEventListener('click', goLive);
    wouldCard(document.getElementById('gl-would'));
  }
  function wire() {
    document.getElementById('su-block').addEventListener('click', async function () {
      const b = this, msg = document.getElementById('su-block-msg'), err = document.getElementById('su-err');
      const picked = Array.from(document.querySelectorAll('.su-cat input')).map(function (i) { return [i.value, i.checked]; });
      b.disabled = true; err.hidden = true; msg.textContent = 'Saving…';
      try {
        for (const p of picked) if (p[1]) await api('/api/lists/' + encodeURIComponent(p[0]), { method: 'PUT', body: { enabled: true } });
        const pol = await api('/api/policy');
        const g = pol.groups[0], want = new Set(g.block_categories);
        picked.forEach(function (p) { if (p[1]) want.add(p[0]); else want.delete(p[0]); });
        g.block_categories = Array.from(want);
        await api('/api/policy', { method: 'PUT', body: { version: pol.version, groups: pol.groups } });
        await draw();
        const m = document.getElementById('su-block-msg'); if (m) m.textContent = 'Saved. The lists download in the background (a few minutes).';
      } catch (e) { err.textContent = e.message; err.hidden = false; msg.textContent = ''; b.disabled = false; }
    });
    document.querySelectorAll('.su-mode').forEach(function (b) {
      b.addEventListener('click', async function () {
        document.querySelectorAll('.su-mode').forEach(function (x) { x.disabled = true; x.classList.remove('on'); });
        b.classList.add('on', 'busy');
        try { await api('/api/policy/mode', { method: 'PUT', body: { mode: b.dataset.mode }, busy: 'Switching mode\u2026' }); }
        catch (e) { alert(e.message); }
        refreshMode(); draw();
      });
    });
    document.getElementById('su-done').addEventListener('click', async function () {
      try { await api('/api/setup', { method: 'PUT', body: { done: true } }); } catch (e) { return; }
      document.getElementById('nav-setup').hidden = true;
      location.hash = '#/dashboard';
    });
  }
  draw();
}
