// The phone app's page: setting the phone up from the QR code, turning notifications on, and the requests list with
// Allow / Allow for a while / Decline. The service worker (sw.js) shows the notifications.
'use strict';
const $ = (s) => document.querySelector(s);
const main = $('#main');
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const THEMES = ['dark', 'light', 'auto'];
let theme = 'dark';
try { theme = localStorage.getItem('phone-theme') || 'dark'; } catch (e) { /* (private mode) */ }
document.documentElement.dataset.theme = theme;
$('#theme').onclick = () => {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % 3];
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem('phone-theme', theme); } catch (e) { /* */ }
  toast({ dark: 'Dark', light: 'Light', auto: 'Auto (as the phone is set)' }[theme]);
};

let toastTimer;
function toast(text) {
  const t = $('#toast');
  t.textContent = text; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 3500);
}
function ago(t) {
  const s = Math.max(0, Date.now() / 1000 - t);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.round(s / 60) + ' min ago';
  if (s < 86400) return Math.round(s / 3600) + ' h ago';
  return new Date(t * 1000).toLocaleDateString();
}
async function json(r) {
  const x = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(typeof x.detail === 'string' ? x.detail : 'The box said no (' + r.status + ').');
    e.status = r.status; throw e;
  }
  return x;
}
function b64bytes(s) {
  const raw = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

// ---- setting up ----
function guessName() {
  const m = navigator.userAgent.match(/Android [\d.]+; ([^;)]+?)(?: Build|\))/);
  return m && m[1] !== 'K' ? m[1].trim().slice(0, 60) : 'Phone';
}
function drawPair(code) {
  main.innerHTML = `<div class="card note"><div class="site">Set up this phone</div>
    <p class="meta">It will get a notification for each new access request and can answer them, for the administrator who made this QR code.</p>
    <label for="pname">Name for this phone (shown in Settings, Phone app)</label>
    <input id="pname" maxlength="60" value="${esc(guessName())}">
    <div class="row"><button class="primary" id="go">Set up</button></div></div>`;
  $('#go').onclick = async () => {
    $('#go').disabled = true;
    try {
      const x = await json(await fetch('/api/phone/pair', { method: 'POST', credentials: 'omit',
        headers: { 'Content-Type': 'application/json', 'X-WSA': '1' }, body: JSON.stringify({ code, name: $('#pname').value }) }));
      await PhoneStore.set('key', x.key);
      history.replaceState(null, '', '/phone/');
      toast('Set up as ' + x.name);
      start();
    } catch (e) { $('#go').disabled = false; toast(e.message); }
  };
}
function drawNotSetUp(why) {
  main.innerHTML = `<div class="card warn"><div class="site">${esc(why || 'This phone is not set up')}</div>
    <p class="meta">On a computer, open the web filter's web interface: Settings, Phone app, Add a phone. Then scan the QR code with this phone's camera.</p></div>`;
}

// ---- notifications ----
async function pushState() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return 'none';
  if (Notification.permission === 'denied') return 'denied';
  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.getSubscription();
  return sub && Notification.permission === 'granted' ? 'on' : 'off';
}
async function turnOn(me) {
  const ok = await Notification.requestPermission();
  if (ok !== 'granted') { toast('Notifications were not allowed.'); return draw(); }
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  if (sub) await sub.unsubscribe();   // (a fresh one, for this box's key)
  sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64bytes(me.vapid) });
  await json(await PhoneStore.call('/api/phone/push', { method: 'PUT', body: JSON.stringify({ endpoint: sub.endpoint }) }));
  toast('Notifications are on.');
  draw();
}

// ---- the requests ----
let me = null;
let busy = false;
function pill(x) {
  if (x.status === 'allowed') return `<span class="pill ok">Allowed${x.until ? ' until ' + new Date(x.until * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''}</span>`;
  return '<span class="pill bad">Declined</span>';
}
const LEVEL = { critical: 'Critical', serious: 'Serious', warning: 'Warning' };
const ACT = { quarantine: 'Quarantine', block: 'Block site', handled: 'Handled' };
function alertCard(a, err, admin) {
  return `<div class="card alert lv-${esc(a.level)}" data-alert="${esc(a.id)}">
    <div class="meta"><span class="pill lv">${esc(LEVEL[a.level] || a.level)}</span> ${esc(ago(a.last || a.first || 0))}</div>
    <p class="atext">${esc(a.text)}</p>
    ${err ? `<p class="err">${esc(err)}</p>` : ''}
    ${admin && a.actions.length ? `<div class="acts a${a.actions.length}">${a.actions.map((x) => `<button class="${x === 'handled' ? '' : 'warnbtn'}" data-act="${x}">${ACT[x]}</button>`).join('')}</div>` : ''}
</div>`;
}
const LEVELS = [['off', 'Off'], ['critical', 'Critical only'], ['serious', 'Critical and serious'], ['warning', 'Warnings too']];
function card(x, err) {
  const who = [x.who, x.device].filter(Boolean).map(esc).join(' · ');
  return `<div class="card" data-id="${esc(x.id)}">
    <div class="site">${esc(x.site)}</div>
    <div class="meta">${who ? who + ' · ' : ''}${esc(ago(x.t))}${x.away ? ' · <span class="pill away">away</span>' : ''}</div>
    <div class="meta">${x.category ? esc(x.category) : ''}${x.group ? ' · Policy: ' + esc(x.group) : ''}</div>
    ${x.why ? `<p class="why">${esc(x.why)}</p>` : ''}
    ${err ? `<p class="err">${esc(err)}</p>` : ''}
    <div class="acts">
      <button class="allow" data-d="allow" data-s="">Allow</button>
      <button class="decline" data-d="decline">Decline</button>
      <button data-d="allow" data-s="1h">Allow 1 hour</button>
      <button data-d="allow" data-s="today">Allow today</button>
    </div></div>`;
}
async function draw() {
  if (busy) return;
  busy = true;
  try {
    const [list, push] = await Promise.all([PhoneStore.call('/api/phone/requests').then(json), pushState()]);
    const via = await PhoneStore.get('base');
    $('#who').textContent = me.name + ' · for ' + me.user + (via && via !== location.origin ? ' · away' : '');
    let h = '';
    if (push !== 'on') {
      h += push === 'none' ? `<div class="card warn"><div class="meta">This browser cannot show notifications from here. Use Chrome, and open this page from its HTTPS address.</div></div>`
        : push === 'denied' ? `<div class="card warn"><div class="meta">Notifications are blocked for this app: allow them in the phone's settings (Apps, Chrome, Notifications), then come back.</div></div>`
          : `<div class="card note"><div class="site">Turn on notifications</div><p class="meta">To hear about each new request as it comes in.</p>
             <div class="row"><button class="primary" id="push">Turn on</button></div></div>`;
    }
    h += `<h2>Waiting${list.pending.length ? ' (' + list.pending.length + ')' : ''}</h2>`;
    h += list.pending.length ? list.pending.map((x) => card(x, (list.errors || {})[x.id])).join('')
      : `<div class="card empty"><svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>Nothing waiting.</div>`;
    if (list.done.length) {
      h += '<h2>Answered</h2><div class="card">' + list.done.map((x) => `<div class="done"><div><div class="site">${esc(x.site)}</div>
        <div class="meta">${esc([x.who, x.device].filter(Boolean).join(' · '))}${x.by ? ' · ' + esc(x.by) : ''} · ${esc(ago(x.decided || x.t))}</div></div>${pill(x)}</div>`).join('') + '</div>';
    }
    const al = list.alerts || [];
    if (al.length) {
      const dev = al.filter((a) => !a.box), box = al.filter((a) => a.box);
      h += `<h2 id="alerts">Alerts (${al.length})</h2>` + dev.map((a) => alertCard(a, (list.errors || {})[a.id], list.admin !== false)).join('');
      if (box.length) {
        h += `<div class="card alert lv-${box.some((a) => a.level === 'critical') ? 'critical' : 'serious'}"><div class="site">The box itself</div>
          <ul class="boxlist">${box.map((a) => `<li>${esc(a.text)}</li>`).join('')}</ul>
          <p class="meta">These stay until they are fixed (Status page).</p></div>`;
      }
    }
    h += `<h2>This phone</h2><div class="card"><label for="lvl">Alerts on this phone (requests always come)</label>
      <select id="lvl">${LEVELS.map(([v, t]) => `<option value="${v}"${v === list.level ? ' selected' : ''}>${t}</option>`).join('')}</select>
      <p class="meta">The same alerts as the wall screen. Critical: malware, phishing, viruses, the box itself. Quarantine sends the device to the group new devices wait in; Block site blocks it for every group.</p></div>`;
    main.innerHTML = h;
    $('#refresh').hidden = false;
    $('#lvl').onchange = async (ev) => {
      try { await json(await PhoneStore.call('/api/phone/alerts', { method: 'PUT', body: JSON.stringify({ level: ev.target.value }) })); toast('Saved'); }
      catch (e) { toast(e.message); }
    };
    main.querySelectorAll('.card[data-alert] button').forEach((b) => { b.onclick = () => doAct(b); });
    const pb = $('#push');
    if (pb) pb.onclick = () => turnOn(me).catch((e) => toast(e.message));
    main.querySelectorAll('.card[data-id] button').forEach((b) => { b.onclick = () => answer(b); });
    if (location.hash === '#alerts' && $('#alerts')) { $('#alerts').scrollIntoView(); history.replaceState(null, '', '/phone/'); }
    if (location.hash.startsWith('#req=')) {
      const c = main.querySelector(`.card[data-id="${CSS.escape(location.hash.slice(5))}"]`);
      if (c) c.scrollIntoView({ block: 'center' });
      history.replaceState(null, '', '/phone/');
    }
  } catch (e) {
    if (e.status === 401) { await PhoneStore.set('key', ''); drawNotSetUp('This phone was removed or its key is not known'); }
    else main.innerHTML = `<div class="card warn"><div class="site">Cannot reach the box</div><p class="meta">${esc(e.message)}</p>
      <div class="row"><button id="again">Try again</button></div></div>`;
    const a = $('#again'); if (a) a.onclick = draw;
  } finally { busy = false; }
}
async function answer(b) {
  const c = b.closest('.card');
  c.querySelectorAll('button').forEach((x) => { x.disabled = true; });
  const site = c.querySelector('.site').textContent;
  try {
    const x = await json(await PhoneStore.call('/api/phone/requests/' + encodeURIComponent(c.dataset.id),
      { method: 'POST', body: JSON.stringify({ decision: b.dataset.d, span: b.dataset.s || '' }) }));
    toast((x.queued ? 'Sent: ' : '') + (b.dataset.d === 'allow' ? 'Allowed ' : 'Declined ') + site + (b.dataset.s === '1h' ? ' for an hour' : b.dataset.s === 'today' ? ' for today' : ''));
    setTimeout(draw, x.queued ? 3000 : 0);
  } catch (e) {
    toast(e.message);
    c.querySelectorAll('button').forEach((x) => { x.disabled = false; });
  }
}

async function doAct(b) {
  const c = b.closest('.card');
  const action = b.dataset.act;
  if (action === 'quarantine' && !confirm('Send this device to the group new devices wait in, until you let it in?')) return;
  if (action === 'block' && !confirm('Block this site for every group?')) return;
  c.querySelectorAll('button').forEach((x) => { x.disabled = true; });
  try {
    const x = await json(await PhoneStore.call('/api/phone/act', { method: 'POST', body: JSON.stringify({ id: c.dataset.alert, action }) }));
    toast(x.queued ? 'Sent: ' + ACT[action] : x.done);
    setTimeout(draw, x.queued ? 3000 : 0);
  } catch (e) {
    toast(e.message);
    c.querySelectorAll('button').forEach((x) => { x.disabled = false; });
  }
}

async function start() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/phone/sw.js', { scope: '/phone/' }).catch(() => {});
  if (!(await PhoneStore.get('key'))) return drawNotSetUp();
  try {
    me = await json(await PhoneStore.call('/api/phone/me'));
    await PhoneStore.set('away', me.away || '');
  } catch (e) {
    if (e.status === 401) { await PhoneStore.set('key', ''); return drawNotSetUp('This phone was removed or its key is not known'); }
    me = me || { name: 'This phone', user: '' };
  }
  draw();
}

$('#refresh').onclick = draw;
document.addEventListener('visibilitychange', () => { if (!document.hidden && me) draw(); });
setInterval(() => { if (!document.hidden && me) draw(); }, 30000);
const pairCode = (location.hash.match(/^#pair=([A-Za-z0-9_-]{8,64})$/) || [])[1];
(async () => {
  if (pairCode) drawPair(pairCode); else start();
})();
