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
    ${askBtn('a', a.id)}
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
    </div>${askBtn('r', x.id)}</div>`;
}
async function draw() {
  if (busy || view !== 'list') return;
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
    lastList = list;
    if (me.assistant) h += `<div class="row askrow"><button class="ask" data-ask="">${ASK_ICON}Ask the Assistant</button></div>`;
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
    main.querySelectorAll('.card[data-alert] .acts button').forEach((b) => { b.onclick = () => doAct(b); });
    const pb = $('#push');
    if (pb) pb.onclick = () => turnOn(me).catch((e) => toast(e.message));
    main.querySelectorAll('.card[data-id] .acts button').forEach((b) => { b.onclick = () => answer(b); });
    main.querySelectorAll('button[data-ask]').forEach((b) => { b.onclick = () => openAsk(b.dataset.ask); });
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

// ---- the Assistant (Settings, Phone app; on the office Wi-Fi or the VPN only) ----
let view = 'list';
let lastList = null;
let chat = [];       // [{q, a, steps, error}]
let asking = null;   // the job being answered
const ASK_ICON = '<svg viewBox="0 0 24 24"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/></svg>';
function askBtn(kind, id) {
  return me && me.assistant ? `<button class="ask askbtn" data-ask="${kind}:${esc(id)}">${ASK_ICON}Ask about this</button>` : '';
}
// The question a request or alert starts with (edited before it is sent)
function starter(ref) {
  const [kind, id] = [ref.slice(0, 1), ref.slice(2)];
  const l = lastList || {};
  if (kind === 'r') {
    const x = [...(l.pending || []), ...(l.done || [])].find((y) => y.id === id);
    if (!x) return '';
    return `${x.who || 'Someone'}${x.device ? ' on ' + x.device : ''} asked for access to ${x.site}` +
      `${x.category ? ' (' + x.category + ')' : ''}${x.group ? ', policy group ' + x.group : ''}` +
      `${x.why ? '. Their reason: "' + x.why + '"' : ''}. What has this person and device been doing on the network ` +
      'recently, has this site or anything like it been asked for or blocked before, and is there anything that ' +
      'should make me decline?';
  }
  const a = (l.alerts || []).find((y) => y.id === id);
  if (!a) return '';
  return `About this alert: "${a.text}"${a.device ? ' (device ' + (a.name && a.name !== a.device ? a.name + ', ' : '') + a.device + ')' : ''}. ` +
    'What else has this device and the person using it been doing recently, and how worried should I be?';
}
// The answer's Markdown, made safe: escaped first, then bold, code, lists, headings and tables
function md(text) {
  const inline = (t) => esc(t).replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
  const out = [];
  let list = null, table = null, para = [];
  const flush = () => {
    if (para.length) { out.push('<p>' + para.map(inline).join('<br>') + '</p>'); para = []; }
    if (list) { out.push(`<${list.tag}>` + list.items.map((i) => '<li>' + inline(i) + '</li>').join('') + `</${list.tag}>`); list = null; }
    if (table) {
      const rows = table.filter((r) => !/^\s*\|?[\s:|-]+\|?\s*$/.test(r)).map((r) => r.trim().replace(/^\||\|$/g, '').split('|'));
      out.push('<div class="tbl"><table>' + rows.map((c, i) => '<tr>' + c.map((x) => (i ? '<td>' : '<th>') + inline(x.trim()) + (i ? '</td>' : '</th>')).join('') + '</tr>').join('') + '</table></div>');
      table = null;
    }
  };
  for (const line of String(text || '').split('\n')) {
    let m;
    if (/^\s*\|.*\|\s*$/.test(line)) { if (!table) { flush(); table = []; } table.push(line); continue; }
    if ((m = line.match(/^\s*[-*•]\s+(.*)/)) || (m = line.match(/^\s*\d+[.)]\s+(.*)/))) {
      const tag = /^\s*\d/.test(line) ? 'ol' : 'ul';
      if (!list || list.tag !== tag) { flush(); list = { tag, items: [] }; }
      list.items.push(m[1]); continue;
    }
    if ((m = line.match(/^\s*#{1,6}\s+(.*)/))) { flush(); out.push('<p class="h">' + inline(m[1]) + '</p>'); continue; }
    if (!line.trim()) { flush(); continue; }
    if (list || table) flush();
    para.push(line);
  }
  flush();
  return out.join('');
}
function openAsk(ref) {
  view = 'ask';
  drawAsk(ref ? starter(ref) : '');
  window.scrollTo(0, 0);
}
function drawAsk(prefill) {
  const draft = prefill != null ? prefill : (($('#q') || {}).value || '');
  let h = `<div class="row backrow"><button id="back">‹ Requests and alerts</button>${chat.length ? '<button id="new">New question</button>' : ''}</div>
    <h2>Ask the Assistant</h2>`;
  if (!chat.length) h += `<div class="card note"><p class="meta">Ask about anyone or anything on the network: what a person or device has been doing, why a site was blocked, what an alert means. It looks things up on the box, then answers. Every question goes in the Admin log.</p></div>`;
  for (const t of chat) {
    h += `<div class="card qa"><div class="q">${esc(t.q)}</div>` +
      (t.steps && t.steps.length ? `<div class="meta steps">Looked up: ${esc([...new Set(t.steps.map((s) => s.label))].join(', '))}</div>` : '') +
      (t.error ? `<p class="err">${esc(t.error)}</p>` : t.a ? `<div class="a">${md(t.a)}</div>` : '<p class="meta thinking">Looking things up and thinking…</p>') + '</div>';
  }
  h += `<div class="card"><label for="q">${chat.length ? 'Ask more about it' : 'Your question'}</label>
    <textarea id="q" rows="5" maxlength="2000" placeholder="For example: what has Pat been doing this week?">${esc(draft)}</textarea>
    <div class="row"><button class="primary" id="send"${asking ? ' disabled' : ''}>Ask</button></div></div>`;
  main.innerHTML = h;
  $('#back').onclick = () => { view = 'list'; draw(); };
  const n = $('#new'); if (n) n.onclick = () => { if (!asking) { chat = []; drawAsk(''); } };
  $('#send').onclick = send;
  const last = main.querySelector('.card.qa:last-of-type');
  if (last && prefill == null) last.scrollIntoView({ block: 'start' });
}
async function send() {
  const q = $('#q').value.trim();
  if (!q || asking) return;
  const history = chat.filter((t) => t.a && !t.error).slice(-6).map((t) => ({ q: t.q, a: t.a.slice(0, 20000) }));
  const turn = { q, a: '', steps: [], error: '' };
  chat.push(turn);
  try {
    asking = await json(await PhoneStore.call('/api/phone/ask', { method: 'POST', office: true, body: JSON.stringify({ question: q, history }) }));
  } catch (e) {
    turn.error = e.message === 'The box cannot be reached: connect to the office Wi-Fi or the VPN.' || e.name === 'TypeError'
      ? 'The Assistant answers on the office Wi-Fi or the VPN only.' : e.message;
    asking = null; drawAsk(q); return;
  }
  drawAsk('');
  while (asking) {
    await new Promise((ok) => setTimeout(ok, 2000));
    try {
      const j = await json(await PhoneStore.call('/api/phone/ask/' + encodeURIComponent(asking.id), { office: true }));
      turn.steps = j.steps || [];
      if (j.status !== 'running') { turn.a = j.answer || ''; turn.error = j.answer ? '' : (j.error || 'No answer came back.'); asking = null; }
    } catch (e) { turn.error = e.message; asking = null; }
    if (view === 'ask') drawAsk();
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

$('#refresh').onclick = () => (view === 'list' ? draw() : drawAsk());
document.addEventListener('visibilitychange', () => { if (!document.hidden && me) draw(); });
setInterval(() => { if (!document.hidden && me) draw(); }, 30000);
const pairCode = (location.hash.match(/^#pair=([A-Za-z0-9_-]{8,64})$/) || [])[1];
(async () => {
  if (pairCode) drawPair(pairCode); else start();
})();
