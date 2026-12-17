// Wall screen: what needs attention now, for a NOC screen or kiosk. Read-only; refreshes itself.
// The link may carry a key (#key=...): it is sent in a header, never in the address the server logs.
'use strict';

const REFRESH = 15000;
const NEW_FOR = 5 * 60;
let last = null;      // last good feed
let lastOk = 0;       // when it arrived
let started = Date.now();

function hashParam(name) {
  const m = new RegExp('(?:^#|&)' + name + '=([^&]*)').exec(location.hash);
  return m ? decodeURIComponent(m[1]) : '';
}

function devName(a, names) {
  const n = a.name || (names && names[a.device]);
  const u = (a.user ? ' <span class="addr">· ' + esc(a.user) + '</span>' : '') +
    (a.via ? ' <span class="addr">· ' + esc(viaText(a)) + '</span>' : '');
  if (n && a.device) return '<b>' + esc(n) + '</b> <span class="addr">' + esc(a.device) + '</span>' + u;
  if (a.device) return '<b>' + esc(a.device) + '</b>' + u;
  return '<b>' + esc(a.mac || 'Unknown device') + '</b>';
}

// title, explanation, icon for each kind of alert
function describe(a) {
  const d = describe1(a);
  if (a.continued) {  // warn mode: the person clicked Continue
    d.title = d.title.replace(/ blocked$/, '') + ': continued past the warning';
    d.why = 'A warning was shown and the person chose to continue. ' + d.why;
  } else if (a.warned) {
    d.title = d.title.replace(/ blocked$/, '') + ': warning shown';
  } else if (a.monitored) {  // a category set to Monitor: let through, watched
    d.title = d.title.replace(/ blocked$/, ' allowed (monitored)');
    d.why = 'Monitored: this category is allowed for this group but watched. ' + d.why;
  } else if (a.audit) {  // enforcement off: it was let through
    d.title = d.title.replace(/ blocked$/, ' (would be blocked)');
    d.why = 'Audit only: this was not blocked. ' + d.why;
  }
  return d;
}
function describe1(a) {
  const cat = catName(a.category);
  switch (a.kind) {
    case 'security': return {
      icon: a.category === 'phishing' ? 'alert' : 'bug',
      title: { malware: 'Malware site blocked', phishing: 'Phishing site blocked', cryptojacking: 'Crypto-mining site blocked' }[a.category] || 'Known threat blocked',
      why: { malware: 'Something on this device tried to reach a site known to spread malware. It may be infected.',
        phishing: 'Someone may have clicked a scam or fake log-in link.',
        cryptojacking: 'A web page or program tried to use this device to mine crypto.' }[a.category] ||
        'This device tried to reach an address on a threat-intelligence list.',
      what: true };
    case 'adult': return { icon: 'eyeoff', title: 'Adult site blocked', why: 'Someone on this device tried to open an adult site.', what: true };
    case 'bypass': return a.category === 'doh' ? { icon: 'lock', title: 'Encrypted DNS blocked',
      why: 'A browser or app tried to send its lookups past the filter. Phones and browsers often try this on their own.', what: true }
      : { icon: 'lock', title: 'VPN or proxy blocked', why: 'Someone may be trying to get around the filter.', what: true };
    case 'blocked': return { icon: 'shieldx', title: (a.category === 'deny-list' ? 'Always-blocked site' : cat + ' site') + ' blocked',
      why: a.category === 'deny-list' ? 'This site is on an Always block list.' : 'Blocked by the policy.', what: true };
    case 'ids': return { icon: 'bug', title: 'Intrusion alert: ' + a.signature,
      why: (a.rule_category ? a.rule_category + '. ' : '') + 'Seen in this device\'s traffic by intrusion detection.', what: true };
    case 'request': return { icon: 'message', title: 'Asks for a blocked site',
      why: (a.who ? a.who + ': ' : '') + '\u201c' + (a.why || '') + '\u201d (answer it on the Requests page)', what: true };
    case 'search': return { icon: 'search', title: 'Worrying search: ' + (a.topic_label || a.topic),
      why: (a.terms && a.terms.length ? 'Searched ' + a.terms.map(function (t) { return '\u201c' + t + '\u201d'; }).join(', ') + '. '
        : '') + 'Seen with HTTPS inspection. The words are on the device\'s page for signed-in staff.', what: true };
    case 'remote': return { icon: 'monitor', title: 'Remote-control program: ' + (a.app_name || a.app) +
      (a.blocked ? ' (blocked)' : a.audit ? ' (would be blocked)' : ''),
      why: 'Scammers ask people to install programs like this to take over their computer. If nobody here expected ' +
        'a support session on this device, check on it now.', what: true };
    case 'download': return { icon: 'download', title: cat + (a.audit ? ' (would be blocked)' : ' blocked'),
      why: (a.files && a.files.length ? a.files.join(', ') + ' from ' + a.site + '. ' : '') +
        'Files like this can run on the computer. Check it was expected.', what: true };
    case 'virus': return { icon: 'bug', title: 'Virus ' + (a.audit ? 'found (would be blocked)' : 'blocked'),
      why: (a.viruses && a.viruses.length ? a.viruses.join(', ') + ' in ' : 'A virus in ') +
        (a.files && a.files.length ? a.files.join(', ') : 'a file') + ' from ' + a.site + '. ' +
        (a.audit ? 'The file was delivered (audit mode): check the computer.' : 'The file was not delivered.'), what: true };
    case 'dns_tunnel': return { icon: 'bug', title: 'Possible data hidden in DNS',
      why: num(a.count) + ' long random lookups under ' + a.site + ' in a day. Malware and data-theft tools can hide data this way.', what: true };
    case 'beacon': return { icon: 'clock', title: 'Regular check-ins to a rare server',
      why: 'Every ' + (a.every >= 90 ? Math.round(a.every / 60) + ' minutes' : a.every + ' seconds') + ' for ' + a.hours +
        ' hours. Malware often calls home like this; so do some update and monitoring tools.', what: true };
    case 'lookalike': return { icon: 'alert', title: 'Look-alike site',
      why: 'The name ' + a.why + '. Often a phishing link in an email or text.', what: true };
    case 'big_upload': return { icon: 'upload', title: 'Big upload',
      why: (a.bytes / 1e9).toFixed(1) + ' GB sent in a day' + (a.night ? ', mostly at night' : '') + '.', what: true };
    case 'first_vpn': return { icon: 'lock', title: 'First use of ' + a.app_name,
      why: 'Not seen on this device in the last 30 days. Someone may be trying to get around the filter.', what: true };
    case 'server_browse': case 'iot_browse': return { icon: a.kind === 'server_browse' ? 'server' : 'plug',
      title: (a.kind === 'server_browse' ? 'A server' : 'An IoT device') + ' is browsing',
      why: (a.sites || [a.site]).slice(0, 3).join(', ') + ' (' + a.count + ' lookups). ' + (a.kind === 'server_browse'
        ? 'Someone may be using the server as a PC.' : 'It may not be what it seems, or someone is using it.'), what: true };
    case 'new_device': return { icon: 'plus', title: 'New device on the network' + (a.waiting ? ' (waiting)' : ''),
      why: ([a.what, a.maker].filter(Boolean).join(' · ') || 'Not identified yet.') +
        (a.waiting ? ' Waiting to be let in: let it in on its page.' : '') };
    case 'service': return { icon: 'server', title: a.service + ' is not running',
      why: 'It normally restarts by itself within seconds. If this stays, check the Status page.' };
    case 'cert_rejected': return { icon: 'lock', title: 'Inspection certificate rejected',
      why: a.devices + (a.devices === 1 ? ' device' : ' devices') + ' turned down the inspection certificate on ' + a.sites +
        (a.sites === 1 ? ' site' : ' sites') + ' in the last day' + (a.suggest ? ' (' + a.suggest + ' suggested for Don\u2019t inspect)' : '') +
        '. See the HTTPS inspection page.' };
    case 'ca_missing': return { icon: 'lock', title: 'Inspection CA missing on PCs',
      why: a.count + (a.count === 1 ? ' PC' : ' PCs') + ' in inspected groups (' + (a.groups || []).join(', ') + ') do not trust the inspection CA' +
        (a.incomplete ? ' (' + a.incomplete + ' with an incomplete chain)' : '') + ', so they will see certificate warnings. Checked by the agent; see the HTTPS inspection page.' };
    case 'ids_drops': return { icon: 'bug', title: 'Intrusion detection is not keeping up',
      why: 'It missed ' + a.pct + '% of the traffic in the last hour, so attacks in that part were not checked. Traffic itself ' +
        'is not slowed. The box is too busy: see the Intrusions page.' };
    case 'ids_flows_missed': return { icon: 'bug', title: 'Connection checks are missing connections',
      why: 'Intrusion detection could not hand over ' + a.pct + '% of the connections in the last hour, so an address on an ' +
        'IP-reputation list that really got through may not have been noticed on devices with those rules silenced. ' +
        'Detection itself carried on. The box is too busy: see the Intrusions page.' };
    case 'unfiltered': return { icon: 'plug', title: 'Filtering is OFF',
      why: 'Traffic is passing through unfiltered (fail-open).' + (a.reason ? ' Reason: ' + a.reason : '') };
    case 'flapping': return { icon: 'plug', title: 'Bypass relays are flapping',
      why: a.count + ' drops to bypass in the last hour; each one drops the link for everyone for a moment.' +
        (a.reason ? ' Reason: ' + a.reason + '.' : '') + (a.hold >= 60 ? ' Now held in bypass for ' + Math.round(a.hold / 60) + ' min.' : '') };
    case 'lists_old': return { icon: 'list', title: 'Category lists are out of date',
      why: 'Last updated ' + ago(a.updated).toLowerCase() + '. Check the box\'s internet connection.' };
    case 'memory': return { icon: 'cpu', title: 'The box is low on memory',
      why: a.available_mb + ' MB free of ' + a.total_mb + ' MB. Large category lists use the most: turn one off on the Status page, or add memory.' };
    case 'files': return { icon: 'cpu', title: 'The filter is running short of open files',
      why: a.open + ' of ' + a.limit + ' files open (' + a.sockets + ' network sockets). At 95% it restarts itself, a pause of a few seconds.' };
    case 'hardware': return { icon: 'cpu', title: a.title, why: a.detail };
    case 'audit': return { icon: 'eyeoff', title: 'Audit only: nothing is being blocked',
      why: 'The policy is not enforced. What would be blocked is shown, but let through.' };
    default: return { icon: 'alert', title: cat, why: '' };
  }
}

const LEVEL_TEXT = { critical: 'Critical', serious: 'Serious', warning: 'Warning', info: 'Info' };

function alertHtml(a, names, now) {
  const d = describe(a);
  const fresh = !a.box && now - a.last < NEW_FOR;
  const who = a.kind === 'new_device' || d.what ? '<div class="who">' + devName(a, names) +
    (d.what ? ' <span class="arrow">→</span> <span class="site">' + esc(a.site) + '</span>' : '') +
    '</div>' + (a.kind === 'ids' && othersText(a) ? '<div class="who others-line">' + esc(othersText(a)) + '</div>' : '') : '';
  const meta = a.box ? '<span class="lvl">' + esc(LEVEL_TEXT[a.level]) + '</span><span class="muted">Now</span>'
    : '<span class="lvl">' + esc(LEVEL_TEXT[a.level]) + '</span>' +
      (a.count > 1 ? '<span class="count">×' + esc(num(a.count)) + '</span>' : '') +
      '<span class="muted">' + esc(ago(a.last)) + '</span>';
  return '<li class="alert lv-' + esc(a.level) + (fresh ? ' fresh' : '') + '"><span class="a-icon">' + icon(d.icon) +
    '</span><div class="a-body"><div class="a-title">' + esc(d.title) + (fresh ? '<span class="new">New</span>' : '') +
    '</div>' + who + '<div class="why">' + esc(d.why) + '</div></div><div class="a-meta">' + meta + '</div></li>';
}

function banner(f) {
  const n = f.alerts.length;
  const crit = f.alerts.filter(function (a) { return a.level === 'critical'; }).length;
  const filt = f.filtering === 'bypass' ? 'Filtering is OFF' : f.mode === 'audit' ? 'Audit only: nothing is blocked'
    : f.mode === 'warn' ? 'Warn mode: warnings instead of blocks'
    : f.filtering === 'inline' ? 'Filtering is on' : 'Filtering state unknown';
  const sub = [filt, f.services_ok ? 'all services running' : 'a service is down',
    num(f.stats.online) + ' device' + (f.stats.online === 1 ? '' : 's') + ' active now'].join(' · ');
  const title = n === 0 ? 'All clear' : crit ? crit + (crit === 1 ? ' critical alert' : ' critical alerts') +
    (n > crit ? ', ' + (n - crit) + ' more' : '') : n + (n === 1 ? ' thing needs' : ' things need') + ' attention';
  return '<section class="banner st-' + esc(f.state) + '"><span class="b-icon">' +
    icon(f.state === 'ok' ? 'check' : f.state === 'critical' ? 'shieldx' : 'alert') + '</span><div><h1>' + esc(title) +
    '</h1><p>' + esc(n === 0 ? 'Nothing needs attention right now. ' + sub : sub) + '</p></div></section>';
}

function tile(accent, ic, value, label) {
  return '<div class="card accent-' + accent + ' tile"><span class="stat-icon">' + icon(ic) + '</span><div><div class="t-value">' +
    esc(value) + '</div><div class="t-label">' + esc(label) + '</div></div></div>';
}

function chart(s) {
  const max = Math.max.apply(null, s.hours.map(function (h) { return h[0]; }).concat([1]));
  const bars = s.hours.map(function (h, i) {
    const t = new Date((s.hours_start + i * 3600) * 1000);
    const label = t.toLocaleTimeString(...LOC({ hour: 'numeric' }));
    return '<div class="wbar" title="' + esc(label + ': ' + num(h[0]) + ' lookups, ' + num(h[1]) + ' blocked') + '">' +
      '<div class="wfill" data-h="' + (100 * h[0] / max).toFixed(1) + '"><div class="wblock" data-h="' +
      (h[0] ? Math.min(100, 100 * h[1] / h[0]) : 0).toFixed(1) + '"></div></div></div>';
  }).join('');
  const ticks = [0, 6, 12, 18, 24].map(function (i) {
    return '<span>' + esc(new Date((s.hours_start + i * 3600) * 1000).toLocaleTimeString(...LOC({ hour: 'numeric' }))) + '</span>';
  }).join('');
  return '<div class="legend"><span><i class="key ok"></i>Lookups</span><span><i class="key bad"></i>Blocked</span></div>' +
    '<div class="wchart">' + bars + '</div><div class="wticks">' + ticks + '</div>';
}

function catBars(cats) {
  if (!cats.length) return '<p class="empty">Nothing blocked in the last 24 hours.</p>';
  const max = cats[0][1] || 1;
  return '<ul class="bars">' + cats.map(function (c) {
    return '<li><div class="row"><span class="name">' + esc(catName(c[0])) + '</span><span class="num">' + esc(num(c[1])) +
      '</span></div><div class="track"><div class="fill" data-w="' + (100 * c[1] / max).toFixed(1) + '"></div></div></li>';
  }).join('') + '</ul>';
}

function recentHtml(f) {
  if (!f.stats.recent.length) return '<p class="empty">Nothing blocked yet.</p>';
  return '<ul class="recent">' + f.stats.recent.slice(0, 7).map(function (r) {
    return '<li><span class="r-time">' + esc(new Date(r.t * 1000).toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' }))) +
      '</span><span class="r-main"><span class="r-site">' + esc(r.site) + '</span><span class="r-dev">' +
      esc(f.names[r.device] || r.device) + ' · ' + esc(catName(r.category)) + (r.via && r.via !== r.device ? ' · via ' +
        esc(f.names[r.via] || r.via) + (r.match === 'dnslog' ? ' (DNS log)' : '') : '') + '</span></span></li>';
  }).join('') + '</ul>';
}

function draw(f) {
  const main = document.getElementById('wall');
  const now = f.time;
  const shown = f.alerts.slice(0, 12);
  const more = f.alerts.length - shown.length;
  const list = f.alerts.length ? '<ul class="alerts">' + shown.map(function (a) { return alertHtml(a, f.names, now); }).join('') +
    '</ul>' + (more > 0 ? '<p class="more">and ' + more + ' more - open the web interface to see them all.</p>' : '')
    : '<div class="calm">' + icon('check') + '<p>No alerts in the last ' + (f.keep_hours === 1 ? 'hour' : esc(String(f.keep_hours || 24)) + ' hours') + '.</p><p class="muted">Blocked threats, adult sites, ' +
      'VPN attempts, new devices and problems with the box show up here.</p></div>';
  const s = f.stats;
  main.innerHTML = banner(f) + '<div class="wall-grid"><section class="card ' + (f.alerts.length ? 'accent-red' : 'accent-green') + ' attn"><div class="card-head">' + icon('alert') +
    '<h2>Needs attention</h2><span class="right">Seen in the last ' + (f.keep_hours === 1 ? 'hour' : esc(String(f.keep_hours || 24)) + ' hours') + '</span></div>' + list + '</section><div class="side">' +
    '<div class="tiles">' + tile('blue', 'globe', num(s.lookups), 'Lookups') + tile('red', 'shieldx', num(s.blocks), 'Blocked') +
    tile('green', 'monitor', num(s.devices), 'Devices') + tile('amber', 'data', bytes(s.data), 'Data') + '</div>' +
    '<section class="card accent-blue"><div class="card-head">' + icon('activity') + '<h2>Activity</h2><span class="right">Last 24 hours</span></div>' +
    '<div class="card-body">' + chart(s) + '</div></section>' +
    '<div class="side-two"><section class="card accent-purple"><div class="card-head">' + icon('tag') + '<h2>Blocked by category</h2></div>' +
    catBars(s.categories) + '</section><section class="card accent-teal"><div class="card-head">' + icon('clock') +
    '<h2>Latest blocks</h2></div>' + recentHtml(f) + '</section></div></div></div>';
  main.querySelectorAll('[data-w]').forEach(function (el) { el.style.width = el.dataset.w + '%'; });
  main.querySelectorAll('[data-h]').forEach(function (el) { el.style.height = el.dataset.h + '%'; });
}

function message(iconName, title, text) {
  document.getElementById('wall').innerHTML = '<div class="wall-msg">' + icon(iconName) + '<h1>' + esc(title) + '</h1><p>' +
    esc(text) + '</p></div>';
}

function setUpdated(ok) {
  const u = document.getElementById('updated');
  u.classList.toggle('bad', !ok);
  document.getElementById('updated-text').textContent = ok ? 'Live' :
    lastOk ? 'Connection lost · showing ' + new Date(lastOk).toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' })) : 'Cannot reach the box';
}

// The organisation's name and logo from Branding: in the header and the browser tab
async function loadBrand() {
  let b;
  try {
    const r = await fetch('/api/branding/public', { credentials: 'same-origin', cache: 'no-store' });
    if (!r.ok) return;
    b = await r.json();
  } catch (e) { return; }
  if (!b || !b.name && !b.logo) return;
  const top = document.getElementById('brand');
  if (b.logo) {
    const img = top.querySelector('img');
    img.className = 'brand-logo';
    img.src = '/api/branding/logo?v=' + encodeURIComponent(b.v);
  }
  if (b.name) top.querySelector('.brand-name').textContent = b.name;
  document.title = 'Wall screen - ' + (b.name || 'Cairnstone Web Filter');
}

async function load() {
  const key = hashParam('key');
  try {
    const r = await fetch('/api/wall/feed', { credentials: 'same-origin', cache: 'no-store',
      // (a wall screen is meant to stay on: it counts as someone watching, so it is not signed out for being idle)
      headers: key ? { 'X-Wall-Key': key } : { 'X-WSA-Active': '1' } });
    if (r.status === 403) {
      const d = await r.json().catch(function () { return {}; });
      last = null;
      setUpdated(true);
      if (d.detail === 'off') message('tv', 'The wall screen is turned off', 'An administrator can turn it on in the web interface, under Wall screen.');
      else message('lock', key ? 'This link\'s key is no longer valid' : 'This wall screen needs its link',
        'Open the full link from the web interface, under Wall screen. A new key may have been made.');
      return;
    }
    if (!r.ok) throw new Error('HTTP ' + r.status);
    last = await r.json();
    lastOk = Date.now();
    setUpdated(true);
    draw(last);
  } catch (e) {
    setUpdated(false);
    if (!last) message('plug', 'Cannot reach the box', 'Trying again every few seconds.');
  }
}

function tick() {
  const d = new Date();
  document.getElementById('clock').innerHTML = '<b>' + esc(d.toLocaleTimeString(...LOC({ hour: '2-digit', minute: '2-digit' }))) +
    '</b><span>' + esc(d.toLocaleDateString(...LOC({ weekday: 'short', month: 'short', day: 'numeric' }))) + '</span>';
}

// Big screens (a 4K TV): scale the whole page so it looks like the 1920x1080 layout, just sharper.
// ?zoom in the link (#zoom=1.5) overrides it.
function fitScreen() {
  const want = parseFloat(hashParam('zoom'));
  const z = want > 0.4 && want < 5 ? want : Math.max(1, Math.min(window.innerWidth / 1920, window.innerHeight / 1080));
  const root = document.documentElement;
  root.style.zoom = z === 1 ? '' : String(z);
  const fixed = z !== 1 && window.innerWidth > 1100;
  document.body.style.height = fixed ? (window.innerHeight / z) + 'px' : '';
  document.body.style.minHeight = fixed ? '0' : '';
}

function setup() {
  fitScreen();
  window.addEventListener('resize', fitScreen);
  drawIcons(document);
  const themeBtn = document.getElementById('theme');
  function themeIcon() {
    const t = document.documentElement.getAttribute('data-theme');
    themeBtn.innerHTML = icon(t === 'light' ? 'moon' : 'sun');
  }
  themeIcon();
  themeBtn.addEventListener('click', function () {
    const t = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('wsa-theme', t); } catch (e) { /* storage blocked */ }
    themeIcon();
  });
  document.getElementById('full').addEventListener('click', function () {
    if (document.fullscreenElement) document.exitFullscreen();
    else if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen();
  });
  window.addEventListener('hashchange', function () { fitScreen(); load(); });
  loadFormat().then(function () { tick(); setInterval(tick, 1000); load(); });
  loadBrand();
  setInterval(function () {
    // a kiosk runs for weeks: reload now and then to pick up a newer version of this page
    if (Date.now() - started > 6 * 3600 * 1000 && lastOk && Date.now() - lastOk < REFRESH * 2) location.reload();
    else load();
  }, REFRESH);
}

setup();
