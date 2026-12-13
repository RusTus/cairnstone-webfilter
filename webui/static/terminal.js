// The web terminal (Settings, Terminal; see terminal.py). Opened with a one-use ticket in the address (#t=...).
(function () {
  'use strict';
  const q = new URLSearchParams(location.hash.slice(1));
  const ticket = q.get('t') || '';
  const idleMin = parseInt(q.get('idle') || '15', 10);
  history.replaceState(null, '', location.pathname);  // the ticket is used once; keep it out of the address bar
  const $ = function (id) { return document.getElementById(id); };
  const css = getComputedStyle(document.documentElement);
  const v = function (n) { return css.getPropertyValue(n).trim(); };
  const light = css.getPropertyValue('color-scheme').trim() === 'light';
  const term = new Terminal({
    cursorBlink: true, fontSize: 14, scrollback: 5000, allowProposedApi: false,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
    theme: light ? { background: '#ffffff', foreground: '#1f2933', cursor: v('--blue'), selectionBackground: '#cfe0f0',
      black: '#1f2933', red: '#c62f2b', green: '#1e8a4c', yellow: '#a86b00', blue: '#2f6f9f', magenta: '#7a52c7', cyan: '#127f8f', white: '#6b7785' }
      : { background: '#0e1318', foreground: '#e6e9ee', cursor: v('--green'), selectionBackground: '#2c4a66',
      black: '#2c3540', red: '#ff7a68', green: '#3cc98d', yellow: '#f7b545', blue: '#79aedb', magenta: '#a184e6', cyan: '#2fb6c9', white: '#e6e9ee' },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('term'));
  fit.fit();
  let ws = null, opened = 0, last = Date.now(), closed = false;
  const state = function (t, cls) { $('t-state').textContent = t; $('t-dot').className = 'term-live' + (cls ? ' ' + cls : ''); };
  const pad = function (n) { return (n < 10 ? '0' : '') + n; };
  const dur = function (s) { s = Math.max(0, Math.floor(s)); const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
    return (h ? h + ':' + pad(m) : m) + ':' + pad(s % 60); };
  function end(text) {
    if (closed) return;
    closed = true;
    state('Closed', 'off');
    $('t-over-text').textContent = text ? text.charAt(0).toUpperCase() + text.slice(1) + '.' : '';
    $('t-over').hidden = false;
    term.options.disableStdin = true;
  }
  function toast(t) { const el = $('t-toast'); el.textContent = t; el.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(function () { el.hidden = true; }, 8000); }
  if (!ticket) { end('no ticket: open the terminal from Settings, Terminal'); return; }
  ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/api/terminal/ws?ticket=' + encodeURIComponent(ticket));
  ws.binaryType = 'arraybuffer';
  const send = function (o) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(o)); };
  const size = function () { fit.fit(); send({ r: [term.cols, term.rows] }); };
  ws.onopen = function () { opened = Date.now(); state('Connected', 'on'); size(); term.focus(); };
  ws.onmessage = function (ev) {
    if (typeof ev.data !== 'string') { term.write(new Uint8Array(ev.data)); return; }
    let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
    if (m.notice) toast(m.notice);
    if (m.closed) end(m.closed);
  };
  ws.onclose = function (ev) { end(ev.code === 4403 ? 'refused: the ticket is used up or too old, or the terminal is off' : 'the connection ended'); };
  term.onData(function (d) { last = Date.now(); $('t-toast').hidden = true; send({ i: d }); });
  window.addEventListener('resize', size);
  setInterval(function () {
    if (closed || !opened) return;
    $('t-open').textContent = dur((Date.now() - opened) / 1000);
    const left = idleMin * 60 - (Date.now() - last) / 1000;
    $('t-idle').textContent = dur(left);
    $('t-idle-chip').classList.toggle('soon', left < 60);
  }, 1000);
})();

// The organisation's name from Branding in the browser tab
fetch('/api/branding/public', { credentials: 'same-origin', cache: 'no-store' })
  .then(function (r) { return r.ok ? r.json() : null; })
  .then(function (b) { if (b && b.name) document.title = 'Terminal - ' + b.name; })
  .catch(function () { /* keep the default title */ });
