// The sign-in page for devices the domain does not know (signin.py): a phone or a personal laptop gets its person's
// policy group. The password goes to the box over HTTPS, which checks it with the directory and does not keep it.
'use strict';
(function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const time = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  async function call(method, path, body) {
    const r = await fetch(path, { method, credentials: 'omit', headers: { 'Content-Type': 'application/json', 'X-WSA': '1' },
      body: body ? JSON.stringify(body) : undefined });
    const x = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof x.detail === 'string' ? x.detail : 'Something went wrong (' + r.status + ').');
    return x;
  }
  function draw(me) {
    const b = $('si-body');
    try { if (!localStorage.getItem('wsa-theme') && me.theme) document.documentElement.setAttribute('data-theme', me.theme); } catch (e) { /* */ }
    const group = me.group ? '<dt>Policy</dt><dd>' + esc(me.group) + '</dd>' : '';
    if (me.signed_in) {
      b.innerHTML = '<p class="si-ok">Signed in as <b>' + esc(me.signed_in.name) + '</b></p><dl class="kv">' +
        '<dt>Account</dt><dd>' + esc(me.signed_in.user) + '</dd>' + group + '<dt>Until</dt><dd>' + esc(time(me.signed_in.until)) + '</dd>' +
        '<dt>This device</dt><dd class="mono">' + esc(me.ip) + '</dd></dl>' +
        '<p class="muted small">Sign out before you hand this device to someone else. It also ends by itself at that time.</p>' +
        '<div class="btn-row"><button type="button" class="btn ghost" id="si-out">Sign out</button></div>';
      $('si-out').onclick = async () => { try { draw(await call('POST', '/api/signin/out')); } catch (e) { alert(e.message); } };
      return;
    }
    if (me.domain_user) {
      b.innerHTML = '<p>This computer is signed in to the domain as <b>' + esc(me.domain_user) + '</b>: it already has their access.</p>' +
        (group ? '<dl class="kv">' + group + '</dl>' : '');
      return;
    }
    if (!me.enabled) {
      b.innerHTML = '<p>Signing in here is not turned on. Ask IT if you need your own access on this device.</p>';
      return;
    }
    b.innerHTML = '<form id="si-form" autocomplete="on" class="si-form">' +
      '<label>User name<input name="user" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus placeholder="name or name@example.com"></label>' +
      '<label>Password<input name="password" type="password" autocomplete="current-password" required></label>' +
      '<button class="btn" type="submit">Sign in</button><p class="form-error" id="si-err" hidden></p>' +
      '<p class="muted small">For ' + esc(me.hours) + ' hours, on this device only (' + esc(me.ip) + ')' + (me.group ? '; now: ' + esc(me.group) : '') + '.</p></form>';
    $('si-form').onsubmit = async (ev) => {
      ev.preventDefault();
      const f = ev.target, err = $('si-err');
      f.querySelector('button').disabled = true; err.hidden = true;
      try { draw(await call('POST', '/api/signin', { user: f.user.value.trim(), password: f.password.value })); }
      catch (e) { err.textContent = e.message; err.hidden = false; f.password.value = ''; f.querySelector('button').disabled = false; f.password.focus(); }
    };
  }
  (async () => {
    try {
      const br = await call('GET', '/api/branding/public');
      if (br.name) { $('si-org').textContent = br.name; $('si-sub').textContent = 'Sign in to the network with your work account: this device gets your own access.'; }
      if (br.logo) $('si-logo').src = '/api/branding/logo?v=' + encodeURIComponent(br.v || '');
    } catch (e) { /* the page works without it */ }
    try { draw(await call('GET', '/api/signin/me')); } catch (e) { $('si-body').innerHTML = '<p class="form-error">' + esc(e.message) + '</p>'; }
  })();
})();
