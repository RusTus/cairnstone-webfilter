// The phone app's service worker: a push from the box says only "something new"; this asks the box what, shows a
// notification for each new access request with Allow and Decline, and answers from the notification.
'use strict';
importScripts('/phone/store.js');
const SHELL = ['/phone/', '/phone/app.js', '/phone/store.js', '/phone/phone.css', '/phone/manifest.webmanifest', '/phone/icon-192.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open('phone-v1').then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || SHELL.indexOf(u.pathname) < 0) return;
  // the page from the box when it answers (always the newest), else the copy kept here
  e.respondWith(fetch(e.request, { signal: AbortSignal.timeout(4000) }).then((r) => {
    const copy = r.clone();
    caches.open('phone-v1').then((c) => c.put(e.request, copy));
    return r;
  }).catch(() => caches.match(e.request)));
});

async function showNew() {
  let data;
  try {
    const r = await PhoneStore.call('/api/phone/requests');
    if (!r.ok) throw new Error(String(r.status));
    data = await r.json();
  } catch (e) {
    return self.registration.showNotification('New access request', { body: 'Open the app to see it.', tag: 'summary',
      icon: '/phone/icon-192.png', badge: '/phone/badge.png' });
  }
  const told = (await PhoneStore.get('told')) || [];
  const fresh = data.pending.filter((x) => told.indexOf(x.id) < 0);
  await PhoneStore.set('told', data.pending.map((x) => x.id).concat(told).slice(0, 200));
  if (!fresh.length) {
    return self.registration.showNotification(data.pending.length ? data.pending.length + ' access request' + (data.pending.length > 1 ? 's' : '') + ' waiting' : 'No requests waiting',
      { tag: 'summary', icon: '/phone/icon-192.png', badge: '/phone/badge.png', silent: !data.pending.length });
  }
  for (const x of fresh.slice(0, 5)) {
    const who = [x.who, x.device].filter(Boolean).join(' · ');
    await self.registration.showNotification('Access request: ' + x.site, {
      body: (who ? who + '\n' : '') + (x.why || '') + (x.group ? '\nPolicy: ' + x.group : ''),
      tag: 'req-' + x.id, data: { id: x.id, site: x.site }, requireInteraction: true,
      icon: '/phone/icon-192.png', badge: '/phone/badge.png',
      actions: [{ action: 'allow', title: 'Allow' }, { action: 'decline', title: 'Decline' }],
    });
  }
}

self.addEventListener('push', (e) => e.waitUntil(showNew()));

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const d = e.notification.data || {};
  if (d.id && (e.action === 'allow' || e.action === 'decline')) {
    e.waitUntil((async () => {
      let text;
      try {
        const r = await PhoneStore.call('/api/phone/requests/' + encodeURIComponent(d.id),
          { method: 'POST', body: JSON.stringify({ decision: e.action }) });
        const x = await r.json().catch(() => ({}));
        text = r.ok ? (x.queued ? 'Sent: ' : '') + (e.action === 'allow' ? 'Allowed: ' : 'Declined: ') + d.site : (x.detail || 'Could not answer') + ' (' + d.site + ')';
      } catch (err) { text = 'The box cannot be reached: open the app to try again.'; }
      await self.registration.showNotification(text, { tag: 'done-' + d.id, icon: '/phone/icon-192.png', badge: '/phone/badge.png', silent: true });
    })());
    return;
  }
  e.waitUntil(self.clients.matchAll({ type: 'window' }).then((ws) => {
    for (const w of ws) if (w.url.indexOf('/phone/') >= 0) return w.focus();
    return self.clients.openWindow('/phone/' + (d.id ? '#req=' + d.id : ''));
  }));
});
