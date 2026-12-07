// The block page shown by the extension while away (background.js sends the tab here). What was blocked comes in the
// address (#...); the texts come from the box with the rules (Branding and Language, as on the box's own page).
'use strict';
const $ = (id) => document.getElementById(id);
let v = {};
try { v = JSON.parse(decodeURIComponent(location.hash.slice(1))); } catch (e) { /* nothing to show */ }
const send = (msg) => chrome.runtime.sendMessage(msg).catch(() => null);

function fill(s, vals) {
  return String(s || '').replace(/\{(\w+)\}/g, (m, k) => (vals[k] !== undefined ? vals[k] : m));
}

// The language: the box's setting, or (Settings, Language: each visitor's own) the first of this browser's languages
// the box has texts for, as the box's own block page does with Accept-Language.
function pickLang(info) {
  const langs = info.langs || {};
  for (const l of navigator.languages || [navigator.language || '']) {
    const code = String(l || '').toLowerCase().split('-')[0];
    if (langs[code]) return code;
  }
  return info.lang || 'en';
}

async function show() {
  const info = (await send({ cmd: 'texts' })) || {};
  const lang = pickLang(info);
  const t = (info.langs && info.langs[lang]) || info.texts || {}, cats = t.cats || {};
  document.documentElement.lang = lang;
  const label = cats[v.category] || String(v.category || '').replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
  const vals = { site: v.site || '', category: label, policy: info.group || '', organisation: info.name || '',
    contact: info.contact || '', minutes: info.warn_minutes || 10, device: '' };
  const warn = v.action === 'warn';
  document.documentElement.dataset.theme = ['light', 'auto', 'dark'].indexOf(info.theme) >= 0 ? info.theme : 'auto';
  document.title = (warn ? t.page_sure : t.page_blocked) || document.title;
  $('card').classList.toggle('warn', warn);
  $('org').textContent = info.name || '';
  $('title').textContent = fill(warn ? t.warn_title : t.block_title, vals) || 'This site is blocked';
  $('site').textContent = v.site || '';
  $('away').textContent = t.away_blocked || 'Blocked by this browser (away from the office)';
  $('l-cat').textContent = t.category || 'Category';
  $('cat').textContent = label;
  $('l-policy').textContent = t.policy || 'Policy';
  $('policy').textContent = info.group || '-';
  $('l-time').textContent = t.time || 'Time';
  $('time').textContent = new Date((v.t || Date.now() / 1000) * 1000).toLocaleString();
  $('text').textContent = fill(warn ? t.warn_text : t.block_text, vals);
  if (warn) {
    $('warn').hidden = false;
    $('go').textContent = t.continue || 'Continue to the site';
    $('opens').textContent = fill(t.opens_for || '', vals);
    $('go').onclick = async () => {
      $('go').disabled = true;
      await send({ cmd: 'continue', site: v.site, minutes: info.warn_minutes || 10 });
      location.replace(v.url);
    };
  }
  if (info.requests) {
    $('ask').hidden = false;
    $('ask-intro').textContent = t.ask_intro || '';
    $('l-name').textContent = t.your_name || 'Your name';
    $('l-why').textContent = t.why_need || 'Why do you need it?';
    $('send').textContent = t.ask_button || 'Ask for access';
    $('form').onsubmit = async (e) => {
      e.preventDefault();
      if (!$('why').value.trim()) { $('why').setCustomValidity(t.say_why || 'Say why you need the site.'); $('why').reportValidity(); return; }
      $('send').disabled = true;
      await send({ cmd: 'ask', site: v.site, who: $('name').value, why: $('why').value, category: v.category });
      $('ask').hidden = true;
      $('sent').hidden = false;
      $('sent').textContent = (t.sent || 'Request sent') + '. ' + (t.sent_text || '');
    };
    $('why').oninput = () => $('why').setCustomValidity('');
  } else if (t.ask_contact && info.contact) {
    $('note').textContent = fill(t.ask_contact, vals);
  }
  // matched by the away filter only: it can be wrong by chance, so ask the box
  if (v.check) {
    const c = await send({ cmd: 'check', site: v.site });
    if (c && c.ok && !c.block && !c.warn) { location.replace(v.url); return; }
    if (!c || !c.ok) $('note').textContent = t.away_unreached || 'The filter box could not be reached to confirm this, so the site stays blocked for now.';
  }
}
show();
