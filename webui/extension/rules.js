// Blocking while away: what the box would do with a page, from its rules and the away filter
// (webui/wsaweb/awayblock.py and dnsfilter/src/awayfilter.rs). No browser calls here: background.js uses it, and so
// does the test (webui/tests/test_rules.js, with Node).
'use strict';

function murmur3(bytes, seed) {
  let h = seed >>> 0;
  const n = bytes.length, end = n & ~3;
  for (let i = 0; i < end; i += 4) {
    let k = bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24);
    k = Math.imul(k, 0xcc9e2d51); k = (k << 15) | (k >>> 17); k = Math.imul(k, 0x1b873593);
    h ^= k; h = (h << 13) | (h >>> 19); h = (Math.imul(h, 5) + 0xe6546b64) | 0;
  }
  let k = 0;
  switch (n & 3) {
    case 3: k ^= bytes[end + 2] << 16; // falls through
    case 2: k ^= bytes[end + 1] << 8; // falls through
    case 1: k ^= bytes[end];
      k = Math.imul(k, 0xcc9e2d51); k = (k << 15) | (k >>> 17); k = Math.imul(k, 0x1b873593); h ^= k;
  }
  h ^= n;
  return fmix(h);
}

function fmix(h) {
  h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b); h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35); h ^= h >>> 16;
  return h >>> 0;
}

const rotl = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;

// The away filter file (see awayfilter.rs for the layout).
function parseFilter(buf) {
  const v = new DataView(buf);
  const magic = String.fromCharCode(v.getUint8(0), v.getUint8(1), v.getUint8(2), v.getUint8(3));
  if (magic !== 'WXF1') throw new Error('not an away filter');
  const seed = v.getUint32(4, true), block = v.getUint32(8, true), catBits = v.getUint8(16);
  const nlen = v.getUint16(20, true);
  const names = new TextDecoder().decode(new Uint8Array(buf, 22, nlen));
  const start = 22 + nlen;
  if (buf.byteLength !== start + 6 * block) throw new Error('away filter cut short');
  return { seed, block, catBits, categories: nlen ? names.split('\n') : [], view: v, start };
}

// The category of a listed name ('' for none: an administrator took it out of its category), or null.
function filterGet(f, name) {
  const bytes = new TextEncoder().encode(name);
  const h = [murmur3(bytes, f.seed), murmur3(bytes, (f.seed + 0x9e3779b9) >>> 0), murmur3(bytes, (f.seed + 0x3c6ef372) >>> 0)];
  let x = 0;
  for (let i = 0; i < 3; i++) {
    // (h * block) >> 32, exactly: h * block can pass 2^53
    const a = (h[i] >>> 16) * f.block, b = (h[i] & 0xffff) * f.block;
    const slot = i * f.block + Math.floor((a + Math.floor(b / 65536)) / 65536);
    x ^= f.view.getUint16(f.start + 2 * slot, true);
  }
  const fp = fmix((h[0] ^ rotl(h[1], 16) ^ rotl(h[2], 8)) >>> 0) & ((1 << (16 - f.catBits)) - 1);
  if (x >>> f.catBits !== fp) return null;
  const id = x & ((1 << f.catBits) - 1);
  return id === 0 ? '' : (f.categories[id - 1] || '');
}

// The name and each parent: a.b.example.com, b.example.com, example.com, com.
function names(host) {
  const out = [];
  let rest = host;
  for (;;) {
    out.push(rest);
    const i = rest.indexOf('.');
    if (i < 0) return out;
    rest = rest.slice(i + 1);
  }
}

// An Always allow / Always block entry that matches: "example.com" (and everything under it), or with a path,
// "example.com/games" (that part of the site).
function listMatch(list, host, path) {
  const ns = names(host);
  for (const e of list || []) {
    const i = e.indexOf('/');
    const site = (i < 0 ? e : e.slice(0, i)).toLowerCase();
    if (ns.indexOf(site) < 0) continue;
    if (i < 0) return e;
    const p = e.slice(i);
    if (path === p || path.startsWith(p.endsWith('/') ? p : p + '/')) return e;
  }
  return null;
}

// Minute of the week, Monday 00:00 = 0, in this computer's clock (the box's schedules are in its own local time:
// the same time zone for a laptop at home).
const weekMinute = (d) => ((d.getDay() + 6) % 7) * 1440 + d.getHours() * 60 + d.getMinutes();

function scheduleOn(s, t) {
  const day = Math.floor(t / 1440) % 7, min = t % 1440;
  const starts = (x) => s.days.indexOf(x) >= 0;
  if (s.from < s.to) return starts(day) && min >= s.from && min < s.to;
  return (starts(day) && min >= s.from) || (starts((day + 6) % 7) && min < s.to);
}

// Blocked now? Like the filter's schedule::Blocks: a schedule's block wins, then a schedule's allow, then the base.
function blockedNow(rules, category, date) {
  const t = weekMinute(date);
  let allowed = false;
  for (const s of rules.schedules || []) {
    if (!scheduleOn(s, t)) continue;
    if (s.block.indexOf(category) >= 0) return true;
    if (s.allow.indexOf(category) >= 0) allowed = true;
  }
  return !allowed && (rules.base || []).indexOf(category) >= 0;
}

function isLocal(host) {
  return host.indexOf('.') < 0 || /\.(arpa|local|lan|internal|localdomain|home|corp|intranet)$/.test(host) ||
    /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.indexOf(':') >= 0;
}

// What the box would do with this page: null (let it through) or {action: block|warn, category, site, entry, check}.
// check: matched only by the away filter, which can be wrong by chance: ask the box when it can.
function decide(rules, filter, host, path, date) {
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!host || !rules || !rules.block || rules.audit) return null;
  if (host.startsWith('[')) return null;
  const act = (category) => {
    if ((rules.hard || []).indexOf(category) >= 0 || category === 'allow-only') return 'block';
    const a = (rules.actions || {})[category];
    return a === 'warn' || a === 'monitor' ? a : 'block';
  };
  const result = (category, entry, check) => {
    const a = act(category);
    return a === 'monitor' ? null : { action: a, category, site: host, entry, check };
  };
  if (listMatch(rules.allow, host, path)) return null;
  const deny = listMatch(rules.deny, host, path);
  if (deny) return result('deny-list', deny, false);
  if (filter) {
    for (const n of names(host)) {
      const c = filterGet(filter, n);
      if (c === null) continue;
      if (c && blockedNow(rules, c, date)) return result(c, n, true);
      break;  // the first listed name decides, as in the box
    }
  }
  if (rules.allow_only && !isLocal(host)) return result('allow-only', null, false);
  return null;
}

// SafeSearch on the big search sites (as the box does by DNS): the address with the site's own safe setting, or null.
function safeUrl(u) {
  let x;
  try { x = new URL(u); } catch (e) { return null; }
  const h = x.hostname, p = x.searchParams;
  const set = (k, v) => { if (p.get(k) === v) return null; p.set(k, v); return x.href; };
  if (/(^|\.)google\.[a-z.]+$/.test(h) && /^\/(search|images)/.test(x.pathname)) return set('safe', 'active');
  if (/(^|\.)bing\.com$/.test(h) && /^\/(search|images|videos)/.test(x.pathname)) return set('adlt', 'strict');
  if (/(^|\.)duckduckgo\.com$/.test(h) && p.get('q')) return set('kp', '1');
  return null;
}

if (typeof module !== 'undefined') {
  module.exports = { murmur3, parseFilter, filterGet, listMatch, blockedNow, decide, safeUrl, weekMinute };
}
