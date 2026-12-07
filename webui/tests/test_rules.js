// The extension's blocking while away (webui/extension/rules.js), with Node: it reads the away filter the box's
// filter writes (away-filter.wxf here, made by dnsfilter's fixture test) and decides as the box would.
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const R = require('../extension/rules.js');

// MurmurHash3 x86 32-bit: the known values (the same as dnsfilter/src/awayfilter.rs)
const enc = (s) => new TextEncoder().encode(s);
assert.strictEqual(R.murmur3(enc(''), 0), 0);
assert.strictEqual(R.murmur3(enc(''), 1), 0x514e28b7);
assert.strictEqual(R.murmur3(enc('hello'), 0), 0x248bfa47);
assert.strictEqual(R.murmur3(enc('Hello, world!'), 1234), 0xfaf6cdb3);

// the filter written by the box: every name with its category, few others
const raw = fs.readFileSync(path.join(__dirname, 'away-filter.wxf'));
const f = R.parseFilter(raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.length));
assert.deepStrictEqual(f.categories, ['adult', 'gambling', 'games']);
const cats = ['', 'adult', 'gambling', 'games'];
for (let i = 0; i < 2000; i++) assert.strictEqual(R.filterGet(f, `site${i}.example`), cats[i % 4], `site${i}`);
assert.strictEqual(R.filterGet(f, 'casino.example'), 'gambling');
assert.strictEqual(R.filterGet(f, 'lessons.casino.example'), '');
let wrong = 0;
for (let i = 0; i < 20000; i++) if (R.filterGet(f, `other${i}.test`) !== null) wrong++;
assert.ok(wrong < 20, `${wrong} false matches in 20000`);  // 14 fingerprint bits: about 1 in 16,000

// slots of a big filter: exact, past 2^53 (h * block)
{
  const block = 4000000, buf = new ArrayBuffer(22 + 6 * block), v = new DataView(buf);
  'WXF1'.split('').forEach((c, i) => v.setUint8(i, c.charCodeAt(0)));
  v.setUint32(8, block, true); v.setUint8(16, 2);
  const big = R.parseFilter(buf);
  for (const h of [0xffffffff, 0xfffffffe, 0x80000001, 0x12345678]) {
    const want = Number((BigInt(h) * BigInt(block)) >> 32n);
    const a = (h >>> 16) * block, b = (h & 0xffff) * block;
    assert.strictEqual(Math.floor((a + Math.floor(b / 65536)) / 65536), want);
  }
  R.filterGet(big, 'x.example');  // reads within the file
}

// deciding
const monday10 = new Date(2026, 11, 7, 10, 0);   // a Monday
const monday20 = new Date(2026, 11, 7, 20, 0);
const rules = {
  block: true, audit: false, hard: ['malware', 'phishing', 'cryptojacking', 'threats', 'deny-list', 'doh'],
  allow: ['casino.example/lessons', 'site1.example'], deny: ['bad.example', 'video.example/games'],
  base: ['adult', 'gambling'], actions: { gambling: 'warn' },
  schedules: [{ days: [0, 1, 2, 3, 4], from: 9 * 60, to: 17 * 60, block: ['games'], allow: [] }],
  allow_only: false,
};
const d = (host, p = '/', when = monday10, r = rules) => R.decide(r, f, host, p, when);
assert.strictEqual(d('site1.example'), null, 'Always allow wins');
assert.strictEqual(d('www.site1.example'), null, 'Always allow covers names under it');
assert.deepStrictEqual(d('bad.example'), { action: 'block', category: 'deny-list', site: 'bad.example', entry: 'bad.example', check: false });
assert.strictEqual(d('video.example', '/games/1').category, 'deny-list', 'a path entry');
assert.strictEqual(d('video.example', '/gamesx'), null, 'not another path');
assert.deepStrictEqual(d('m.site5.example'), { action: 'block', category: 'adult', site: 'm.site5.example', entry: 'site5.example', check: true });
assert.strictEqual(d('site6.example').action, 'warn', 'gambling is set to Warn');
assert.strictEqual(d('casino.example', '/lessons'), null, 'an allowed path');
assert.strictEqual(d('casino.example', '/poker').action, 'warn');
assert.strictEqual(d('lessons.casino.example'), null, 'corrected to none: the first listed name decides');
assert.strictEqual(d('site7.example').category, 'games', 'games: blocked in working hours');
assert.strictEqual(d('site7.example', '/', monday20), null, 'not in the evening');
assert.strictEqual(d('site4.example'), null, 'a listed name in no category');
assert.strictEqual(d('elsewhere.test'), null);
assert.strictEqual(d('site5.example', '/', monday10, { ...rules, audit: true }), null, 'Audit only: nothing blocked');
assert.strictEqual(d('site6.example', '/', monday10, { ...rules, actions: { gambling: 'monitor' } }), null, 'Monitor');
assert.strictEqual(d('elsewhere.test', '/', monday10, { ...rules, allow_only: true }).category, 'allow-only');
assert.strictEqual(d('printer.local', '/', monday10, { ...rules, allow_only: true }), null, 'local names in Lockdown');
assert.strictEqual(d('site1.example', '/', monday10, { ...rules, allow_only: true }), null, 'allowed in Lockdown');
// a schedule's allow, and one past midnight
const night = { ...rules, schedules: [{ days: [0], from: 22 * 60, to: 6 * 60, block: [], allow: ['adult'] }] };
assert.strictEqual(d('site5.example', '/', new Date(2026, 11, 7, 23, 0), night), null, 'allowed Monday night');
assert.strictEqual(d('site5.example', '/', new Date(2026, 11, 8, 5, 0), night), null, 'still on Tuesday 05:00');
assert.strictEqual(d('site5.example', '/', new Date(2026, 11, 8, 7, 0), night).category, 'adult', 'over at 06:00');
// no filter (not downloaded yet): the lists the administrator typed still work
assert.strictEqual(R.decide(rules, null, 'bad.example', '/', monday10).category, 'deny-list');
assert.strictEqual(R.decide(rules, null, 'site5.example', '/', monday10), null);

// SafeSearch
assert.strictEqual(R.safeUrl('https://www.google.com/search?q=x'), 'https://www.google.com/search?q=x&safe=active');
assert.strictEqual(R.safeUrl('https://www.google.com/search?q=x&safe=active'), null, 'already on');
assert.strictEqual(R.safeUrl('https://www.bing.com/search?q=x'), 'https://www.bing.com/search?q=x&adlt=strict');
assert.strictEqual(R.safeUrl('https://duckduckgo.com/?q=x'), 'https://duckduckgo.com/?q=x&kp=1');
assert.strictEqual(R.safeUrl('https://www.google.com/maps'), null);

console.log('extension rules: all checks passed');
