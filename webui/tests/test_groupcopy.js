// "Copy of" a policy group (app.js groupCopy): everything the group does is copied, who it is for is not.
// Usage: node webui/tests/test_groupcopy.js
const fs = require('fs');
const path = require('path');
const src = fs.readFileSync(path.join(__dirname, '..', 'static', 'app.js'), 'utf8');
const m = src.match(/\nfunction groupCopy\(g\) \{[\s\S]*?\n\}\n/);
if (!m) { console.log('FAIL groupCopy not found in app.js'); process.exit(1); }
const groupCopy = new Function(m[0] + '; return groupCopy;')();
let fails = 0;
function check(name, ok, info) { console.log((ok ? 'ok   ' : 'FAIL ') + name + (ok ? '' : ' (' + JSON.stringify(info) + ')')); fails += !ok; }

const everyone = {
  name: 'Everyone', subnets: ['192.0.2.0/24'], ad_groups: ['Staff'], device_names: ['PC-*'],
  block_categories: ['malware', 'phishing', 'adult', 'social', 'streaming', 'app:office365', 'app:teams'],
  category_actions: ['adult=block', 'social=warn', 'streaming=monitor', 'app:office365=monitor', 'app:teams=monitor'],
  allow: ['intranet.example.com', 'example.org'], deny: ['bad.example.net'], allow_only: false, audit: true,
  safe_search: true, strip_ech: false, bypass_canaries: true, block_doh: false, quic: 'allow', app_except: ['tv'],
  schedule: [{ name: 'Lunch', days: [1, 2, 3], from: '12:00', to: '13:00', allow: ['social'] }],
  limit: [{ name: 'Video', categories: ['streaming'], minutes: 60, mb: null }], kind: 'iot', captive: true,
};
const c = groupCopy(everyone);
const same = function (k) { return JSON.stringify(c[k]) === JSON.stringify(everyone[k]); };
check('each category and app action is copied (not all Block)', same('block_categories') && same('category_actions'), c.category_actions);
check('Always allow and Always block are copied', same('allow') && same('deny'), [c.allow, c.deny]);
check('schedules, limits, audit and switches are copied', ['schedule', 'limit', 'audit', 'allow_only', 'safe_search', 'strip_ech',
  'bypass_canaries', 'block_doh', 'quic', 'app_except'].every(same));
check('who it is for starts empty (the whole network)', c.ad_groups.length === 0 && c.device_names.length === 0 &&
  JSON.stringify(c.subnets) === '["0.0.0.0/0","::/0"]', c);
check('the IoT and sign-in markers stay with the original', c.kind === '' && c.captive === false, c);
check('a deep copy: changing it leaves the original as it was', (c.allow.push('x.example'), c.schedule[0].days.push(4),
  everyone.allow.length === 2 && everyone.schedule[0].days.length === 3));
console.log(fails ? fails + ' group copy checks FAILED' : 'all group copy checks passed');
process.exit(fails ? 1 : 0);
