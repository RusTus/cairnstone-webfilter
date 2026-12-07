// For tests/test_elastic.sh: sign in to Kibana, open the imported dashboard, check every panel drew without an
// error, and take Dark and Light screenshots. Usage: KB_PW=... node elastic_shot.js KIBANA_URL OUT_DIR
const { chromium } = require('playwright');
const [U, out] = process.argv.slice(2);
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1600, height: 1900 }, deviceScaleFactor: 1 });
  await p.goto(U + '/login');
  await p.fill('[data-test-subj="loginUsername"]', 'elastic');
  await p.fill('[data-test-subj="loginPassword"]', process.env.KB_PW);
  await p.click('[data-test-subj="loginSubmit"]');
  await p.waitForURL(u => !String(u).includes('/login'), { timeout: 60000 });
  let bad = [];
  for (const theme of ['dark', 'light']) {
    const set = await p.evaluate(async t => {
      for (const v of [t === 'dark', t === 'dark' ? 'enabled' : 'disabled']) {
        const r = await fetch('/internal/kibana/settings', { method: 'POST', headers: { 'content-type': 'application/json',
          'kbn-xsrf': 'true', 'x-elastic-internal-origin': 'kibana' }, body: JSON.stringify({ changes: { 'theme:darkMode': v } }) });
        if (r.ok) return 'ok ' + JSON.stringify(v);
      }
      return 'not set';
    }, theme);
    console.log('theme', theme, set);
    await p.goto(U + '/app/dashboards#/view/cynthology-webfilter-overview?_g=(time:(from:now-48h,to:now))');
    await p.reload();  // the theme is read when the page loads; a hash-only change keeps the old one
    await p.waitForSelector('[data-test-subj="dashboardPanel"]', { timeout: 90000 });
    const dismiss = p.locator('[data-test-subj="dismissTelemetryOptInBanner"], button:has-text("Dismiss")');
    if (await dismiss.count()) await dismiss.first().click().catch(() => {});
    const end = Date.now() + 90000;
    let n = 0, done = 0;
    while (Date.now() < end) {
      n = await p.locator('[data-test-subj="dashboardPanel"]').count();
      done = await p.locator('[data-test-subj="dashboardPanel"] [data-render-complete="true"]').count();
      if (n && done >= n) break;
      await p.waitForTimeout(1000);
    }
    await p.waitForTimeout(3000);
    console.log(theme + ': ' + n + ' panels, ' + done + ' drawn');
    const errs = await p.locator('[data-test-subj="embeddableError"], [data-test-subj="embeddable-lens-failure"], .euiCallOut--danger').allInnerTexts();
    if (errs.length) bad.push(theme + ': ' + errs.join(' | '));
    if (n < 15 || done < n) bad.push(theme + ': ' + done + ' of ' + n + ' panels drawn');
    await p.screenshot({ path: out + '/kibana-dashboard-' + theme + '.png', fullPage: true });
  }
  await b.close();
  if (bad.length) { console.log('FAIL dashboard: ' + bad.join('; ')); process.exit(1); }
  console.log('ok   every panel drew, no errors');
})().catch(e => { console.log('FAIL ' + e); process.exit(1); });
