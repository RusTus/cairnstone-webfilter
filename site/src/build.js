#!/usr/bin/env node
// Builds site/index.html from site/src/index.src.html: the name, the repository and the icons (the web UI's own, from
// webui/static/common.js) filled in, so the published page needs no build step and works without JavaScript.
// Usage: node site/src/build.js   (from the repository root)
'use strict';
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..', '..');
const conf = { NAME: 'Cairnstone Web Filter', REPO: 'RusTus/cairnstone-webfilter' };   // the public name and repository: change here only
const common = fs.readFileSync(path.join(root, 'webui/static/common.js'), 'utf8');
const ICONS = new Function(common.slice(common.indexOf('const ICONS'), common.indexOf('function icon')) + '; return ICONS;')();
const icon = n => {
  if (!ICONS[n]) throw new Error('no icon ' + n);
  return '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + ICONS[n] + '</svg>';
};
const SHOTS = [
  ['dashboard', 'Dashboard', 'The dashboard: what was looked up, blocked and sent in the last day, and what needs attention.'],
  ['activity', 'Activity', 'Activity: every lookup and connection, with who, where and why it was allowed or blocked.'],
  ['reports', 'Reports', 'Reports for any period, by person, device, site or category.'],
  ['devices', 'Devices', 'Devices: names, makers and what each one is, found on their own.'],
  ['policy', 'Policy', 'Policy: groups, categories with Block, Warn or Monitor, and schedules.'],
  ['intrusions', 'Intrusions', 'Intrusions: what the detector caught, with a plain explanation of each rule.'],
];
const tabs = SHOTS.map(([id, label], i) => `<button type="button" role="tab" data-shot="s-${id}" aria-selected="${i === 0}">${label}</button>`).join('');
const shots = SHOTS.map(([id, label, cap], i) => `<figure class="shot" id="s-${id}"${i ? ' hidden' : ''}>` +
  `<img class="dark" src="shots/${id}-dark.jpg" width="1440" height="900" alt="${label} page, dark theme" loading="${i ? 'lazy' : 'eager'}">` +
  `<img class="light" src="shots/${id}-light.jpg" width="1440" height="900" alt="${label} page, light theme" loading="lazy">` +
  `<figcaption>${cap}</figcaption></figure>`).join('\n  ');
let html = fs.readFileSync(path.join(__dirname, 'index.src.html'), 'utf8')
  .replace(/\{\{i:([a-z]+)\}\}/g, (_, n) => icon(n))
  .replace('{{TABS}}', tabs).replace('{{SHOTS}}', shots)
  .replace(/\{\{NAME\}\}/g, conf.NAME)
  .replace(/\{\{REPO_URL\}\}/g, 'https://github.com/' + conf.REPO)
  .replace(/\{\{GET_URL\}\}/g, 'https://raw.githubusercontent.com/' + conf.REPO + '/main/get.sh');
if (/\{\{/.test(html)) throw new Error('unfilled: ' + html.match(/\{\{[^}]*\}\}/)[0]);
fs.writeFileSync(path.join(root, 'site/index.html'), html);
fs.copyFileSync(path.join(root, 'webui/static/favicon.svg'), path.join(root, 'site/favicon.svg'));
console.log('site/index.html written');
