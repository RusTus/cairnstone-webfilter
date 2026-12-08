# Handoff - where the project stands

Read CLAUDE.md first (owner's rules), then docs/VISION.md, docs/IDENTITY.md, docs/PLAN.md, docs/HARDWARE.md.

## Decisions made

- Business audience first; the centrepiece is auditing (activity intelligence, VISION.md section 0).
- Identity: authenticated people (directory / local users) vs unauthenticated devices (IDENTITY.md).
- Debian 13 minimal + one-command installer (`get.sh` -> `install.sh`), like Cairnstone NAS.
- Rust for the data path and the fail-open guard; Python/FastAPI for the web UI, Cairnstone NAS style, dark theme.
- Transparent bridge first; gateway/router mode later.
- Commit and push straight to `main` and tag releases (owner's instruction). `.claude/settings.json`
  pre-approves git.

## Hardware (docs/HARDWARE.md)

All the vendor's appliances of this generation share one platform: MSI H110M ECO-S01 board, two Intel I210-AT
single-port NIC cards (igb) for WAN/LAN, onboard port for management, and a relay bypass board driven from the
motherboard's parallel port header (JLPT1). Non-latching relays: power loss fails open (tested). The board has its own
watchdog: toggling pin 6 (D4, 0x10 of 0x378) every 0.25 s puts WAN/LAN on the two I210 cards (inline); about 6 s
after the toggling stops it drops back to bypass (tested on a 410 v3 with a bridge, tools/relaytest.sh rounds
1-6, hardware/surveys/msi-h110-v3/NOTES.txt). D3 on also goes inline but holds without feeding (not fail-safe).
wsa-guard: `[relay] kind = "parallel", inline_byte = 0, bypass_byte = 0, feed_mask = 0x10`. Enterprise models
(Supermicro + RAID) are a later target.

## Done

- guard/: the fail-open guard (Rust, in CI). Health checks -> inline/bypass state machine -> parallel-port
  relay + Linux watchdog backends. Starts, stops and fails in bypass. `relay = none` on VMs.
- Installer: `get.sh` (downloads the source + dev-build binaries, checksums) -> `install.sh`. Never touches the
  SSH session's network. `wsa-bridge apply|confirm|remove|status` builds br0 with a 2-minute auto-revert.
- dnsfilter/ (wsa-dns, Rust): NFQUEUE on DNS answers crossing br0; categories, per-subnet groups,
  allow/deny, SafeSearch, ECH stripping, CNAME-chain blocking, JSONL activity log, `why` socket, heartbeat
  (checked by the guard). Fail-open via nft `queue ... bypass`. Netns end-to-end test (tests/e2e_dns.sh, in CI).
- Phase 3 (in wsa-dns, queue 1): TLS ClientHello SNI (multi-segment) checked against the same policy;
  blocked connections get a TCP reset sent out of the LAN port and are dropped via ct mark 0x5753. QUIC
  blocked per group (browsers fall back to TCP). DoH servers (built-in list) and DoT (853) blocked with
  `block_doh`. Firefox/iCloud canaries answered NXDOMAIN. Connection log /var/log/wsa/flows.jsonl. Only
  connections from the LAN port (`lan=` in /etc/wsa/bridge) are checked. e2e test covers all of it.
- Usage per connection: conntrack destroy events -> "end" lines (bytes up/down, seconds) in flows.jsonl.
- webui/ (wsa-web, FastAPI + vanilla JS, no build step): https://BOX:8443/, PAM sign-in for root, wsa-admin
  or sudo members. Dashboard (lookups, devices, data, blocks; top lists), Activity (filterable table),
  Status (services, bridge, guard, lists, system). Reads the JSONL logs in memory (200k newest events).
  Policy page: per-group categories, protection switches, always allow/block, groups by subnet. Saves are
  checked by `wsa-dns check` before replacing filter.toml (old copy: filter.toml.bak), then the filter
  reloads; changes are logged to /var/log/wsa/admin.jsonl.
  Devices: names per address (/var/lib/wsa/web/devices.json), shown everywhere; Devices list; a page per
  device with lookups/sites/data/blocks, an activity-by-hour chart and a timeline of visits (a site's
  activity merged while gaps stay under 10 minutes).
- sense/ (wsa-sense, Python): passive device detector on the LAN port - DHCP, mDNS, NetBIOS, SSDP, ARP,
  IEEE maker list (wsa-lists downloads oui.txt). Web UI shows detected names, "About this device", lookup
  clues; admin names are kept by MAC. See docs/IDENTITY.md. Help (i) icons: webui/static/help.js. tests/test_webui.sh in CI on Debian trixie packages.
- Wall screen (webui/wsaweb/wall.py, static/wall.*): https://BOX:8443/wall, a read-only NOC/kiosk view of what
  needs attention (security/adult/VPN blocks grouped per device+site, new devices, services down, fail-open,
  stale lists) plus 24 h stats. Off by default; admin picks Off / link with key (#key=..., sent as X-Wall-Key) /
  open; scales itself up on 4K TVs (#zoom=N overrides). Alerts marked handled in the web UI (settings + handled marks: /var/lib/wsa/web/wall.json).
  Dashboard shows a "needs attention" strip. Shared JS helpers: static/common.js.
- sense/wsaidentify.py (wsa-identify): opt-in "Identify new devices" (rDNS, NetBIOS status, mDNS, UPnP, SNMP,
  SMB/NTLM hello), shares wsa-sense's dynamic user and state dir; settings /etc/wsa/identify.conf, requests
  /etc/wsa/identify-again. Web merges identify.json into device records.
- blockpage/: stdlib Python block page on 80/443 (self-signed cert from the installer), Dark/Light/Auto.
- tools/wsa-lists + daily timer: downloads category lists from /etc/wsa/lists.conf. Status page switches turn
  categories on/off (webui/wsaweb/lists.py comments lines in/out, removes the file, starts a download).
- docs/VM-TESTING.md: VMware setup (E1000 adapters; filter VM mgmt/WAN/LAN + a client VM on wsa-lan).
- docs/PLAN.md "Certificates": Let's Encrypt (DNS-01) for the box's name; own or company (AD CS) CA for
  HTTPS inspection, off by default.

## Branding

webui/wsaweb/branding.py (Branding page; /api/branding, /public and /logo without sign-in, /preview, /email-preview).
Settings /etc/wsa/branding.json, logo /etc/wsa/branding-logo (mode 644: the block page runs as its own user).
Logo: PNG/JPEG/GIF/WebP by magic bytes, never SVG; max 256 KB. The block page (blockpage.py) owns the defaults,
the placeholders and the renderer (`fill`: text escaped, blank line = paragraph); the web UI imports it for the
preview, so the preview is the real page. Preview is the one response allowed in a frame (same origin), with its
own CSP: sandbox, no scripts, no forms. Emails: alerts.send_email adds the sender name and footer; subjects
through branding.email_subject (alerts, test, summary). In backups.

Policy page: Always allow and Always block stacked in the third column. A new group starts with 0.0.0.0/0 and ::/0;
under its boxes, how many of the devices seen this week it gets (by-name matches, or the filter's address rule:
most specific match, the later group on a tie), with a warning when it is all of them.

## Diagnostic report and hardware classification

tools/wsa-report (installed to /usr/local/sbin; Status page card "Diagnostic report", GET /api/status/report, admins
only, logged). Read-only: DMI strings (never serials or the UUID), /proc, /sys/class/net, /sys/block, the box's own
settings and logs, `journalctl -p warning` for wsa-* units. Blanks MAC addresses, password/token/key values,
bearer tokens and email addresses; `--private` also IP addresses. `--hardware` gives JSON for the Status page's
System card (asked once per web process). Hardware is matched against tools/hardware-platforms.json (installed
to /usr/local/lib/wsa): platform by board, then model/revision by fingerprint (sha256 of board, BIOS maker, CPU,
NIC PCI IDs; first 10 hex). Owner identifies revisions; add the fingerprint to that platform's `revisions`.
/etc/wsa/build now has the commit (get.sh asks GitHub's API for the branch's commit and downloads exactly it).
Tests: tests/test_report.py (fake machines, tests/report_fixture.py), webui/tests/test_report_api.py,
install checks.

Install: webui/requirements-assistant.txt also pins httpcore 1.0.9, so the assistant library's newer h11 does not
conflict with Debian's httpcore 1.0.7 (pip printed an ERROR line at install; harmless, now gone; install check
runs `pip check`).

## Next

1. Owner tests on the VM (docs/VM-TESTING.md), then on the bare-metal 410: the Getting started checklist, a
   help desk account, two-step sign-in, an access request from the block page, alerts and the summary report to a
   real mailbox, a backup download/restore and an update (run get.sh again).
2. Owner turns on intrusion detection on the real box and checks memory and alerts.
   Owner tries the Assistant with the organisation's API key.
3. Signing key from the owner -> signed releases. Hardware relay test on the real box.
4. Owner decides the licence. (Public name chosen: Cairnstone Web Filter (Cairnstone family); the mark is the shared three-stones icon.)

Back burner (owner to revisit):
- Assistant with a local model server: an open-source model on a separate machine at the site (Ollama or
  llama.cpp), chosen next to the API key, so nothing leaves the building. Not on the filter box itself (too little
  CPU and memory; small models are unreliable at choosing lookups). Answers weaker than the hosted model.
- Sites: a combined Activity view across sites; group renames (a rename is a new group elsewhere today).

## Users from domain controllers

The Users page (webui/wsaweb/users.py) shows who is signed in at each address. A PowerShell script
(webui/wsaweb/logon_reporter.ps1, downloaded from the page with the box address, a token and the box's
certificate SHA-256 filled in) runs on each DC as a SYSTEM scheduled task, reads Security events 4624/4768 every
10 s and POSTs them to /api/logons (Bearer token; the certificate is pinned, never unchecked). Newest logon at an
address wins; it counts as current for 12 hours. State: STATE_DIR/users.json. The user shows in Devices, on the
device page and in wall alerts.

AD groups: the script also sends each user's groups (nested included, LDAP_MATCHING_RULE_IN_CHAIN, cached an hour
per user). A policy group can list `ad_groups` and/or `device_names`
(fnmatch patterns, case-insensitive, against admin/auto/sense names). Such a group is "by who": the filter never
matches it by subnet (`by_members` in policy.rs); its subnets only limit where it applies (none or /0 = everywhere).
The web UI (users.write_assign, every WSA_ASSIGN_EVERY=30 s and on sign-ins) writes address -> policy group to
STATE_DIR/assign.json (first matching group in file order wins); the filter re-reads it within 5 s and it wins over
subnets (`assign_file` in filter.toml). Behaviour change: a group with AD groups and subnets no longer catches
devices that are not signed in by address. Tests: webui/tests/test_assign.py.

## Audit only (box and per group), and Warn per category

The main switch (Policy page; `PUT /api/policy/mode`, "audit" or "block" = Live) writes `audit = true` at the top
of filter.toml or removes it. Each group has its own `audit = true` (GroupCfg::audit); `Policy::audit_for(group)`
is either. In Audit only the filter logs `audit` and lets everything through (blocks and warnings alike), SafeSearch
is not forced; Monitor stays Monitor. Each ticked category, app (`app:ID`) and download type (`dl:TYPE`) is Block
unless `category_actions` sets it to `warn` or `monitor` (`policy::act_for`); there is no box-wide Warn mode any
more (the old `warn` and `audit_overrides` keys are still read and ignored). Warn: blocked names get the block page
address with a 5 s TTL and the page shows a warning with Continue (signed per page with a per-process HMAC key);
Continue asks the filter over its socket (`continue CLIENT NAME`), which logs `continue` and opens that base domain
for that client for `warn_minutes` (default 60). Security categories are never only warned (`policy::HARD`).
Visibility features (ECH removal, QUIC block, canaries) stay on in Audit only.

## QUIC

With `quic = "allow"` the filter reads the site name from QUIC Initial packets (dnsfilter/src/quic.rs: keys
from the client's connection ID and the public salt, RFC 9001 / RFC 9369; CRYPTO frames put back together by
offset) and decides like for TLS over TCP. A blocked QUIC connection is dropped (ct mark); the browser falls
back to TCP, where the block or warning page follows. The first 7 client packets are queued (wsa-dns.nft).

## Reports (long-term history)

webui/wsaweb/history.py: a thread in the web UI reads new log lines every minute into STATE_DIR/history.db
(SQLite, one row per hour, device, site and signed-in user; indexed by device, site, user, category). Log
positions are saved with the data, so restarts neither lose nor double-count. Kept 365 days by default
(setting on the Reports page). /api/history (report), /api/history/csv (export).

## Box certificate (Let's Encrypt)

webui/wsaweb/certs.py, Status page card. The web interface now uses /etc/wsa/web.pem (the installer copies the
built-in self-signed blockpage.pem there once). Let's Encrypt: certbot with DNS-01 through Cloudflare (API token)
or RFC 2136 (TSIG key), `--cert-name wsa-web --reuse-key --key-type ecdsa`, credentials root-only in
/etc/wsa/acme. certbot's own timer renews; its deploy hook tools/wsa-cert-deploy writes web.pem and restarts
wsa-web. Or upload your own certificate and key, or go back to the built-in one (both stop LE renewals).
The domain controller script now pins the SHA-256 of the public key (not the whole certificate), so renewals with
the same key keep it working; a new key means downloading the script again. Tests use webui/tests/fake_certbot.py.

## Sites (multi-site sync)

webui/wsaweb/sync.py, Sites page. Box-to-box, no cloud. A join code (`join1.` + base64 JSON: address, SHA-256 of
the box's public key, one-time secret valid 1 h) is pasted on another box, which calls POST /api/sync/accept pinned
to that key. Members then share one document in STATE_DIR/sync.json: counter, time, who, members (id, name, url,
key pin), a shared token, and the policy groups without `subnets`. Latest change wins (time, counter, box id; a
box's new version is always later than the one it had, so several changes made while cut off do not beat a later
one).
A Policy save pushes it to the others at once; each box also pulls from the others every 60 s (WSA_SYNC_EVERY) and
pushes back when it is ahead. Box-to-box calls: Bearer token + X-Box-Id over HTTPS pinned to the member's key.
Removing a box changes the token (the old one works 7 more days for members that were offline; the removed box gets
403 "not a member" and drops out). Catch-up: each box syncs 2 s after start, then every 60 s, every 10 s (WSA_SYNC_RETRY)
while any member is unreachable or not on its version (per-peer `has` = version seen). A member offline through a
token change and past the 7 days is sent the new document with the old token it still has (`old_tokens`, kept on
every member, only ever sent to current members). Sites page: Up to date / Catching up / Not reachable. Local per site: subnets, mode, certificate, devices, logs. A group with no
subnets and no AD groups is now allowed (applies to nobody here) as long as another group applies to someone.
A box's new key or address is published by the box itself. Test: tests/test_sync.sh (three boxes over HTTPS).
Device names: names given by MAC address are shared (`devices` {mac: name} in the document; on join the
joining box's own MAC names are added, the group's win where both named a device); names given by IP address stay
local. Not yet: a combined Activity view, renames (a rename is a new group elsewhere).

## Intrusion detection (Suricata)

webui/wsaweb/ids.py, Intrusions page. Off by default. Suricata 7 (Debian package; its own suricata.service is
masked) runs as wsa-ids.service, passive (AF_PACKET, sniffer-only) on the bridge's LAN port (`lan=` in
/etc/wsa/bridge); it is never in the traffic path. Settings: our own full systemd/etc/ids.yaml (Suricata's
`--include` merges lists, so it cannot override the stock file); HOME_NET from /etc/wsa/ids.conf (web UI) on the
command line. Rules: suricata-update (Emerging Threats Open), wsa-ids-update.service + daily timer, then a reload.
Turning it on with no rules starts a download first; wsa-ids starts when /var/lib/suricata/rules/suricata.rules
exists. Alerts only, to /var/log/wsa/ids/eve.json (logrotate, 7 days kept in the UI). The UI tails eve.json,
matches alerts to devices (HOME_NET side) and signed-in users. Wall: severity 1 critical, 2 warning; ET INFO /
POLICY / HUNTING / GAMES / CHAT / USER_AGENTS and SURICATA decoder rules are listed but never raised; Security
page has an "Intrusion alerts" wall level. Wall also shows "Intrusion detection" stopped when on with rules.
Cost: about 540 MB RAM and 30 s to load ~53,600 ET Open rules. Tests: tests/test_ids_config.sh (real Suricata
reads a pcap with our settings, a test rule fires, the UI reads it; in CI), webui/tests/test_ids.py.
Not yet tried on a real box with live traffic.

## Assistant (questions in plain language)

webui/wsaweb/assistant.py, Assistant page. Off by default, admin-only, read-only. The organisation's own API key
(vendor API key, not a chat subscription) in /etc/wsa/assistant.json (0600, never sent back to the browser; the
page shows the last 4 characters). The model is chosen from the API's model list for that key (no model name in
code). Effort setting (default medium). Messages API with a loop on the box (not a hosted agent: the plan says only
the rows a question needs leave the box, and a hosted session would keep history at the vendor): the model gets 9
read-only lookups (activity summary/search, devices, device, reports, signed-in users, policy, intrusion alerts,
box status), which call the same functions as the pages; at most 12 lookups and 100 rows per lookup per question.
Each lookup is listed under the answer with a link to the same page. "Hide names and addresses" (default on): user
names, device names and local (private) addresses become user-1 / device-1 / addr-1 before sending and are put back
in the answer and in the lookups the model asks for; site names and public addresses go as they are. Server-side
refusal fallback is asked for, and dropped for models that reject it. Every question goes to the admin log with its
lookups and tokens. Note: site names in the logs are attacker-controlled text; the assistant cannot change anything,
so the worst a crafted name can do is mislead an answer.
Client library: the vendor's official Python SDK, pinned in webui/requirements-assistant.txt, installed by install.sh
into /usr/local/lib/wsa/venv (made with --system-site-packages, so Debian's FastAPI etc. are still used);
wsa-web.service runs that venv's python. Without the library (no network at install) the page says so and the rest
works. Tests: tests/test_assistant.sh (real SDK in a venv against webui/tests/fake_model_api.py over HTTPS with its
certificate checked; also checks that no local address, user or device name is sent when hiding is on).
Not yet tried against the real API (needs the owner's key).

## Installer test (CI)

tests/test_install.sh boots a privileged Debian 13 container with systemd (host cgroups, udev for networkd), copies
the source, runs install.sh, then tests/install_checks.sh: two network namespaces (an upstream DNS server and a
client) joined through `wsa-bridge apply wan1 lan1`, sign-in over HTTPS with the box's own certificate (PAM, a sudo
account and a wsa-viewer help desk account), a site blocked through the API, the DNS rewrite, fail-open when wsa-dns
stops, the activity log, the block page and an access request. Then install.sh again (update keeps settings), then a
broken update that must roll back by itself. Filtering checks need the nft queue module, so they run in CI only.

## Backup, restore, updates (tools/wsa-backup)

Settings tarball with manifest.json; optional openssl AES-256-CBC/PBKDF2 encryption. Restore keeps the box's own
block address and leaves out bridge, guard, Sites membership and sessions (and totp.json). Daily backups
(wsa-backup.timer) in /var/lib/wsa/backups (14 kept). install.sh takes a snapshot of programs and settings first
(/var/lib/wsa/rollback, 3 kept), restarts everything, checks the services and port 8443, and rolls back by itself
if they fail. Backup page: download, restore, kept backups, go back to a version (via systemd-run, since it
restarts the web UI too). Tests: tests/test_backup.py, webui/tests/test_backup_api.py.

## Alerts, summary report, syslog/SIEM (Alerts page)

- webui/wsaweb/alerts.py: every minute, wall alerts at the chosen level that were not there before go out by email
  (STARTTLS/TLS, certificate checked; no sign-in over plain SMTP) and/or webhook (HTTPS; Slack, Discord or JSON).
  First turn-on takes current alerts as the baseline. At most 12 messages an hour; box problems also get "resolved".
  Settings /etc/wsa/alerts.json (0600).
- webui/wsaweb/summary.py: a daily or weekly plain-text digest (history.report for the period and the one before,
  top categories/sites/devices, failed sign-ins from the admin log, pending requests, services down) through the
  alerts mail server. Turning it on starts with the next one; a failed send is retried for an hour.
  /etc/wsa/summary.json.
- webui/wsaweb/siem.py: tails dns.jsonl, flows.jsonl (blocked only or all), eve.json (alerts only) and admin.jsonl,
  sends one syslog message per event: RFC 5424 (facility local0, JSON body) or CEF; UDP, TCP or TLS (newline framed;
  certificate checked, optionally only against a pasted CA). Starts at the end of the files; read positions in
  STATE_DIR/siem-pos.json. /etc/wsa/siem.json.
- Tests: tests/test_alerts.sh runs a stand-in SMTP/webhook server and syslog receivers (UDP, TCP, TLS).

## Access requests (block page)

blockpage.py offers a form on block pages (not for security categories): signed per client+site, 5 an hour per
device, one per site. Requests go to a spool (/var/lib/wsa-requests, the block page's StateDirectory); the web UI
(webui/wsaweb/requests.py) collects them into STATE_DIR/requests.json. Allow puts the site on a group's Always allow
list (policy.allow_site); decline records it. Pending requests show on the wall and go out as alerts.

## Admin hardening

- Roles (auth.py): administrators (root, sudo, wsa-admin) and help desk (wsa-viewer; the installer creates both
  groups). Help desk sessions get 403 on every change (current_user) and on secret-holding reads (admin_user:
  wall settings, sign-in reporting script/token, admin log, accounts, kept backup files).
- Two-step sign-in (totp.py, standard library): RFC 6238, a code works once, 8 hashed recovery codes; state in
  STATE_DIR/totp.json. Login answers {need_code} after a right password. The QR code is drawn by static/qr.js (own
  encoder, byte mode, level M, versions 1-15); webui/tests/test_qr.py reads every test code back with zxing-cpp in CI.
- Admin log viewer (adminlog.py, Admin log page): newest 8 MB of admin.jsonl(.1), filters by account, action, text.
  Sign-ins (ok or failed, with the address) are logged too.

## Getting started checklist

webui/wsaweb/setup.py: GET /api/setup reads each step's state live (bridge, security lists blocked for the first
group, mode, alerts, the user's two-step sign-in, a backup downloaded); PUT marks it finished (STATE_DIR/setup.json).
Administrators land on it at sign-in until it is finished; Status page links back to it.

## Memory

status.memory() reads /proc/meminfo (WSA_MEMINFO in tests). Turning on a large list (adult, threats) is refused
with 409 unless twice its memory plus 100 MB is free (the UI offers to go ahead anyway). Under 10% / 250 MB free is
a serious box alert, under 5% / 100 MB critical.

Admin guide for the owner and customers: docs/ADMIN-GUIDE.md.

## Why? (explain)

`wsa-dns explain CLIENT NAME` (CLI, and `explain` on the local socket) returns JSON with every step of `group_for`
and `decide_for`: assigned or subnet (all containing subnets, most specific first), then allow, deny, doh and
categories steps with the matched entry (`DomainLists::lookup_entry`), warn mode. A Rust test checks it agrees with
`decide_for`. The web UI (`wsaweb/explain.py`, GET /api/explain, any signed-in user) adds users.why_assigned (signed-in
user, AD groups, names, each by-who group's match), the line of the entry in the downloaded list (cached by mtime) and
its sources from lists.conf, and the line in the group's own lists. UI: magnifier on Activity rows (title = summary of
the logged row; panel notes when today's result differs), "Check a site" card on the device page. Tests:
webui/tests/test_explain.py against webui/tests/fake_dns_socket.py (FAKE_DNS_REAL=path runs the real binary).

Policy page, address groups: "N of M devices seen this week: X signed in, Y not signed in".

Devices page, Unnamed: a help icon and the likely reason under it (devices.unnamed_why: this box's own port MAC from
/sys/class/net, the default gateway from /proc/net/route, private MAC, no lookups through the filter = network
equipment, known only by address, Identify off). Named devices on the box's own ports get a "This box" badge.
Tests: webui/tests/test_unnamed.py.

## Settings page (Time, Network, Web interface, Directory, Language)

tools/wsa-system (root helper, /usr/local/sbin): time (timedatectl set-timezone; NTP servers in
/etc/systemd/timesyncd.conf.d/wsa.conf, removed for the standard servers; restarts systemd-timesyncd, which
install.sh installs unless chrony/ntpsec/ntp is there), hostname (hostnamectl + /etc/hosts 127.0.1.1),
net-apply/net-keep/net-revert for the management port (the default-route port) through ifupdown: replaces its
`iface X inet` stanza (comments before the next stanza kept), writes resolv.conf for static DNS (refused when it is
a symlink), records /etc/wsa/network-pending.json, schedules `systemd-run --unit=wsa-net-revert --on-active=120
wsa-system net-revert` BEFORE restarting the port, moves block_ipv4. `--check` validates only.
webui/wsaweb/settings.py: GET/PUT /api/settings/time and /network, POST /network/keep and /network/undo
(admin_user to change; audited "settings"). The helper runs through `systemd-run --wait --pipe` (outside the web
service's ProtectSystem sandbox); net-apply through `systemd-run --on-active=2` so the HTTP answer gets out first
(after a `--check` run). The page shows the configured fixed address (from the stanza, netmask form too). A banner
(fixed, bottom) with a countdown, Keep and Undo now shows on every page while a change is on trial.
Tests: tests/test_system.py (fake root: WSA_ROOT, WSA_SYSTEM_FAKE command log, WSA_SYSTEM_IP), and
webui/tests/test_settings_api.py in test_webui.sh.
Web interface tab: webui/wsaweb/webconf.py, /etc/wsa/web.json {allow, idle_minutes, session_hours} (mtime-cached;
deleting it = open to all). main.py's middleware answers 403 plain text to addresses outside `allow` (loopback always
allowed); PUT /api/settings/web refuses a list without the caller. auth.py: idle sign-out from the session's last use
(in memory), session length from web.json at sign-in. Port: `wsa-system web-port N [--check]` writes WSA_WEB_PORT
to /etc/wsa/web.env (read by wsa-web.service), /etc/wsa/web-pending.json, wsa-web-revert timer scheduled before the
restart; web-keep, web-revert. GET /api/settings/pending feeds the one banner for both trials. The certificate card
moved from Status to this tab. Tests: test_settings_api.py (web part), test_webconf.py (allowed + lock-out).
Directory tab: webui/wsaweb/directory.py (ldap3 = Debian python3-ldap3), /etc/wsa/directory.json (0600, holds the
service password; never returned; in backups as a secret). TLS through our own _Tls: ssl.create_default_context
(+ pasted CA PEM), check_hostname on, VERIFY_X509_STRICT relaxed for AD CS certificates; no plain LDAP. Groups:
breadth-first search on member/uniqueMember (+memberUid) so nesting works on AD, OpenLDAP and the test mock.
Sign-in (auth.login): local PAM first, then directory.sign_in -> (uid@domain, role from admin_groups/viewer_groups),
the user's own password checked by a bind as their DN; empty passwords refused (anonymous bind). Accounts page lists
directory users from successful sign-ins in the admin log. users.report: logons without groups get them from the
directory in a background thread when lookup_groups is on (groups_from: "directory"; cache 1 h). API: GET/PUT
/api/directory, POST /test (form values, not saved), GET /groups?q (Policy finder), POST /lookup. Tests:
webui/tests/test_directory.py with WSA_LDAP_MOCK=webui/tests/ldap_mock.json (ldap3 MOCK_SYNC; no TLS there).
Language tab: webui/wsaweb/language.py, /etc/wsa/language.json {people: code|auto, fallback, region, clock} (0644:
the block page reads it). Block page texts per language in blockpage/texts.json (installed as
/usr/local/lib/wsa/blockpage-texts.json); blockpage.pick_language() reads Accept-Language for "auto"; Branding's own
texts win when they differ from the English defaults. GET /api/format (no sign-in; wall screen too) gives region and
clock; common.js LOC() feeds every toLocale*String call. Emails: language.day()/clock() (summary period).
Preview: GET /api/settings/language/preview (framed like the Branding preview: sandbox, no scripts).
Tests: blockpage/test_blockpage.py (languages), webui/tests/test_language.py.
Proxy mode (Settings, Proxy): dnsfilter/src/proxy.rs, a thread in wsa-dns (same Policy, passes, assign, flow log).
Reads /etc/wsa/proxy.json every 5 s (enabled, port, allow, connect_ports [443], blockpage 127.0.0.1:80, pac_file);
binds [::]:port (falls back to 0.0.0.0). Thread per connection (cap 4096). CONNECT: decide on the host, dial
(never loopback/this box's addresses), reply 200, read the ClientHello and decide on its SNI too, then pipe;
refusals are 403 (browsers show their own error; no block page for HTTPS without decryption). Plain HTTP: one
request per connection (Connection: close both ways), Host rewritten from the URL, hop-by-hop headers dropped,
Content-Length/chunked bodies copied exactly (both present: 400); blocked/warned go to the block page with
X-WSA-Client (blockpage.client_of trusts it from loopback only), so Warn's Continue works over HTTP. SafeSearch:
connect to safe_search_target() for groups with it. Origin-form GET /proxy.pac|/wpad.dat serves pac_file with %ADDR%
= the local address; the block page serves /wpad.dat and /proxy.pac the same way (WPAD on port 80). Log lines: proto
"proxy" (CONNECT) or "http", sni = site; "end" lines with bytes. Web: webui/wsaweb/proxy.py (GET/PUT
/api/settings/proxy, GET /pac; writes proxy.json + proxy.pac, both 0644; running = the port answers). No proxy
authentication (people by device address + DC logon events). Tests: proxy.rs unit + end_to_end,
blockpage tests, webui/tests/test_proxy.py, tests/install_checks.sh (real install, from the box's own address).
HTTPS inspection (Settings, HTTPS inspection; proxy mode only): dnsfilter/src/inspect.rs. /etc/wsa/inspect.json
{enabled, groups, exempt, built_in, log_paths, ca_cert, ca_key, banking}, reloaded when its stamp (or the CA files')
changes. In proxy.rs tunnel(): inspected group + not exempt (BUILT_IN, banking list, admin's list) -> serve():
rustls server with a leaf per site (rcgen, signed by the CA, 30 days, one shared leaf key, cache 5000), ALPN
http/1.1; upstream rustls client verified against the system roots (never bypassed: 502 page "bad-certificate").
Keep-alive HTTP/1.1 with response framing, Host header must match the SNI (domain fronting), 101 upgrades relayed.
Policy::decide_url: group entries with "/" are path rules (host + lowercase path prefix). Blocked/warned go to the
block page with X-WSA-Client and X-WSA-Scheme: https (trusted from loopback; Continue goes back to https). Logs:
proto "https", page requests only (Sec-Fetch-Dest document/iframe or Accept text/html), "untrusted" when the device
refuses our certificate. Web: webui/wsaweb/inspection.py (CA own: openssl EC P-256, pathlen:0, 10 years; request:
key + CSR, /ca/signed matches the pasted cert to the pending key; ca.crt gives the top certificate, never the key).
Backups: inspect-ca.key only in encrypted backups (ENCRYPTED_ONLY). Lists: lists.conf "banking ut1:bank".
Tests: inspect.rs inspected_https (full TLS round trips), webui/tests/test_inspection.py, tests/test_backup.py.
Inspection on the bridge (inspect.json "bridge": true): dnsfilter/src/divert.rs. br0 has no address, so: inet
table wsa_inspect DNATs new TCP 443 from @clients4 (iifname br0, through br_netfilter) to 169.254.87.2:15443 (on lo);
the listener has SO_MARK 0x5756, answers route by fwmark to table 22358 (0x5756): default via a placeholder gateway
169.254.87.1 (permanent neighbour 02:57:53:00:00:01) on br0; bridge table wsa_inspect learns each client's MAC
(map mac4, LAN port only), rewrites the answers' destination MAC and drops their copies to other ports; it also drops
QUIC and IPv6 TCP/UDP 443 from inspected devices. Sets are filled from the flow queue: the first SYN to 443 of a device
whose group is inspected is dropped while it is added (its retry is diverted); every 5 s devices no longer inspected
leave. serve_to(): SO_ORIGINAL_DST, ClientHello SNI, policy, block page / inspect::serve / pipe (exempt, no SNI),
upstream from the management address. Fail-open: tables deleted when turned off, at start/stop, and by ExecStopPost.
br0 gets 169.254.87.3/32 (arp_ignore 8: never answers ARP) because the reverse-path check (rp_filter 1 or 2,
Debian/Ubuntu default 2) refuses packets on an interface with no IPv4 address; removed on teardown. tproxy did not work here (socket lost through br_netfilter); nft "meta broute" was not in the test kernel.
Extra upstream CAs: inspect.json "trust" (/etc/wsa/inspect-trust.pem). Config: filter.toml inspect_file.
Tests: tests/e2e_inspect.sh (namespaces, CI), divert.rs unit test, webui/tests/test_inspection.py.

Search terms (inspected HTTPS): inspect.rs search_term() reads the words from search result pages (Google, Bing,
YouTube, DuckDuckGo, Yahoo, Ecosia, Brave, Startpage) and logs "search"/"engine" with the page (inspect.json
log_searches, default on). webui: searches.py (topics self_harm, violence, extremism, drugs: our own short phrase lists,
whole-word matching; admin watch words in /etc/wsa/searches.json, 0600; /api/searches), wall.py "search" alerts
(levels search_*; the words are removed from the feed for viewers who are not signed in; email alerts keep them),
history.py table searches (Reports: top and worrying), devices.py (device page card, timeline labels).
Tests: webui/tests/test_searches.py, test_history.py, inspect.rs search_terms.

Apps: dnsfilter/apps.json (our own list from public docs; kinds, names, detect, ports, ranges, protected, breaks) and
apps.rs (greetings from public specs: BitTorrent BEP 3/5/15/29, SSH RFC 4253, RDP TPKT/X.224, OpenVPN, WireGuard,
TeamViewer first bytes, Minecraft handshake). Group rules in block_categories: "app:<id>" (names + greeting) and
"app:<id>:ports" (rough, opt-in). Protected apps: decide() returns Allow for their names before categories unless the
group lists the app; flows check ProtectedIps (published ranges + DNS answers for their names, kept 1 h) before any
app rule. Queue: wsa-dns.nft also queues the first packets of other TCP (not 80/443/853, < 5) and UDP (not 53/123/443,
< 3); flows.rs udp()/greeting check on the first payload; logs carry "app" and "how" (name/greeting/port). Warn mode:
program connections are blocked (no page). Local protect/unprotect: /etc/wsa/apps.json (apps_local).
webui: apps.py (/api/apps, /preview from history.apps_seen, PUT /protected), Policy page Apps card + preview panel.
Tests: apps.rs and flows.rs unit tests, tests/e2e_dns.sh (BitTorrent greeting on port 2222 reset), webui/tests/test_apps.py.
Often abused: apps.json "abused" (24 apps: remote-control tools from vendor docs, tunnels, crypto_miner). Greetings
added: VNC (the viewer's 12-byte "RFB 003.00x\n" answer, RFC 6143), Stratum mining (JSON-RPC mining.subscribe /
authorize / login+agent), NetSupport (plain HTTP User-Agent "NetSupport Manager"). Group app_except: string list
"<app>=<site or address>" (AppExcept: names per app in decide(); nets + ExceptIps from DNS answers in app_decision).
wall.py "remote" alerts (level remote_tool, quiet a day after handled); /api/apps/seen (per-app 7-day counts).

Downloads: group rules "dl:programs|scripts|disk_images|encrypted" in block_categories. dnsfilter/src/downloads.rs
sniff(path, response headers, first bytes): Content-Disposition name, declared type, address (only when the type is
not a web part: text/image/font/media/js/json/xml), "MZ", zip local header flag bit 0 (encrypted); rar/7z wait for the
virus scanner. proxy::download_check runs after the answer's head in proxy http() and inspect forward(), only for
clients whose group has a dl: rule (peek via fill_buf; chunked size line skipped). Policy::decide_download: no rule /
group allow list / trusted -> None; else Block (also in warn mode: no Continue for a download). Blocked: the block page
answer from proxy::download_page (GET with X-WSA-Download "category=..; file=<%-encoded>", trusted only from
localhost; HOP strips it from clients), else a plain 403. Log line: action/category plus "file". Trusted sites:
dnsfilter/downloads.json ("trusted" by vendor; "never": upload sites, the UI asks twice), local add/remove in
/etc/wsa/downloads.json (downloads_local). webui: downloads.py (/api/downloads, PUT /trusted), Policy Downloads card +
trusted panel, wall kind "download" (level "download"), Activity "Download" rows with the file. Block page:
download_of() and dl_title/dl_text/file texts. Not covered: plain HTTP on the bridge without the proxy (only the first
packet is seen). Tests: downloads.rs, policy.rs downloads(), inspect.rs inspected_https (a .exe), test_blockpage.py,
webui/tests/test_downloads.py.
Virus scanning: dnsfilter/src/scan.rs (clamd INSTREAM over /var/run/clamav/clamd.ctl; settings /etc/wsa/scan.json
{"on", "max_mb"} as Config scan_file, read at reload). proxy::virus_check runs after the download check in
proxy::http and inspect::forward: 2xx answers with a Content-Length up to max_mb (25, clamd's StreamMaxLength), not a
web part, not a trusted download site, are read whole, then scanned; chunked/bigger/trusted pass unheld. Fail-open:
clamd down/slow (30 s)/odd answer, or over 256 MB held at once (all connections), and the file goes through (journal
line at most once a minute). Found: category "virus", "virus" in the log line, block page via X-WSA-Download
"category=virus; file=..; virus=..", audit mode delivers. webui/wsaweb/scan.py (/api/scan; PUT enables
clamav-freshclam + clamav-daemon + wsa-scan.path, which starts clamd when daily.cvd/cld arrives; asks under 2 GB RAM;
status from clamd VERSION; box alert "Virus scanning" when on and not answering 30 min after turning on), card on the
Intrusions page, wall kind "virus" (critical). install.sh installs ClamAV with policy-rc.d (no start, no download) and
keeps it off unless scan.json says on. Tests: scan.rs (stand-in clamd), proxy.rs end_to_end and inspect.rs
inspected_https (EICAR), test_blockpage.py, webui/tests/test_scan.py. Tried on a real box (audit mode): the EICAR test file was caught and logged.
Threat detection: webui/wsaweb/detect.py (checks over the wall store's last 24 h, cached 5 min, run from
wall.feed as extra groups; kinds dns_tunnel, beacon, lookalike, big_upload, first_vpn; levels in wall DEFAULT_LEVELS;
settings /etc/wsa/detect.json via /api/detect/settings; first_vpn asks history.apps_seen for the 30 days before).
About 1 s per run on 200k events. Tests: webui/tests/test_detect.py.
Next: ask the owner.
