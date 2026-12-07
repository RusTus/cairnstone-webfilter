# Browser extension (Chrome and Edge)

An extension that tells the filter box what people actually do in the browser: which pages they open, how they got
there, how long each page was in front of them, and what they searched for. The network on its own sees site names and
a lot of background traffic (ads, trackers, updates, pieces of pages loading). The browser knows which of that was a
person.

It only reports. It does not block anything: blocking is still done by the box on the network.

- Source: this folder (`manifest.json`, `background.js`, `schema.json`, `icons/`).
- Box side: `webui/wsaweb/extension.py` (build, sign, serve, receive). Settings page: **Settings → Browser extension**.
- Tests: `webui/tests/test_extension.py`.

## How it works

1. **The box builds and signs it.** When an administrator turns it on, the box fills in its own address and name,
   zips the files and signs them as a CRX3 package with a key made on the box (`STATE_DIR/extension.pem`, readable by
   root only, never leaves the box). The extension's ID comes from that key, so every box has its own extension.
   When the files or the box's address change, the version goes up by one and browsers update by themselves.
2. **Group Policy installs it.** The policy file from the settings page force-installs it from the box
   (`ExtensionInstallForcelist`, pointing at `https://BOX/ext/update.xml`) and gives it the key for its reports.
   Chrome and Edge only install extensions from outside their stores like this on domain-joined PCs.
   People cannot turn it off or remove it.
3. **It reports once a minute** to `https://BOX/api/ext/events`, with the key in the `X-WSA-Ext` header. Reports wait
   in the browser's storage until the box accepts them, so nothing is lost while a laptop is away. The browser keeps
   up to 5,000 events, and the box takes events up to 14 days old.
4. **The box keeps them** in `LOG_DIR/pages.jsonl`, rotated with the other logs, and shows them on the settings page,
   each device's page, Searches, Reports and the wall screen's alerts.

The box must have a certificate the PCs trust (Let's Encrypt, or one from your own certificate authority). The browser
will not download the extension from the box, or send it anything, otherwise. TLS is always verified.

## Setting it up

1. **Settings → Browser extension**: give the address PCs use for the box (for example
   `https://filter.example.org:8443`), choose the ticks below, and turn it on.
2. Download the policy file (Chrome and Edge, or one of them) and add its keys to a GPO linked to the computers:
   Computer Configuration → Preferences → Windows Settings → Registry. To try it on one PC first, import the file there
   (it needs admin rights).
3. Optional: the Windows user and computer names. In the same GPO, add Registry **preferences** (not a `.reg`
   import, which cannot fill in each PC's own values):
   - Computer Configuration: `HKLM\SOFTWARE\Policies\<Google\Chrome or Microsoft\Edge>\3rdparty\extensions\<ID>\policy`,
     value `computer` (REG_SZ) = `%ComputerName%`
   - User Configuration: the same path under `HKCU`, value `user` (REG_SZ) = `%LogonUser%`
4. On a PC: `gpupdate /force`, close the browser fully (Edge keeps running in the background), open it again, and
   check `edge://policy` (or `chrome://policy`) and `edge://extensions`. The PC shows in the list on the settings page
   within a couple of minutes.

### The ticks (settings page) and what they do

| Tick | Default | Effect |
|---|---|---|
| Send the words searched for on search sites | on | The extension sends search words (see *Searches* below) |
| Also send the part of every address after "?" | off | Full addresses with ids and form values. Usually noise, and can hold reset links or tokens |
| Turn off the browsers' own DNS over HTTPS and Encrypted Client Hello | on | Adds `DnsOverHttpsMode = off` (Chrome and Edge) and `EncryptedClientHelloEnabled = 0` (Chrome) to the policy file. Both hide sites from the box |
| Turn off private windows | off | Adds `IncognitoModeAvailability = 1` (Chrome) and `InPrivateModeAvailability = 1` (Edge). The extension does not run in private windows |

The ticks are written into the policy file: after changing one, download the file again and update the GPO.

## What it can see (browser permissions)

| Permission | Why |
|---|---|
| `webNavigation` | To see each page opened in a tab and how (link, typed, bookmark…) |
| `tabs` | Page titles, and which tab is in front |
| `idle` | Whether someone is at the keyboard (no keyboard or mouse for 60 seconds counts as away) |
| `storage` | To keep reports until the box has them, and to read its Group Policy settings |
| `alarms` | To send once a minute |
| Host: the box's address only | To send the reports. It cannot read or change any other site |

It has no permission to read what is on a page.

## Never sent

- What is on a page, anything typed into a page, passwords, cookies, form contents.
- Background loads, frames, ads and trackers (only the page in the tab).
- The part of an address after `?`, unless that tick is on. The part after `#`, and any user name or password in an
  address, are never sent.
- `file://`, `chrome://`, `edge://` and other non-web pages, and the box's own pages.

## Every field

### Group Policy settings the extension reads (`schema.json`)

| Name | Type | Set by | Meaning |
|---|---|---|---|
| `token` | string | Policy file | The key for its reports (Settings → Browser extension, *Key for reports*) |
| `send_query` | boolean | Policy file | Send the part of addresses after `?` |
| `send_searches` | boolean | Policy file | Send search words (on unless set to false) |
| `user` | string | GPO preference (`%LogonUser%`) | The Windows user name |
| `computer` | string | GPO preference (`%ComputerName%`) | The computer's name |

### One report (sent once a minute, JSON)

| Field | Example | Meaning |
|---|---|---|
| `v` | `1` | Report format version |
| `install` | `5b0c…` (random) | A random ID made when the extension was installed in this browser profile. Tells two browsers on one PC apart |
| `version` | `1.0.3` | Extension version |
| `browser` | `Edge` | `Edge`, `Chrome` or `Chromium` |
| `user` | `pat` | From Group Policy, if set (see above) |
| `computer` | `PC-0042` | From Group Policy, if set |
| `events` | `[…]` | Up to 500 events, below |

### Events

Every event has `k` (its kind), `t` (when, Unix seconds) and `url`.

**`nav`: a page opened in a tab**

| Field | Example | Meaning |
|---|---|---|
| `url` | `https://docs.example.com/report` | The address (without `?…` unless that tick is on, never `#…`) |
| `title` | `Quarterly report` | The page title, read a few seconds after it opens |
| `how` | `link` | How it was opened (Chrome's transition type): `link`, `typed`, `auto_bookmark`, `generated` (searched from the address bar), `keyword`, `keyword_generated`, `form_submit`, `reload`, `auto_toplevel` (opened by another program), `start_page`, `manual_subframe` |
| `q` | `["forward_back"]` | Extra details: `forward_back`, `client_redirect`, `server_redirect`, `from_address_bar` |
| `tab` | `1234` | The tab's number in this browser session (sent, not kept) |
| `incog` | `false` | Opened in a private window (only when the person allowed the extension there) |

**`active`: time a page was in front**

| Field | Example | Meaning |
|---|---|---|
| `url`, `title` | | The page |
| `secs` | `420` | Seconds it was the active tab, in a focused window, with someone at the keyboard. A long stretch is sent in 5-minute pieces |

**`search`: words searched for**

| Field | Example | Meaning |
|---|---|---|
| `url` | `https://www.bing.com/search` | The search page |
| `search` | `quarterly report template` | The words, from the address. Sent once per tab even if the page loads twice |

Search sites read: Google (`google.*/search`, `q`), Bing (`/search`, `q`), DuckDuckGo (`q`), Yahoo (`search.yahoo.com`,
`p`), YouTube (`/results`, `search_query`), Ecosia (`q`) and Brave Search (`q`). Searches made inside a page without
loading a new one, like YouTube's, are caught too.

### What the box keeps (one line per event in `pages.jsonl`)

| Field | From | Notes |
|---|---|---|
| `t`, `k`, `url`, `title` | event | `url` at most 600 characters, `title` 300 |
| `how`, `q`, `incog` | `nav` events | |
| `secs` | `active` events | 0 to 3,600 |
| `search` | `search` events | At most 200 characters, control characters removed |
| `ip` | the connection | The PC's address, as the box saw it. Away: the laptop's last office address instead (where it is is not stored) |
| `away` | the connection | `true` when the report came from a public address (away from the office) |
| `install`, `browser`, `version` | report | |
| `user`, `computer` | report | Only when they look like names. A value left as `%LogonUser%` (policy imported as text) is dropped |

The box refuses a report without the right key, over 1 MB, or with more than 1,000 events. It drops events it does
not know, events with non-web addresses, and events more than 14 days old or more than 5 minutes in the future.

## Away from the office

Set an **away address** (Settings → Browser extension): the box's public name and a port, for example
`https://filter.example.com:8444`. Inside, that name should lead to the box (inside DNS); outside, to the firewall,
which forwards the port to the box's port **8444** with source NAT off. Port 8444 is a separate listener
(`wsa-away.service`, `webui/wsaweb/away.py`) that answers only the extension: reports, keys, settings and updates.
Never the web interface or its sign-in. It turns away more than 120 requests a minute from one address.

- **Its own key.** Each browser first asks for its own key (`POST /api/ext/enrol` with the key from Group Policy)
  and reports with it (`X-WSA-Install`, `X-WSA-Key`). The box keeps only a SHA-256 of it. Away, the Group Policy key
  alone is not accepted. One laptop's key can be turned off in the list (a lost laptop), without touching the others.
- **Away or in the office** is decided by the box from where the report comes from: a public address is away; an
  office or VPN (private) address is not.
- **Reports while away**: all the time, only in working hours (days and times, the box's time zone), or never. The
  extension holds back reports outside them, and the box drops any that still arrive.
- **When neither address answers**, reports wait in the browser (up to 20,000, about two weeks of busy browsing; the
  oldest go first after that) and go as soon as one answers. The box takes them up to 14 days old and keeps them 30
  days (fewer if one day's reports pass 200 MB).
- **Updates** come from the away address once one is set (download the policy again), so a laptop that stays away
  keeps getting new versions.
- **Not yet**: blocking while away (the next step), and Firefox.

## Where it shows

| Place | What |
|---|---|
| Settings → Browser extension | PCs reporting (computer, signed-in user, browser, last report, pages, searches, time in front), most time in front, pages opened by a person |
| Each device's page | Its searches, marked *Browser* |
| Searches, Reports, wall screen alerts | Search words join the ones HTTPS inspection sees. Worrying ones raise the same alerts. A search seen both ways counts once, and the same words from one device within a minute count once |

The user and computer names the extension sends are shown only. Policy groups still come from the domain controller,
because anyone with the key could claim any name.

## Limits

- Chrome and Edge on Windows (and other Chromium browsers that take the same policies). Not Firefox, and not phones or
  tablets: Chrome and Edge on iOS and Android do not run extensions like this.
- Only the browser. Apps like Teams, Steam or Discord are seen by the box on the network, not by the extension.
- Away from the office it reports to the away address, when there is one (above). It does not filter while away
  yet.

## Box endpoints

| Path | Who | What |
|---|---|---|
| `GET /ext/update.xml` | browsers, no sign-in | Update manifest: ID, version, where to download |
| `GET /ext/filter.crx` | browsers, no sign-in | The signed package |
| `POST /api/ext/events` | browsers: their own key (`X-WSA-Install`, `X-WSA-Key`), or the Group Policy key from inside | Reports |
| `POST /api/ext/enrol` | browsers, the Group Policy key | A browser's own key, and its settings |
| `GET /api/ext/config` | browsers, their own key | When to report while away |
| `PUT /api/ext/installs/{install}` | administrators | Turn one browser's key off or on |
| `GET /api/ext` | administrators | Settings, ID, version, key, PCs reporting |
| `PUT /api/ext/settings` | administrators | On/off, address, ticks |
| `POST /api/ext/token` | administrators | A new key (the old one stops working; update the GPO) |
| `GET /api/ext/policy.reg?browser=both\|chrome\|edge` | administrators | The policy file |
| `GET /api/ext/pages?hours=24&ip=` | signed-in staff | Pages and time in front |

The endpoints that browsers use are off while the extension is turned off. The away port (8444) answers only the
browser rows of this table.

## Telling staff

Tell people in writing that browsing on work computers is recorded and what is recorded. In many places the law
requires it. The *Sent* and *Never sent* lists on the settings page, and this file, can be used for that.
