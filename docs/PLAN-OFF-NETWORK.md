# Plan: filtering laptops off the network (#38)

Status: all three steps built. Step 1 (the away listener, each browser's own key), step 3 (reports while away: all the
time / working hours / never) and step 2 (blocking while away, off unless the administrator ticks Block while away:
rules, away filter, the extension's block page, Request access from away). Owner's choices: open a port; reporting
while away is a setting; blocking while away is a setting too (owner not sure it is needed, so off by default).
Built differently from below: the filter is one xor filter that stores each name's category (16-bit slots, about
1 in 2,000 chance matches) instead of one per category; pages are checked by `webNavigation.onBeforeNavigate` and the
tab sent to the block page (no blocking web requests needed). Not covered away: time/data limits, app rules, download
type rules.

## The problem

The box filters everything that passes through it. A laptop at home, in a hotel or on a phone hotspot never
passes through it, so today it is neither filtered nor reported. The browser extension (Device page,
Browser extension card) already runs on those laptops. Its reports wait in a queue, so pages opened away
from the office are sent when the laptop comes back. Nothing is blocked while it is away.

## What we want

1. **Report while away**: pages, time in front and searches reach the box within a minute or two, wherever
   the laptop is, and show on the same pages as today, marked "Away".
2. **Block while away**: the same Block / Warn categories and allow-list as the laptop's policy group, with the
   same block page and Request access button.
3. **No new hole in the office network**: only the small extension API faces the internet, never the
   admin pages.
4. **No cloud service of ours**: everything still runs on the customer's own box.

## What is covered and what is not

| | Covered | Not covered |
|---|---|---|
| Browsers | Edge and Chrome with the extension (force-installed by Group Policy / Intune) | Firefox, other browsers: block them with AppLocker or Intune if needed (admin guide will say how) |
| Apps | - | Games, chat and other apps outside the browser (only a VPN covers those; see Option C) |
| Private windows | Yes, when "Turn off private windows" is ticked (already in the extension settings) | |
| Removing the extension | Not possible for a user when force-installed | A local admin on the laptop can get around anything |

That is honest: off-network filtering is for browsers on managed laptops. It is the same limit every
browser-based filter has.

## Options considered

**A. The extension blocks by itself (recommended).** The box sends the extension a compact copy of what the
laptop's group blocks. The extension checks each page before it loads and shows the block page from inside
the extension. Works with no network at all, fast, no traffic through the office.

**B. Browser DNS-over-HTTPS to the box.** Group Policy points Edge/Chrome's secure DNS at the box (a public
DoH address with a per-laptop token in the path). The box answers as it does in the office. Simple and uses
the existing filter, but every name lookup crosses the internet to the office (slower at home), the box must
be reachable all the time, and in "secure" mode browsing stops when the box is down; in "automatic" mode a
user can get around it.

**C. Always-on VPN (WireGuard) to the box.** Covers apps as well as browsers. Heaviest: all traffic goes
through the office line, needs a client on each laptop, and is a gateway feature (VISION section 7, later).

Plan: A first, with B and C left as later choices. A and B share the first step (a small public listener).

## Step 1: a small public listener for the extension

- A second web listener on its own port (for example 8444), serving **only**:
  `POST /api/ext/events`, `GET /api/ext/rules` (step 2), `GET /api/ext/check` (step 2),
  `POST /api/ext/request` (Request access from away), `/update.xml` and the `.crx` download.
  Everything else answers 404. Admin pages and sign-in are never on it.
- The admin publishes it on the firewall (one port forward to the box) under a name with a real certificate
  (the box's Let's Encrypt certificate already exists). The Browser extension card gets an "Away address"
  field, a "Test from outside" button, and shows the firewall rule to add.
- The extension gets both addresses: the office one (as today) and the away one, through the managed policy
  (new setting `away_url`), so no rebuild of the extension is needed when it changes.
- **Per-laptop tokens instead of one shared token.** While a laptop is in the office, the extension asks the
  box for its own token (tied to its install id and computer name). Away, only its own token is accepted.
  A leaked token can be turned off on the Device page without touching every other laptop. The shared token
  stays for the first sign-in only and is never accepted on the away listener.
- Limits on the away listener: rate limit per token and per address, the existing size limits, and an
  alert on the Wall when a turned-off token keeps trying.

## Step 2: blocking in the extension

**Knowing where it is.** The extension tries the office address (a tiny `GET /api/ext/here` that only answers
inside). Answer = in the office: do nothing, the box filters as today. No answer = away: block in the browser.
Checked on start, on network change and every few minutes.

**What it gets.** `GET /api/ext/rules` returns, for the laptop's policy group:
- the allow-list and block-list the admin typed (small, exact),
- the corrections (small),
- the Block and Warn categories as a **compact filter of site names**: an xor filter (about 1.2 bytes per site
  for a 0.4 % false-match rate). The adult list (millions of names) is about 5 MB; all usual Block
  categories together stay under about 15 MB, downloaded once and then as a daily difference,
- SafeSearch on/off and the schedule rules (times of day).

**How it blocks.** Force-installed extensions may use blocking web requests in Manifest V3. For each page
(main frame only, never images or scripts, so pages stay fast):
1. On the laptop's own allow-list or a correction to "none": let it through.
2. On the block-list: block.
3. Name (and its parent names) found in the compact filter: a match can be a false match (0.4 %), so when the
   away listener answers, ask `GET /api/ext/check?site=` for the real answer (cached for a day). With no
   answer, block and say on the block page that it could not be checked.
4. Otherwise let it through.
SafeSearch: rewrite search addresses to the engines' safe-search settings, as the box does by DNS.

**The block page** is a page inside the extension, in the same look and branding as the box's block page
(branding sent with the rules), with the reason, the category and Request access (sent through the away
listener, or queued until it can be).

**Group changes**: the rules carry a version; the extension asks for changes every 15 minutes while away.

## Step 3: reporting while away

- Reports go to the away listener when the office one cannot be reached; nothing else changes.
- Each event is marked `away: true`. The office address of the laptop is meaningless away, so away events
  are matched to the device by its install id and computer name, not by IP address. The public address of
  the home connection is **not** stored (it can identify where someone lives).
- Device page and Activity show an "Away" badge; reports can include or leave out away time.
- New settings on the Browser extension card:
  - "Report while away": on / off / only in working hours (uses the existing Schedules).
  - "Block while away": on / off.
  The README and the "Telling staff" section get the matching text.

## Step 4 (later, only if wanted)

- Option B (browser DoH to the box) for sites that the compact filter cannot describe well.
- Option C (WireGuard) once gateway mode exists, for apps as well as browsers.
- Firefox version of the extension (Firefox policies support force-install too).

## Tests

- Rules endpoint: a group's categories become a filter; known sites match, a random sample of 100 000 others
  stays under the false-match rate.
- Extension logic (a small Node test with the extension code): allow-list wins, block-list blocks, a filter
  match is checked, no answer blocks with the "could not check" note, in-office does nothing.
- Away listener: admin paths answer 404, shared token refused, turned-off token refused, rate limit.
- Screenshots of the new card fields and of the in-browser block page, Dark and Light.

## Risks and choices for the owner

1. **Opening a port.** Small surface (four endpoints, tokens, rate limits), but it is a port open to the
   internet. Alternative with no open port: reports wait until the laptop is back (today's behaviour) and
   blocking still works from the last rules it downloaded. Worth offering as "Block while away, report
   when back".
2. **Reporting at home.** The IT policy already covers monitoring, but "only in working hours" may be the
   kinder default. Owner's choice.
3. **False matches.** 0.4 % of unlisted sites match the filter by chance; they are checked with the box when it
   can be reached, so only a laptop with no connection to the box at all sees one. A smaller false-match rate
   costs more download size.
4. **Size.** About 5 to 15 MB per laptop once, then small daily updates. Fine on broadband, worth a
   "only on Wi-Fi" note for hotspots.

## Rough order of work

1. Away listener with per-laptop tokens, reports while away, Away badge (Step 1 + 3). One release.
2. Rules endpoint, compact filter, in-browser block page, Request access from away (Step 2). One release.
3. Settings, admin guide, README, screenshots. One release.
