# Plan: the Windows agent (activity, work time and screenshots)

Status: plan agreed with the owner and management (decisions at the end). Steps 1 to 4 built (see Steps). Language chosen by
management: **Go**. Windows only for now.

## The problem

The browser extension tells the box which pages people open and how long each page was in front of them. It sees
nothing outside the browser: Excel, the ERP, a CAD program, a game or a video player all look like "no browser
activity". A fair picture of a working day ("how much of it was work?") needs every app, not just the browser. Some
managers also want to see, now and then, what was on the screen.

## What we want

1. **Time per app**: which program was in front, for how long, with the person at the keyboard (not idle, not
   locked), for every signed-in user on every managed Windows PC.
2. **A work score**: active time split into Work / Neutral / Not work / Idle, by day, per person, with a percentage.
   Categories decide it: site categories (already on the box) and app categories (new), marked per policy group,
   so LinkedIn can be Work for Sales and Not work for the warehouse.
3. **Screenshots** (optional, off by default): a picture of the screen now and then, for the groups that turn it on.
4. **Works off the network**: reports wait on the laptop and are sent when the box can be reached (office or the
   away port, as the extension does).
5. **Everything stays on the customer's own box.** No cloud service of ours.

## What is covered and what is not

| | Covered | Not covered |
|---|---|---|
| Systems | Windows 10 and 11, domain-joined or Intune-managed | macOS, Linux (Windows only for now) |
| Sessions | Every signed-in user, including fast user switching | Remote Desktop servers with many users: later (works, but needs testing) |
| What is seen | The app in front, its window title (setting), idle and locked time, screenshots (setting) | Keystrokes, clipboard, files, camera, microphone: **never** |
| Removing it | Not possible for a normal user (service, restarted, Group Policy reinstalls) | A local administrator on the PC can get around anything |

## How it works

### Two parts in one program

A Windows service cannot see the screen: services run in session 0, apart from the user's desktop. So `wsa-agent.exe`
runs in two ways:

- **Service** (`wsa-agent service`, LocalSystem): starts with Windows, starts a watcher in every user session as that
  user (`WTSQueryUserToken` + `CreateProcessAsUser`), restarts a watcher that stops, holds the queue, talks to the box,
  installs updates. Non-administrators cannot stop it.
- **Watcher** (`wsa-agent watch`, one per signed-in user): once a second notes the window in front
  (`GetForegroundWindow` → process name, path, title) and the time since the last input (`GetLastInputInfo`); hears
  lock / unlock and sign-in / sign-out. Adds up seconds per app per minute and hands them to the service over a local
  pipe that only the service can read. Takes screenshots when told to (below).

All Win32 calls go through `golang.org/x/sys/windows` (no C compiler needed). One `.exe`, cross-built for Windows
(amd64, arm64) by the Linux CI; Win32 parts also tested on a GitHub Windows runner.

### Reports

- Once a minute, like the extension: `POST https://BOX/api/agent/events`, a JSON list of
  `{t, user, app, path, title?, secs_active, secs_idle, locked, browser}`. The box files them in
  `LOG_DIR/apps.jsonl`, rotated with the other logs.
- The queue lives in `%ProgramData%\Cairnstone\agent\queue` (readable by SYSTEM only). Up to 14 days, as the extension.
- Away from the office it uses the extension's away port (8444) and its rules (all the time / working hours / never).
- **TLS is always verified.** The box needs a certificate the PCs trust, as for the extension. The agent may pin the
  box's certificate on top; it never skips verification.

### When a browser is in front

The agent sees "msedge.exe" and a title. The extension already knows the page and its category. On the box the two
are joined by computer, user and minute: browser time is counted by the page's category, so the browser itself is
never just "Neutral". (Later, if needed: the extension tells the agent the current page's category through Native
Messaging, for screenshots, see below.)

### Enrolment and keys

- The installer is given the box's address and a one-time **enrolment token** (from Settings, Agent; as an MSI
  property in the Group Policy or Intune assignment).
- On first start the service enrols: `POST /api/agent/enrol` with the token, the computer name and a key it made itself.
  From then on every report is signed with that PC's own key (as the extension's installs are). Each PC can be
  revoked on its own from the box.

### Installing and signing

- **MSI**, deployed by Group Policy (Computer Configuration, Software installation) or Intune.
- **Code signing (Authenticode)**: an unsigned program that watches windows and takes screenshots will be flagged by
  Defender and other antivirus. Two ways, both kept on the customer's side:
  1. the customer's **internal certificate authority** (AD CS: a code-signing certificate, trusted by domain PCs
     through Group Policy). The box signs the MSI and the `.exe` with it (`osslsigncode`), the way it builds and signs
     the extension today. Free.
  2. a bought code-signing certificate, uploaded to the box.
- The admin guide will list the antivirus exclusions to add (path and signer), as security tools sometimes flag
  screen capture.

### Updates

- New agent versions come with the box's own updates (built by our CI, release-signed). The box serves them to its
  PCs; the service downloads, checks the release signature (public key built into the agent) and the Authenticode
  signature, and replaces itself. The release signing key lives only in CI secrets, never in the repository.
- A PC that has not reported for a while (setting, e.g. 2 working days) shows as **Agent silent** on the box: removed,
  broken or off the network.

## The work score

- **App catalogue**: a list on the box that names common programs and gives them a category (Office, Development,
  Design, Communication, Games, Media, Social, Shopping, System...). Written by us, no outside data. The
  administrator adds or changes entries ("ERP.exe is Work").
- **Per group**: each category is marked **Work**, **Neutral** or **Not work** for each policy group, next to the
  Block / Warn / Monitor settings. Sensible defaults (Office and Development: Work; Games and Media: Not work).
- **Usage for a person** (Reports) gains the split: per day, active hours as Work / Neutral / Not work, plus idle and
  locked time, the top apps and sites in each, and a percentage. Same rules as today: a reason is required and logged.
- Comes in two steps: first from the extension's data alone (browser time), then with the agent's app time.

## Screenshots (optional)

Off by default. When an administrator turns them on for a policy group:

- **When**: at a random moment in each period (setting: every 5, 10, 15 or 30 minutes), only while the person is active
  (not idle, not locked). Never on a fixed beat, so they cannot be dodged.
- **What**: the screen(s) in front, scaled down and compressed (about 100 kB each), sent with the next report.
- **Never taken** when the app in front is on the **excluded** list, or the browser page is in an excluded category:
  by default banking, health, personal email and the box's own pages. The extension tells the agent the page's category
  through Native Messaging, so this works for browser tabs.
- **Kept** on the box for a set number of days, then deleted by themselves: 14 by default, set per policy group, and
  per person on top of that (a person of interest can be kept longer, up to 90 days, or shorter). Changing it is
  logged. A disk cap stops them from filling the box.
- **Seen** only by administrators (and managers, if given that right), in Usage for a person, with a reason that is
  logged, as today.
- **Staff are told**: the box gives a notice text for the staff handbook; the agent shows a small notice at
  sign-in, which the administrator can turn on or off (per group). Many US states require notice of electronic monitoring (for example New York, Connecticut,
  Delaware); the admin guide will say so. Legal review of the notice is the customer's.

## Repository and build

- `agent/` (Go module): `cmd/wsa-agent`, `internal/winapi`, `internal/queue`, `internal/report`, `internal/enrol`.
- CI: `go vet`, `go test`, cross-build for windows/amd64 and windows/arm64; a Windows job for the Win32 tests and the
  MSI (WiX). Box side in `webui/wsaweb/agent.py`, tests in `webui/tests/test_agent.py`, same style as the extension.
- Internal names stay `wsa-*`; what people see is **Cairnstone Agent**.

## Steps (one release each)

1. **Work score from the extension's data** (box only): category marks per group, the split in Usage for a person. **Done** (worktime.py).
2. **Agent, part 1**: the Go program (service + watcher), enrolment, app time and idle reports, Settings → Agent
   (token, MSI download, Group Policy steps), an **Apps** card on each device's page, Agent silent. **Done**
   (agent/, webui/wsaweb/agent.py). Installed by a Group Policy startup script for now (`wsa-agent.exe install`);
   the MSI comes with signing in part 4.
3. **Agent, part 2**: the app catalogue; the work score counts app time; browser time joined with the extension's pages.
   **Done** (appcat.py, worktime.py): browser time is joined by person and day (the extension's page time counts by
   the pages; browser time the agent saw beyond that is Neutral, "pages not reported"). Joining by minute can come
   later if the day totals prove too rough.
4. **Agent, part 3**: screenshots with every safeguard above, the viewer in Usage for a person.
   **Done** (shots.py, agent/cmd/wsa-agent/watch_windows.go). Differences from the plan above: the browser page's
   category is checked on the box, not through Native Messaging: the box keeps a browser screenshot only when the
   extension reported the page for that moment and it is not excluded (nor a private window); with no page known it is
   not kept. What is not kept is never written to disk. Administrators only for now (no manager right yet).
5. **Agent, part 4**: self-updates, Authenticode signing on the box, antivirus notes, Remote Desktop servers.
   **Done** (agentsign.py, agent.py, agent/cmd/wsa-agent/update_windows.go, agent/internal/win/sign_windows.go).
   Differences from the plan above: no separate release key in the agent. A PC takes an update only from its own box
   (over the checked HTTPS connection, with its PC key), only with the size and SHA-256 the box announced, only when
   Windows says the Authenticode signature is good, and only when the signer (subject and issuer) is the same as the
   running agent's. So an unsigned agent never updates itself, and a box without the organisation's certificate cannot
   push one. The new program must answer `version` before it is swapped in; if the service does not come up it goes
   back to the old one. The install never puts an older agent over a newer one. The private key stays in
   /etc/wsa/agent-sign (root only) and is left out of backups and rollback snapshots.
6. **The .msi**: **Done** (agentmsi.py, agent.wxs). Built on the box with wixl around the program it hands out, with
   the box's address and token inside, signed like the program; it runs `wsa-agent.exe install` / `uninstall --purge`
   as SYSTEM. x64 only (wixl has no ARM64). CI installs and removes it with msiexec on Windows.

## Decisions (owner and management)

1. **Windows only** for now.
2. **Code signing with the domain's own certificate server** (AD CS), no bought certificate. How it works:
   - on the certificate server, enable the **Code Signing** template and issue one certificate for the box (the admin
     guide will give the steps), exported with its key as a `.pfx` and uploaded to the box (Settings, Agent; the key
     never leaves the box, readable by root only);
   - an enterprise CA's root is already trusted by every domain PC; a Group Policy also puts the signing certificate
     in **Trusted Publishers**, so Windows, AppLocker and WDAC treat the agent as from a known publisher;
   - the box signs the `.exe` and the MSI with it (`osslsigncode`), and signs each update again before serving it.
   Defender also looks at a file's reputation, which a new internal signature does not have yet: the admin guide will
   give the Defender exclusion (path and publisher) to add by Group Policy for the first weeks.
3. **Window titles**: both. The app name is always kept; window titles are a setting per policy group, on by default.
   Our advice: titles make the report far more useful (which document, which page, which spreadsheet), but they can
   hold private things (an email subject, a medical page's name). So titles are never kept for apps and pages in the
   excluded categories (banking, health, personal email), the same list as for screenshots.
4. **Screenshots**: as proposed (off by default; every 10 minutes at a random moment when turned on; administrators
   only, managers when given the right).
5. **Notice to staff**: the sign-in notice can be turned on or off, per policy group.
6. **How long screenshots are kept**: 14 days by default, set per group, and per person on top of that.
