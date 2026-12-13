# Plan: a truer picture of work time (agent "insight" parts)

The agent already reports, once a minute, which program is in front and for how long, with idle and locked time,
and takes screenshots at random moments when a group has them on. These parts make the picture follow what the
person actually does. Each is its own release. Every new capture trigger is a setting per policy group, off unless
turned on, and the exclusions that apply to screenshots now (password managers, excluded sites and categories,
private windows, pages not known) apply to every one of them. Nothing here records keystrokes, typed text, the
clipboard, files, the camera or the microphone.

## 1. The day to the second (done)

- Agent (`internal/report/timeline.go`): a segment for each stretch with the same program, window and state (at the
  keyboard, idle, locked), to the second. Idle is dated back to when the input stopped. A sleep ends the segment. Cut
  at each minute and sent with that minute's records (`segments` in each session of the report; at most 120 a
  minute). Titles are dropped when the box does not keep them, as for the records.
- Box: `LOG_DIR/timeline.jsonl` (rotated with the other logs). `GET /api/person/timeline?person&day&reason`: the day's
  stretches joined across the minute cuts, each counted Work, Neutral or Not work by the group's settings (a browser
  stretch by the extension's page in front at that time), idle and locked apart; written to the Admin log. A PC with
  an older agent: the day drawn from its minute records (the card says so).
- Usage for a person, **The day**: a strip from the first to the last hour of the day, screenshots marked on it
  (click to open), and every stretch in a table, newest first.

## 2. Snapshots on a switch (done)

- Agent (`internal/report/switch.go`): when the program, or the browser tab (by its title), in front changes and the
  person stays on it for the set wait at the keyboard, one screenshot; one per stay, at most one per program or tab in
  15 minutes, and at most the hourly limit. The first program after the agent starts is not a switch. The random ones
  go on as before; the shot carries `why` (random, switch).
- Box: per group **On a switch** (off by default), the wait (15, 30 or 60 seconds) and the hourly limit (6, 12 or 20),
  sent to the agent with the other screenshot settings. The default notice names switches when a group has them on.
  The viewer, thumbnails and the pins on **The day** say which shots were taken on a switch.

## 3. Jiggler detection and how busy each stretch was (done)

- Counts only, never which keys: key presses (a held key once), clicks, wheel turns and the seconds the mouse moved,
  per stretch of the timeline (`keys`, `clicks`, `scrolls`, `moves`). Windows: raw input on a hidden message-only
  window (`internal/win/input_windows.go`; nothing hooked into other programs). Mac: the system's event counters,
  from the hardware and in all (`CGEventSourceCounterForEventType`; no permission).
- `internal/report/input.go` (Presence): input made by a program (Windows: no device; Mac: posted, not from the
  hardware) does not count as someone there, once a real keyboard or mouse has been seen in the session, and never
  while the session is shown through Remote Desktop (`SM_REMOTESESSION`: there all input can look made, also after
  the person sat at the PC earlier in the same session). Mouse movement alone, with no key, click or scroll, counts for 10 minutes at most
  (a hardware jiggler moves and never types). Input the system saw but the counts did not (a program run as
  administrator in front, a touch screen) counts as the person's. Such time is idle, marked `kept` on the stretch,
  dated back to the last real input (at most 11 minutes, over minutes already sent; the box lets the kept stretch
  win over them). The minute records for the totals are not corrected backwards (at most those minutes).
- Box: the counts and the flag kept with the timeline; **The day** shows the input per stretch, the day's input,
  and **Kept awake** stretches (striped amber, counted as idle) with a warning line.

## 4. Snapshots by what is on screen (done)

- The box decides (it knows what counts as Not work, and the browser's page from the extension): `onscreen.py` looks
  at each minute report's newest stretch and, in its answer, asks the agent for one screenshot (`shoot`: person,
  program, why). The agent passes it to that person's watcher, which takes it only while the same program is still
  in front and the person at the keyboard, within 2 minutes.
- Per group, each off unless turned on, and only where screenshots are on: the first Not work program or site of the
  day (`first-not`); Not work in front for 10, 20 or 30 minutes, and again each time as long (`long-stay`); a window
  title with a word from the Search terms list (`word`; the same title once in 30 minutes, at most 6 an hour). One ask
  per person in 2 minutes. A browser's site: the extension's page whose title the window title starts with, else its
  last page (the extension reports a page in front at least every 5 minutes).
- The default notice names it; the viewer, thumbnails and The day say why each was taken. The usual exclusions apply
  on arrival.

## 5. A written summary of the day (done)

- **Summary** on The day (shown when the Assistant is on): `POST /api/person/summary` (person, day, reason) turns the
  day into plain text (`person.day_text`: totals, input counts, each stretch with program, site, window title, how it
  counts, kept awake; the 900 longest when there are more) and the Assistant writes a few lines from it, with no
  lookups (`assistant.summarize`). Its model and the hiding of names and addresses are the Assistant's settings; the
  person's own name is hidden too. Never the screenshots.
- Written to the Admin log twice: the look (`person-summary`, with the reason) and the Assistant's use (`day summary`,
  with the model and tokens). Polled like the Assistant's questions (`/api/assistant/jobs/{id}`, kept an hour).
