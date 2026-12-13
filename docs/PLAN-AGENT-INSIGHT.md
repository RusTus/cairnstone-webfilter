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

## 2. Snapshots on a switch

When the program or tab in front changes and the person stays on the new one for a while (15 to 30 seconds), take
one, at most one per program or site in 15 minutes and at most so many an hour per person. The random ones go on as
now. Per group: on/off, the wait, the hourly limit. The snapshot carries why it was taken (random, switch).

## 3. Jiggler detection and how busy each minute was

- Per minute: how many keys were pressed and how many clicks and mouse movements, as counts only (never which keys).
  Windows: raw input on the watcher's hidden window. Mac: the system's event counters (no extra permission).
- Input made by software (a jiggler program) is told apart from the keyboard and mouse: Windows marks it (no device),
  the Mac counts it apart. A hardware jiggler is told by its pattern: small movements at regular times, no keys, no
  clicks, for a long time. Such time counts as idle, and the person's day shows it with a flag.

## 4. Snapshots by what is on screen

Per group, each on its own: the first time in a day a person opens a Not work program or site; every N minutes while
a Not work one stays in front longer than M minutes; a watched word (the search-term list) in a window title.

## 5. A written summary of the day

The Assistant (its model is the box's setting) writes a few lines from the day's stretches and window titles. Only on
request in Usage for a person, with the same reason in the Admin log; never the screenshots themselves.
