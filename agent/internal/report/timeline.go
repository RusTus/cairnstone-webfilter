package report

import "time"

// Segment is one stretch of time with the same program and window in front and the same state, to the second: the
// timeline the box shows for a day (the minute records stay for the totals).
type Segment struct {
	S       int64  `json:"s"` // start and end, Unix seconds
	E       int64  `json:"e"`
	App     string `json:"app,omitempty"`
	Title   string `json:"title,omitempty"`
	State   string `json:"st"`                // "a" at the keyboard, "i" idle, "l" locked
	Browser bool   `json:"browser,omitempty"` // a web browser: the extension knows the page
	Kept    bool   `json:"kept,omitempty"`    // idle, though input kept the PC looking used (a jiggler)
	Keys    int    `json:"keys,omitempty"`    // key presses, clicks and wheel turns in the stretch (counts only)
	Clicks  int    `json:"clicks,omitempty"`
	Scrolls int    `json:"scrolls,omitempty"`
	Moves   int    `json:"moves,omitempty"` // seconds the mouse moved
}

func (g *Segment) count(in Input) {
	g.Keys += in.Keys
	g.Clicks += in.Clicks
	g.Scrolls += in.Scrolls
	if in.Moved {
		g.Moves++
	}
}

// MaxSegments in one flush (one minute); a flood of window changes keeps the first ones.
const MaxSegments = 120

// Timeline cuts the samples into segments. Not safe for use by more than one goroutine.
type Timeline struct {
	cur  *Segment
	done []Segment
}

func (tl *Timeline) close() {
	if c := tl.cur; c != nil && c.E > c.S && len(tl.done) < MaxSegments {
		tl.done = append(tl.done, *c)
	}
	tl.cur = nil
}

// Add notes the sample `s` seen at `t` (once a second).
func (tl *Timeline) Add(t time.Time, s Sample) {
	now := t.Unix()
	st, app, title := "a", s.App, s.Title
	switch {
	case s.Locked:
		st, app, title = "l", "", ""
	case s.Idle >= IdleAfter:
		st = "i"
	}
	if app == "" && st != "l" {
		app = "unknown"
	}
	if len(title) > 300 {
		title = title[:300]
	}
	c := tl.cur
	if c != nil && now-c.E > 5 { // the computer slept: that time is not part of any segment
		tl.close()
		c = nil
	}
	kept := st == "i" && s.Kept
	if c != nil && c.App == app && c.Title == title && c.State == st && c.Kept == kept {
		c.E = now
		c.count(s.In)
		return
	}
	start := now
	if c != nil {
		if st == "i" && c.State == "a" { // idle began when the input stopped, not when it was noticed
			b := now - int64(s.Idle/time.Second)
			switch {
			case kept && b < c.S:
				// kept looking used: back to the last real input, over minutes already sent (the box lets this
				// stretch win over them); at most MaxKeptBack
				start = max(b, now-int64(MaxKeptBack/time.Second))
			case b > c.S:
				start = b
			default:
				start = c.S
			}
		}
		c.E = max(start, c.S)
		tl.close()
	}
	tl.cur = &Segment{S: start, E: now, App: app, Title: title, State: st, Browser: browsers[app], Kept: kept}
	tl.cur.count(s.In)
}

// MaxKeptBack: how far back a kept-looking-used idle stretch may reach over what was already sent.
const MaxKeptBack = MoveOnlyMax + time.Minute

// Flush returns the segments finished so far and the current one up to `now` (which goes on from there).
func (tl *Timeline) Flush(now time.Time) []Segment {
	if c := tl.cur; c != nil {
		next := *c
		c.E = now.Unix()
		tl.close()
		next.S, next.E = now.Unix(), now.Unix()
		tl.cur = &next
	}
	out := tl.done
	tl.done = nil
	return out
}
