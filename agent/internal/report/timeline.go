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
	if c != nil && c.App == app && c.Title == title && c.State == st {
		c.E = now
		return
	}
	start := now
	if c != nil {
		if st == "i" && c.State == "a" { // idle began when the input stopped, not when it was noticed
			if b := now - int64(s.Idle/time.Second); b > c.S {
				start = b
			} else {
				start = c.S
			}
		}
		c.E = start
		tl.close()
	}
	tl.cur = &Segment{S: start, E: now, App: app, Title: title, State: st, Browser: browsers[app]}
}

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
