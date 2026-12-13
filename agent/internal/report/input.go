package report

import "time"

// Input is how much keyboard and mouse input there was in one second, as counts only: never which keys.
type Input struct {
	Keys    int  // key presses from a keyboard (a held key counts once)
	Clicks  int  // mouse button presses
	Scrolls int  // wheel turns
	Moved   bool // the mouse moved
	Made    int  // input a program made (Windows: no device; Mac: posted, not from the hardware), any kind
	Remote  bool // the session is shown on another computer (Remote Desktop): its input can all look made
}

// Any: there was some input this second, from a device or made by a program.
func (in Input) Any() bool { return in.Keys+in.Clicks+in.Scrolls+in.Made > 0 || in.Moved }

// MoveOnlyMax: mouse movement alone, with no key, click or scroll, keeps a person at the keyboard this long at most
// (a hardware mouse jiggler moves the mouse and never types).
const MoveOnlyMax = 10 * time.Minute

// Presence decides how long nobody has really been at the keyboard. The system's own idle time is reset by any
// input, also a jiggler's: here input made by a program does not count (once the person has been seen using a real
// keyboard or mouse in this session, and never while the session is shown on another computer: through Remote
// Desktop the person's own input can look made), and movement alone counts for MoveOnlyMax at most. Not safe for use by more than one goroutine.
type Presence struct {
	lastAny, lastAct time.Time // real input of any kind; a real key, click or scroll
	seen             time.Time // any counted input, made ones too
	real             bool      // a real keyboard or mouse has been seen
	kept             bool      // this idle stretch has been kept looking used
}

// Idle returns the idle time to use at `now`, given the system's own idle time and this second's input (have:
// the system gives the counts), and whether something kept the PC looking used while nobody was (kept).
func (p *Presence) Idle(now time.Time, sys time.Duration, in Input, have bool) (idle time.Duration, kept bool) {
	if !have {
		return sys, false
	}
	if p.lastAny.IsZero() {
		p.lastAny, p.lastAct, p.seen = now.Add(-sys), now.Add(-sys), now.Add(-sys)
	}
	unseen := !in.Any() && sys+2*time.Second < now.Sub(p.seen)
	if in.Any() {
		p.seen = now
	}
	act := in.Keys+in.Clicks+in.Scrolls > 0
	if act || in.Moved {
		p.real = true
	}
	switch {
	case act:
		p.lastAny, p.lastAct = now, now
	case in.Made > 0 && (!p.real || in.Remote): // no real device seen yet, or a remote desktop: made input is the person's
		p.lastAny, p.lastAct = now, now
	case in.Moved:
		p.lastAny = now
	case unseen:
		// the system saw input the counts did not (a window of a program run as administrator, a touch screen):
		// the person's
		p.lastAny, p.lastAct, p.seen = now, now, now.Add(-sys)
	}
	idle = sys
	if d := now.Sub(p.lastAny); d > idle {
		idle = d
	}
	if d := now.Sub(p.lastAct); d >= MoveOnlyMax && d > idle {
		idle = d
	}
	// kept: the system would have said someone was there; it stays so to the end of this idle stretch
	p.kept = idle >= IdleAfter && (p.kept || sys < IdleAfter)
	return idle, p.kept
}
