package report

import "time"

// SwitchCooldown: at most one snapshot on a switch per program (or browser tab) in this long.
const SwitchCooldown = 15 * time.Minute

// IsBrowser: a web browser (a change of its window title is a change of tab).
func IsBrowser(app string) bool { return browsers[app] }

// SwitchKey: what counts as moving to something else: another program, or in a browser another tab.
func SwitchKey(s Sample) string {
	if s.Locked || s.App == "" {
		return ""
	}
	if browsers[s.App] {
		return s.App + "\x00" + s.Title
	}
	return s.App
}

// Switcher says when a move to another program or tab is worth a snapshot: once the person has stayed there `after`,
// at most once per program or tab in SwitchCooldown, and at most `cap` an hour. What is in front when it starts is
// not a move. Not safe for use by more than one goroutine.
type Switcher struct {
	key   string
	since time.Time
	done  bool
	init  bool
	last  map[string]time.Time
	taken []time.Time
}

// Due is called once a second with what is in front; active: the person is at the keyboard and the program may be
// taken.
func (w *Switcher) Due(now time.Time, key string, active bool, after time.Duration, cap int) bool {
	if !w.init {
		w.init, w.key, w.done = true, key, true
		return false
	}
	if key != w.key {
		w.key, w.since, w.done = key, now, false
		return false
	}
	if w.done || key == "" || after <= 0 || cap <= 0 || !active || now.Sub(w.since) < after {
		return false
	}
	w.done = true // once per stay
	if w.last == nil {
		w.last = map[string]time.Time{}
	}
	for k, t := range w.last {
		if now.Sub(t) >= SwitchCooldown {
			delete(w.last, k)
		}
	}
	if _, ok := w.last[key]; ok {
		return false
	}
	keep := w.taken[:0]
	for _, t := range w.taken {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	w.taken = keep
	if len(w.taken) >= cap {
		return false
	}
	w.last[key] = now
	w.taken = append(w.taken, now)
	return true
}
