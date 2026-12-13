// Package report adds up what the watcher sees each second into one record per app (and window title) per minute.
package report

import (
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// IdleAfter: no keyboard or mouse for this long counts as idle (away from the desk, or reading a long page).
const IdleAfter = 2 * time.Minute

// MaxPerMinute: different app and title pairs kept per minute (the rest go into one "other" line).
const MaxPerMinute = 20

// Sample is what the watcher sees in one moment.
type Sample struct {
	App    string        // program file name, lower case: "excel.exe" (a Mac app: "microsoft excel.app")
	Path   string        // its full path
	Title  string        // the window title ("" when titles are off)
	Idle   time.Duration // time since the last keyboard or mouse input
	Locked bool          // the screen is locked (or the session is not on the screen)
	In     Input         // this second's keyboard and mouse input (counts only)
	Kept   bool          // idle, though input kept the PC looking used (a jiggler; see Presence)
}

// Record is one minute of one app, as sent to the box.
type Record struct {
	T       int64  `json:"t"` // the minute's start, Unix seconds
	App     string `json:"app"`
	Path    string `json:"path,omitempty"`
	Title   string `json:"title,omitempty"`
	Active  int    `json:"active"`            // seconds in front with the person at the keyboard
	Idle    int    `json:"idle"`              // seconds in front, nobody at the keyboard
	Locked  int    `json:"locked"`            // seconds locked
	Browser bool   `json:"browser,omitempty"` // a web browser: the extension knows the page
}

var browsers = map[string]bool{"chrome.exe": true, "msedge.exe": true, "firefox.exe": true, "brave.exe": true,
	"opera.exe": true, "vivaldi.exe": true, "iexplore.exe": true,
	"safari.app": true, "google chrome.app": true, "firefox.app": true, "microsoft edge.app": true,
	"brave browser.app": true, "opera.app": true, "vivaldi.app": true, "arc.app": true}

// MacBundle: the .app bundle a Mac program belongs to ("/Applications/Safari.app" for
// "/Applications/Safari.app/Contents/MacOS/Safari"; the innermost one for an app inside another), or the program's
// own path when it is not in one.
func MacBundle(exe string) string {
	if i := strings.LastIndex(exe, ".app/Contents/MacOS/"); i > 0 {
		return exe[:i+len(".app")]
	}
	return exe
}

// AppName is the lower-case file name of a program path: "excel.exe" on Windows, "microsoft excel.app" on a Mac.
func AppName(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		path = path[i+1:]
	}
	if path == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(path))
}

type key struct {
	minute int64
	app    string
	title  string
}

// Tracker adds samples up. Not safe for use by more than one goroutine.
type Tracker struct {
	recs  map[key]*Record
	order []key
}

func NewTracker() *Tracker { return &Tracker{recs: map[key]*Record{}} }

// Add counts `secs` seconds of sample `s` at time `t`.
func (tr *Tracker) Add(t time.Time, s Sample, secs int) {
	if secs <= 0 {
		return
	}
	m := t.Unix() - t.Unix()%60
	app, title, path := s.App, s.Title, s.Path
	if s.Locked {
		app, title, path = "", "", ""
	}
	if app == "" && !s.Locked {
		app = "unknown"
	}
	if len(title) > 300 {
		title = title[:300]
	}
	k := key{m, app, title}
	r := tr.recs[k]
	if r == nil {
		if tr.perMinute(m) >= MaxPerMinute {
			k = key{m, app, ""}
			title = ""
			r = tr.recs[k]
		}
		if r == nil {
			r = &Record{T: m, App: app, Path: path, Title: title, Browser: browsers[app]}
			tr.recs[k] = r
			tr.order = append(tr.order, k)
		}
	}
	switch {
	case s.Locked:
		r.Locked += secs
	case s.Idle >= IdleAfter:
		r.Idle += secs
	default:
		r.Active += secs
	}
}

func (tr *Tracker) perMinute(m int64) int {
	n := 0
	for k := range tr.recs {
		if k.minute == m {
			n++
		}
	}
	return n
}

// Flush returns the records of the minutes that have ended by `now`, oldest first, and forgets them.
// With all, the current minute too (stopping).
func (tr *Tracker) Flush(now time.Time, all bool) []Record {
	cur := now.Unix() - now.Unix()%60
	var out []Record
	keep := tr.order[:0]
	for _, k := range tr.order {
		if k.minute < cur || all {
			out = append(out, *tr.recs[k])
			delete(tr.recs, k)
		} else {
			keep = append(keep, k)
		}
	}
	tr.order = keep
	sort.SliceStable(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}
