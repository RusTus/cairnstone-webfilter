package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"os"
	"sync"
	"time"

	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/report"
)

const (
	shotWidth = 1600    // pixels: every screen side by side, scaled down to this
	shotMax   = 350_000 // bytes: try a lower quality above this
)

// screen is what the watcher asks the system, once a second (Windows: internal/win; Mac: internal/mac).
type screen interface {
	Locked() bool                          // the screen is locked, or this session is not the one on the screen
	Foreground() (path, title string)      // the program in front (its path) and its window title
	Idle() time.Duration                   // since the last keyboard or mouse input
	Notice(title, text string)             // the screenshot notice, once per sign-in
	Capture(maxW int) (image.Image, error) // a screenshot of every screen, scaled down to maxW
}

var errNoShots = errors.New("screenshots are not taken on this system yet")

// permitter: a system where titles and screenshots need the person's permission (the Mac's Screen Recording).
type permitter interface {
	ScreenOK() bool // the permission is on
	AskScreen()     // show the system's request (the system shows it once)
}

// counter: a system that counts keyboard and mouse input (counts only), telling apart what programs made.
type counter interface {
	Input() (report.Input, bool) // since the last call; false: the counts are not to be had
}

// watchSettings is what the service passes to the watcher (one JSON line each time it changes): the screenshot
// settings, and whether the box keeps window titles (on a Mac both need the person's permission).
type watchSettings struct {
	config.Shots
	Titles bool `json:"titles,omitempty"`
}

// shootLine: the box asks for one screenshot now, while `App` is in front (passed on by the service).
type shootLine struct {
	Shoot *shootMsg `json:"shoot"`
}

type shootMsg struct {
	App string `json:"app"`
	Why string `json:"why"`
}

// screenLine: the Screen Recording permission's state ("on", "off"), sent when it changes.
type screenLine struct {
	Screen string `json:"screen"`
}

// shotLine is a screenshot as the watcher hands it on (one JSON line).
type shotLine struct {
	Shot *shotMsg `json:"shot"`
}

// segLine: one stretch of the timeline (report.Segment), sent with the minute's records.
type segLine struct {
	Seg *report.Segment `json:"seg"`
}

// errLine: something the person's watcher could not do, for the service's log.
type errLine struct {
	Error string `json:"error"`
}

type shotMsg struct {
	T     int64  `json:"t"`
	App   string `json:"app"`
	Title string `json:"title,omitempty"`
	Why   string `json:"why,omitempty"` // "random", "switch"
	JPEG  []byte `json:"jpeg"`
}

func encode(img image.Image) ([]byte, error) {
	var b bytes.Buffer
	for _, q := range []int{60, 40} {
		b.Reset()
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: q}); err != nil {
			return nil, err
		}
		if b.Len() <= shotMax {
			break
		}
	}
	return b.Bytes(), nil
}

// sample: what is in front this second.
func sample(sc screen) report.Sample {
	s := report.Sample{Locked: sc.Locked()}
	if !s.Locked {
		s.Path, s.Title = sc.Foreground()
		s.App = report.AppName(s.Path)
		s.Idle = sc.Idle()
	}
	return s
}

// watchLoop runs in the person's session: once a second it notes the program and window in front, idle and locked
// time, and once a minute writes the minute's records to out, one JSON line each, which only the service (or the
// Mac daemon) reads. When the box has turned screenshots on for this PC's group (the settings come on in, one JSON
// line each time they change), it takes one at a random moment in each period while the person is at the keyboard,
// never with an excluded program in front. It returns when out can no longer be written.
func watchLoop(in io.Reader, w io.Writer, sc screen) error {
	tr := report.NewTracker()
	var tl report.Timeline
	out := bufio.NewWriter(w)
	var mu sync.Mutex
	var set watchSettings
	got := false
	var boxAsk shootMsg // a screenshot the box asked for, and when
	var boxAt time.Time
	go func() {
		rd := bufio.NewScanner(in)
		for rd.Scan() {
			var sh shootLine
			if json.Unmarshal(rd.Bytes(), &sh) == nil && sh.Shoot != nil {
				mu.Lock()
				boxAsk, boxAt = *sh.Shoot, time.Now()
				mu.Unlock()
				continue
			}
			var s watchSettings
			if json.Unmarshal(rd.Bytes(), &s) == nil {
				mu.Lock()
				set, got = s, true
				mu.Unlock()
			}
		}
	}()
	perm, _ := sc.(permitter)
	cn, _ := sc.(counter)
	var pres report.Presence
	permSaid, permAt := "", time.Time{}
	sched := &report.Schedule{}
	var sw report.Switcher
	noticed, asked := false, false
	var lastErr time.Time
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	last := time.Now()
	flushAt := last.Truncate(time.Minute).Add(time.Minute)
	for now := range tick.C {
		secs := int(now.Sub(last).Round(time.Second) / time.Second)
		if secs > 5 { // the computer slept: that time is not counted
			secs = 1
		}
		last = now
		s := sample(sc)
		if cn != nil {
			in, have := cn.Input()
			if !s.Locked {
				s.In = in
				s.Idle, s.Kept = pres.Idle(now, s.Idle, in, have)
			}
		}
		tr.Add(now, s, secs)
		tl.Add(now, s)
		mu.Lock()
		cur, titles, have := set.Shots, set.Titles, got
		want, wantAt := boxAsk, boxAt
		mu.Unlock()
		if perm != nil && now.Sub(permAt) >= time.Minute { // the permission: at the start, then each minute
			permAt = now
			st := "off"
			if perm.ScreenOK() {
				st = "on"
			}
			if st != permSaid {
				permSaid = st
				b, _ := json.Marshal(screenLine{Screen: st})
				out.Write(append(b, '\n'))
			}
		}
		// the notice first (when screenshots are on), then, where the system needs it, its permission request
		ask := perm != nil && have && !asked && permSaid == "off" && (cur.Every > 0 || titles)
		if (cur.Every > 0 && cur.Notice != "" && !noticed) || ask {
			show := cur.Every > 0 && cur.Notice != "" && !noticed
			noticed, asked = noticed || show, asked || ask
			go func(text string) {
				if show {
					sc.Notice("Cairnstone Agent", text)
				}
				if ask {
					perm.AskScreen()
				}
			}(cur.Notice)
		}
		sched.Every = time.Duration(cur.Every) * time.Second
		active := !s.Locked && s.Idle < report.IdleAfter && s.App != "" && !cur.Excluded(s.App)
		why := ""
		if sched.Due(now, active) {
			why = "random"
		}
		// on a switch (where the box has it on): the person moved to another program or tab and stayed there
		if sw.Due(now, report.SwitchKey(s), active && cur.Every > 0, time.Duration(cur.Switch)*time.Second, cur.SwitchCap) && why == "" {
			why = "switch"
		}
		// what the box asked for (what is on screen): taken while that program is still in front, within 2 minutes
		if want.Why != "" && why == "" && active && cur.Every > 0 && (want.App == "" || want.App == s.App) && now.Sub(wantAt) < 2*time.Minute {
			why = want.Why
		}
		if want.Why != "" && (why == want.Why || now.Sub(wantAt) >= 2*time.Minute) {
			mu.Lock()
			if boxAt.Equal(wantAt) {
				boxAsk = shootMsg{}
			}
			mu.Unlock()
		}
		if why != "" {
			img, err := sc.Capture(shotWidth)
			var jpg []byte
			if err == nil {
				jpg, err = encode(img)
			}
			if err == nil {
				b, _ := json.Marshal(shotLine{Shot: &shotMsg{T: now.Unix(), App: s.App, Title: s.Title, Why: why, JPEG: jpg}})
				out.Write(append(b, '\n'))
			} else if now.Sub(lastErr) > time.Hour { // into the service's log (at most once an hour)
				lastErr = now
				b, _ := json.Marshal(errLine{Error: "screenshot: " + err.Error()})
				out.Write(append(b, '\n'))
			}
		}
		if now.After(flushAt) {
			flushAt = now.Truncate(time.Minute).Add(time.Minute)
			for _, r := range tr.Flush(now, false) {
				b, _ := json.Marshal(r)
				out.Write(append(b, '\n'))
			}
			for _, g := range tl.Flush(now) {
				b, _ := json.Marshal(segLine{Seg: &g})
				out.Write(append(b, '\n'))
			}
		}
		if out.Buffered() > 0 {
			if err := out.Flush(); err != nil {
				return nil // the service has gone
			}
		}
	}
	return nil
}

// nowCmd prints what the watcher sees this moment (a check for the pilot: wsa-agent now, as the signed-in person).
func nowCmd() error {
	sc := newScreen()
	if sc == nil {
		return errors.New("the agent runs on Windows and macOS only")
	}
	s := sample(sc)
	m := map[string]any{"locked": s.Locked, "app": s.App, "path": s.Path, "title": s.Title,
		"idle_seconds": int(s.Idle / time.Second)}
	if p, ok := sc.(permitter); ok {
		m["screen_recording"] = map[bool]string{true: "on", false: "off"}[p.ScreenOK()]
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	fmt.Println(string(b))
	return nil
}

// shotTest takes one screenshot into a file (for testing: wsa-agent shot test.jpg).
func shotTest(args []string) error {
	path := "wsa-agent-test.jpg"
	if len(args) > 0 {
		path = args[0]
	}
	sc := newScreen()
	if sc == nil {
		return errNoShots
	}
	img, err := sc.Capture(shotWidth)
	if err != nil {
		return err
	}
	jpg, err := encode(img)
	if err != nil {
		return err
	}
	return os.WriteFile(path, jpg, 0o600)
}
