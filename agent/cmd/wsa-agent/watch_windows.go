//go:build windows

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"image"
	"image/jpeg"
	"os"
	"sync"
	"time"

	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/report"
	"cairnstone/agent/internal/win"
)

const (
	shotWidth = 1600    // pixels: every screen side by side, scaled down to this
	shotMax   = 350_000 // bytes: try a lower quality above this
)

// shotLine is a screenshot as the watcher hands it to the service (one JSON line).
type shotLine struct {
	Shot *shotMsg `json:"shot"`
}

type shotMsg struct {
	T     int64  `json:"t"`
	App   string `json:"app"`
	Title string `json:"title,omitempty"`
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

// watch runs in the user's session (started by the service, as the user): once a second it notes the program and
// window in front, idle and locked time, and once a minute writes the minute's records to its output, one JSON
// line each, which only the service reads. When the box has turned screenshots on for this PC's group (the service
// passes the settings on its input), it takes one at a random moment in each period while the person is at the
// keyboard, never with an excluded program in front. It stops when the service stops reading.
func watch() error {
	win.DPIAware()
	tr := report.NewTracker()
	out := bufio.NewWriter(os.Stdout)
	var mu sync.Mutex
	var shots config.Shots
	go func() { // settings from the service, one JSON line each time they change
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			var s config.Shots
			if json.Unmarshal(sc.Bytes(), &s) == nil {
				mu.Lock()
				shots = s
				mu.Unlock()
			}
		}
	}()
	sched := &report.Schedule{}
	noticed := false
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	last := time.Now()
	flushAt := last.Truncate(time.Minute).Add(time.Minute)
	for now := range tick.C {
		secs := int(now.Sub(last).Round(time.Second) / time.Second)
		if secs > 5 { // the PC slept: that time is not counted
			secs = 1
		}
		last = now
		s := report.Sample{Locked: win.Locked()}
		if !s.Locked {
			s.Path, s.Title = win.Foreground()
			s.App = report.AppName(s.Path)
			s.Idle = win.Idle()
		}
		tr.Add(now, s, secs)
		mu.Lock()
		cur := shots
		mu.Unlock()
		if cur.Every > 0 && cur.Notice != "" && !noticed {
			noticed = true
			go win.Notice("Cairnstone Agent", cur.Notice)
		}
		sched.Every = time.Duration(cur.Every) * time.Second
		active := !s.Locked && s.Idle < report.IdleAfter && s.App != "" && !cur.Excluded(s.App)
		if sched.Due(now, active) {
			if img, err := win.Capture(shotWidth); err == nil {
				if jpg, err := encode(img); err == nil {
					b, _ := json.Marshal(shotLine{Shot: &shotMsg{T: now.Unix(), App: s.App, Title: s.Title, JPEG: jpg}})
					out.Write(append(b, '\n'))
				}
			}
		}
		if now.After(flushAt) {
			flushAt = now.Truncate(time.Minute).Add(time.Minute)
			for _, r := range tr.Flush(now, false) {
				b, _ := json.Marshal(r)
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

// shotTest takes one screenshot into a file (for testing on a PC: wsa-agent shot test.jpg).
func shotTest(args []string) error {
	path := "wsa-agent-test.jpg"
	if len(args) > 0 {
		path = args[0]
	}
	win.DPIAware()
	img, err := win.Capture(shotWidth)
	if err != nil {
		return err
	}
	jpg, err := encode(img)
	if err != nil {
		return err
	}
	return os.WriteFile(path, jpg, 0o600)
}
