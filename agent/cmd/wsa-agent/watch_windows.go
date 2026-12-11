//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"os"
	"time"

	"cairnstone/agent/internal/report"
	"cairnstone/agent/internal/win"
)

// watch runs in the user's session (started by the service, as the user): once a second it notes the program and
// window in front, idle and locked time, and once a minute writes the minute's records to its output, one JSON
// line each, which only the service reads. It stops when the service stops reading.
func watch() error {
	tr := report.NewTracker()
	out := bufio.NewWriter(os.Stdout)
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
		if now.After(flushAt) {
			flushAt = now.Truncate(time.Minute).Add(time.Minute)
			for _, r := range tr.Flush(now, false) {
				b, _ := json.Marshal(r)
				out.Write(append(b, '\n'))
			}
			if err := out.Flush(); err != nil {
				return nil // the service has gone
			}
		}
	}
	return nil
}
