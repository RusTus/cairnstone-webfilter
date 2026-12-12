package report

import (
	"testing"
	"time"
)

func TestMinutes(t *testing.T) {
	tr := NewTracker()
	t0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	xl := Sample{App: "excel.exe", Path: `C:\Program Files\Office\EXCEL.EXE`, Title: "Budget.xlsx"}
	for i := 0; i < 30; i++ {
		tr.Add(t0.Add(time.Duration(i)*time.Second), xl, 1)
	}
	idle := xl
	idle.Idle = 3 * time.Minute
	for i := 30; i < 50; i++ {
		tr.Add(t0.Add(time.Duration(i)*time.Second), idle, 1)
	}
	for i := 50; i < 60; i++ {
		tr.Add(t0.Add(time.Duration(i)*time.Second), Sample{App: "msedge.exe", Title: "News", Locked: true}, 1)
	}
	tr.Add(t0.Add(61*time.Second), Sample{App: "msedge.exe", Title: "Mail"}, 1)
	if got := tr.Flush(t0.Add(59*time.Second), false); len(got) != 0 {
		t.Fatalf("the minute is not over yet: %+v", got)
	}
	got := tr.Flush(t0.Add(70*time.Second), false)
	if len(got) != 2 {
		t.Fatalf("want excel and locked, got %+v", got)
	}
	if r := got[0]; r.App != "excel.exe" || r.Active != 30 || r.Idle != 20 || r.Title != "Budget.xlsx" || r.T != t0.Unix() {
		t.Errorf("excel: %+v", r)
	}
	if r := got[1]; r.App != "" || r.Locked != 10 || r.Title != "" {
		t.Errorf("locked: no app or title kept: %+v", r)
	}
	rest := tr.Flush(t0.Add(70*time.Second), true)
	if len(rest) != 1 || !rest[0].Browser || rest[0].Active != 1 {
		t.Errorf("the current minute when stopping, a browser: %+v", rest)
	}
}

func TestManyTitles(t *testing.T) {
	tr := NewTracker()
	t0 := time.Unix(1_800_000_000-1_800_000_000%60, 0)
	for i := 0; i < 40; i++ {
		tr.Add(t0, Sample{App: "notepad.exe", Title: string(rune('A' + i))}, 1)
	}
	got := tr.Flush(t0.Add(time.Minute), false)
	if len(got) != MaxPerMinute+1 {
		t.Fatalf("want %d lines, got %d", MaxPerMinute+1, len(got))
	}
	sum := 0
	for _, r := range got {
		sum += r.Active
	}
	if sum != 40 {
		t.Errorf("no time lost: %d", sum)
	}
}

func TestAppName(t *testing.T) {
	for in, want := range map[string]string{`C:\Windows\System32\NOTEPAD.EXE`: "notepad.exe", "excel.exe": "excel.exe", "": "",
		"/Applications/Microsoft Excel.app": "microsoft excel.app"} {
		if got := AppName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestMacBundle(t *testing.T) {
	for in, want := range map[string]string{
		"/Applications/Safari.app/Contents/MacOS/Safari":                                                 "/Applications/Safari.app",
		"/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator": "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app",
		"/usr/local/bin/tool": "/usr/local/bin/tool",
	} {
		if got := MacBundle(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if AppName(MacBundle("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")) != "google chrome.app" {
		t.Error("app name")
	}
	if !browsers["google chrome.app"] {
		t.Error("chrome on a Mac is a browser")
	}
}
