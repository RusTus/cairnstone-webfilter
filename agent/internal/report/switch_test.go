package report

import (
	"testing"
	"time"
)

func TestSwitcher(t *testing.T) {
	var w Switcher
	t0 := time.Unix(1_800_000_000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	run := func(from, to int, key string, active bool) (got []int) {
		for i := from; i < to; i++ {
			if w.Due(at(i), key, active, 30*time.Second, 3) {
				got = append(got, i)
			}
		}
		return
	}
	if g := run(0, 100, "excel.exe", true); len(g) != 0 {
		t.Fatalf("what was in front at the start is not a move: %v", g)
	}
	if g := run(100, 120, "erp.exe", true); len(g) != 0 {
		t.Fatalf("too short a stay: %v", g)
	}
	if g := run(120, 300, "outlook.exe", true); len(g) != 1 || g[0] != 150 {
		t.Fatalf("one after 30 s: %v", g)
	}
	if g := run(300, 400, "erp.exe", false); len(g) != 0 {
		t.Fatalf("nobody at the keyboard: %v", g)
	}
	if g := run(400, 420, "erp.exe", true); len(g) != 1 || g[0] != 400 {
		t.Fatalf("back at the keyboard, stayed long enough: %v", g)
	}
	if g := run(420, 500, "outlook.exe", true); len(g) != 0 {
		t.Fatalf("outlook again within 15 minutes: %v", g)
	}
	if g := run(500, 600, "chrome.exe\x00News", true); len(g) != 1 {
		t.Fatalf("a tab: %v", g)
	}
	if g := run(600, 700, "chrome.exe\x00Mail", true); len(g) != 0 {
		t.Fatalf("over 3 an hour: %v", g)
	}
	if g := run(4000, 4100, "teams.exe", true); len(g) != 1 {
		t.Fatalf("an hour later: %v", g)
	}
	if k := SwitchKey(Sample{App: "chrome.exe", Title: "A"}); k != "chrome.exe\x00A" {
		t.Fatal(k)
	}
	if k := SwitchKey(Sample{App: "excel.exe", Title: "A"}); k != "excel.exe" {
		t.Fatal(k)
	}
}
