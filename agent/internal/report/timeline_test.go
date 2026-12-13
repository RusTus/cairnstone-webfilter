package report

import (
	"testing"
	"time"
)

func TestTimeline(t *testing.T) {
	var tl Timeline
	t0 := time.Unix(1_800_000_000, 0)
	at := func(i int) time.Time { return t0.Add(time.Duration(i) * time.Second) }
	excel := Sample{App: "excel.exe", Title: "Budget.xlsx"}
	edge := Sample{App: "msedge.exe", Title: "News"}
	for i := 0; i < 30; i++ {
		tl.Add(at(i), excel)
	}
	for i := 30; i < 40; i++ {
		tl.Add(at(i), edge)
	}
	// nobody at the keyboard from second 40: noticed at 40+120, counted from 40
	for i := 40; i < 170; i++ {
		s := edge
		s.Idle = time.Duration(i-40) * time.Second
		tl.Add(at(i), s)
	}
	tl.Add(at(170), Sample{Locked: true})
	tl.Add(at(171), Sample{Locked: true})
	got := tl.Flush(at(172))
	want := []Segment{
		{S: t0.Unix(), E: t0.Unix() + 30, App: "excel.exe", Title: "Budget.xlsx", State: "a"},
		{S: t0.Unix() + 30, E: t0.Unix() + 40, App: "msedge.exe", Title: "News", State: "a", Browser: true},
		{S: t0.Unix() + 40, E: t0.Unix() + 170, App: "msedge.exe", Title: "News", State: "i", Browser: true},
		{S: t0.Unix() + 170, E: t0.Unix() + 172, State: "l"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d segments: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("segment %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// the locked stretch goes on after the flush
	tl.Add(at(175), Sample{Locked: true})
	if g := tl.Flush(at(176)); len(g) != 1 || g[0].S != t0.Unix()+172 || g[0].E != t0.Unix()+176 {
		t.Errorf("after the flush: %+v", g)
	}
	// a sleep (no samples for minutes) is not part of a segment
	tl.Add(at(600), Sample{Locked: true})
	if g := tl.Flush(at(601)); len(g) != 1 || g[0].S != t0.Unix()+600 {
		t.Errorf("after a sleep: %+v", g)
	}
}

func TestTimelineCap(t *testing.T) {
	var tl Timeline
	t0 := time.Unix(1_800_000_000, 0)
	for i := 0; i < 400; i++ {
		tl.Add(t0.Add(time.Duration(i)*time.Second), Sample{App: "a.exe", Title: string(rune('a' + i%2))})
	}
	if g := tl.Flush(t0.Add(400 * time.Second)); len(g) != MaxSegments {
		t.Errorf("got %d, want %d", len(g), MaxSegments)
	}
}

func TestTimelineKept(t *testing.T) {
	var tl Timeline
	t0 := time.Unix(1_800_000_000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	var got []Segment
	for i := 0; i < 900; i++ {
		s := Sample{App: "excel.exe", In: Input{Moved: i%20 == 0}}
		if i < 5 {
			s.In.Keys = 2
		}
		if i >= 605 { // no key, click or scroll for MoveOnlyMax: idle since the last key, kept looking used
			s.Idle, s.Kept = time.Duration(i-4)*time.Second, true
		}
		tl.Add(at(i), s)
		if i%60 == 59 {
			got = append(got, tl.Flush(at(i))...)
		}
	}
	got = append(got, tl.Flush(at(900))...)
	var last Segment
	for _, g := range got {
		if g.Kept {
			last = g
			break
		}
	}
	if !last.Kept || last.State != "i" || last.S != t0.Unix()+4 {
		t.Fatalf("kept stretch: %+v", last)
	}
	if got[0].Keys != 10 || got[0].Moves != 3 {
		t.Fatalf("counts: %+v", got[0])
	}
}
