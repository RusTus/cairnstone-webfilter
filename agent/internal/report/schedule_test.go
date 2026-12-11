package report

import (
	"testing"
	"time"
)

func TestSchedule(t *testing.T) {
	s := &Schedule{Every: 10 * time.Minute, Rand: func(n int64) int64 { return int64(3 * time.Minute) }}
	t0 := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	var got []time.Duration
	for sec := 0; sec < 1800; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		active := !(sec >= 780 && sec < 900) // away from 9:13 to 9:15 in the second period
		if sec >= 1200 {
			active = sec < 1300 // the third period: only active before its moment
		}
		if s.Due(now, active) {
			got = append(got, now.Sub(t0))
		}
	}
	want := []time.Duration{3 * time.Minute, 15 * time.Minute}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
	off := &Schedule{}
	if off.Due(t0, true) {
		t.Error("off takes none")
	}
}
