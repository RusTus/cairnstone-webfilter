package report

import (
	"testing"
	"time"
)

func TestPresence(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	var p Presence
	// without counts: the system's idle time as it is
	if d, k := p.Idle(at(0), 5*time.Second, Input{}, false); d != 5*time.Second || k {
		t.Fatalf("no counts: %v %v", d, k)
	}
	// typing, then a program moving the mouse every 30 s (a software jiggler): idle from the last key
	var d time.Duration
	var k bool
	for i := 0; i < 600; i++ {
		in, sys := Input{}, time.Duration(i%30)*time.Second
		if i < 10 {
			in.Keys, sys = 1, 0
		} else if i%30 == 0 {
			in.Made, sys = 1, 0
		}
		d, k = p.Idle(at(i), sys, in, true)
		if i == 100 && (d != 91*time.Second || k) {
			t.Fatalf("not yet idle at 100: %v %v", d, k)
		}
	}
	if d != 590*time.Second || !k {
		t.Fatalf("software jiggler: idle %v kept %v", d, k)
	}
	// a real click ends it
	if d, k = p.Idle(at(600), 0, Input{Clicks: 1}, true); d != 0 || k {
		t.Fatalf("a click: %v %v", d, k)
	}
	// a hardware jiggler: real movement, no key, click or scroll; at the keyboard for MoveOnlyMax, then idle
	for i := 601; i < 1400; i++ {
		in, sys := Input{}, time.Duration((i-600)%20)*time.Second
		if i%20 == 0 {
			in.Moved, sys = true, 0
		}
		d, k = p.Idle(at(i), sys, in, true)
		if i == 1100 && (d >= IdleAfter || k) {
			t.Fatalf("movement counts for a while: %v %v", d, k)
		}
	}
	if d != 799*time.Second || !k {
		t.Fatalf("hardware jiggler: idle %v kept %v", d, k)
	}
	// a remote desktop: all input looks made, and no real device has been seen: it is the person's
	var r Presence
	for i := 0; i < 300; i++ {
		in, sys := Input{}, time.Duration(i%10)*time.Second
		if i%10 == 0 {
			in.Made, sys = 3, 0
		}
		d, k = r.Idle(at(i), sys, in, true)
	}
	if d != 9*time.Second || k {
		t.Fatalf("remote desktop: %v %v", d, k)
	}
	// at the PC first (a real keyboard), then from home over Remote Desktop to the same session: the person's input
	// now looks made, and is still theirs (the false "Kept awake" seen in a pilot)
	var h Presence
	h.Idle(at(0), 0, Input{Keys: 1}, true)
	for i := 1; i < 1200; i++ {
		in, sys := Input{Remote: true}, time.Duration(i%10)*time.Second
		if i%10 == 0 {
			in.Made, sys = 2, 0
		}
		d, k = h.Idle(at(i), sys, in, true)
	}
	if d != 9*time.Second || k {
		t.Fatalf("remote desktop after a real keyboard: %v %v", d, k)
	}
	// ...but at the PC itself a program's input still does not count
	for i := 1200; i < 1800; i++ {
		in, sys := Input{}, time.Duration(i%30)*time.Second
		if i%30 == 0 {
			in.Made, sys = 1, 0
		}
		d, k = h.Idle(at(i), sys, in, true)
	}
	if d < IdleAfter || !k {
		t.Fatalf("software jiggler at the PC after remote: %v %v", d, k)
	}
	// input the counts did not see, but the system did: the person's
	var u Presence
	u.Idle(at(0), 0, Input{Keys: 1}, true)
	for i := 1; i < 300; i++ {
		d, k = u.Idle(at(i), 0, Input{}, true)
	}
	if d > 5*time.Second || k {
		t.Fatalf("unseen input: %v %v", d, k)
	}
	// plain idle (nobody, nothing): not kept
	var n Presence
	for i := 0; i < 300; i++ {
		d, k = n.Idle(at(i), time.Duration(i+5)*time.Second, Input{}, true)
	}
	if d < IdleAfter || k {
		t.Fatalf("plain idle: %v %v", d, k)
	}
}
