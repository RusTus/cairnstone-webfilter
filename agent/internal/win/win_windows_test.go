//go:build windows

package win

import "testing"

// On a CI runner there may be no desktop: these must answer without crashing, whatever they find.
func TestCallsAnswer(t *testing.T) {
	path, title := Foreground()
	t.Logf("foreground %q %q, idle %v, locked %v, sessions %v", path, title, Idle(), Locked(), Sessions())
	for _, id := range Sessions() {
		t.Logf("session %d: %q", id, SessionUser(id))
	}
	if err := Protect(t.TempDir()); err != nil {
		t.Errorf("protect: %v", err)
	}
}
