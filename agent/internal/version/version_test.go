package version

import "testing"

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.1.124", "0.1.123", true},
		{"0.1.123", "0.1.124", false},
		{"0.1.123", "0.1.123", false},
		{"0.2", "0.1.999", true},
		{"0.1.10", "0.1.9", true},
		{"1.0.0", "0.9", true},
		{"0.1.5", "dev", false},
		{"dev", "0.1.5", false},
		{"ci", "ci", false},
		{"0.1.x", "0.1.1", false},
		{"", "0.1", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
