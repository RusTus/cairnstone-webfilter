// Package version compares agent versions ("0.1.123"): only plain dotted numbers count; anything else ("dev", "ci")
// is never older or newer than another, so it is never updated by itself.
package version

import (
	"strconv"
	"strings"
)

func parse(v string) ([]int, bool) {
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// Newer: a is a later version than b (both plain dotted numbers).
func Newer(a, b string) bool {
	x, ok1 := parse(a)
	y, ok2 := parse(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return p > q
		}
	}
	return false
}
