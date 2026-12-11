package report

import (
	"math/rand/v2"
	"time"
)

// Schedule picks one random moment in each period for a screenshot, never on a fixed beat. If the person is not
// at the keyboard at that moment, the first active second after it (in the same period) is taken instead; a period
// with no active time after its moment has no screenshot.
type Schedule struct {
	Every time.Duration
	Rand  func(n int64) int64 // for tests; nil: math/rand
	end   time.Time
	at    time.Time
	taken bool
}

// Due says whether to take a screenshot now.
func (s *Schedule) Due(now time.Time, active bool) bool {
	if s.Every <= 0 {
		s.end = time.Time{}
		return false
	}
	if !now.Before(s.end) {
		start := now.Truncate(s.Every)
		s.end = start.Add(s.Every)
		r := s.Rand
		if r == nil {
			r = rand.Int64N
		}
		s.at = start.Add(time.Duration(r(int64(s.Every))))
		s.taken = false
	}
	if s.taken || now.Before(s.at) || !active {
		return false
	}
	s.taken = true
	return true
}
