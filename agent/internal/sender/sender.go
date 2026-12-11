// Package sender empties the queue to the box: enrols first if the PC has no key yet (or the box forgot it), then
// sends the waiting batches oldest first, and keeps the settings the box answers with. Portable, so it is tested on
// Linux; the Windows service calls it once a minute.
package sender

import (
	"errors"
	"time"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/queue"
)

type Sender struct {
	Q        queue.Queue
	C        *client.Client
	Cfg      *config.Config
	Save     func(config.Config) error
	Computer string
	Version  string
}

// Result of one round.
type Result struct {
	Sent, Left int
	Err        error
}

func (s *Sender) enrol() error {
	if s.Cfg.Token == "" {
		return errors.New("no enrolment token: run the installer again with --token")
	}
	a, err := s.C.Enrol(s.Cfg.Token, s.Computer, s.Version)
	if err != nil {
		return err
	}
	s.Cfg.ID, s.Cfg.Key, s.Cfg.Titles = a.ID, a.Key, a.Titles
	return s.Save(*s.Cfg)
}

// Round sends what is waiting (at most max batches).
func (s *Sender) Round(now time.Time, max int) Result {
	s.Q.Prune(now)
	var r Result
	if s.Cfg.Key == "" {
		if r.Err = s.enrol(); r.Err != nil {
			r.Left = len(s.Q.List())
			return r
		}
	}
	names := s.Q.List()
	for i, name := range names {
		if i >= max {
			break
		}
		b, err := s.Q.Read(name)
		if err != nil {
			_ = s.Q.Remove(name)
			continue
		}
		st, err := s.C.Send(s.Cfg.ID, s.Cfg.Key, b)
		if errors.Is(err, client.ErrUnknownKey) {
			s.Cfg.ID, s.Cfg.Key = "", ""
			if err = s.enrol(); err == nil {
				st, err = s.C.Send(s.Cfg.ID, s.Cfg.Key, b)
			}
		}
		if errors.Is(err, client.ErrTurnedOff) {
			_ = s.Q.Remove(name) // the box keeps nothing from this PC: do not pile it up
			r.Err = err
			continue
		}
		if err != nil {
			r.Err = err
			break
		}
		_ = s.Q.Remove(name)
		r.Sent++
		if st.Titles != s.Cfg.Titles {
			s.Cfg.Titles = st.Titles
			_ = s.Save(*s.Cfg)
		}
	}
	r.Left = len(s.Q.List())
	return r
}
