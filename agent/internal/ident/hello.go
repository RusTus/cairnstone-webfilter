package ident

import (
	"crypto/x509"
	"time"
)

// Every: how often the agent says hello when nothing has changed. The box stops taking its word for an address
// when it has not heard from it for about two of these (the agent stopped, or the PC left).
const Every = 5 * time.Minute

// Recheck: how often the CA check is done again while the box's CA stays the same.
const Recheck = 24 * time.Hour

// Body is one hello.
type Body struct {
	Identity
	Version string   `json:"version"`
	Arch    string   `json:"arch,omitempty"`
	CA      *CACheck `json:"ca,omitempty"`
}

// Answer: the box's inspection CA and the certificates above it (PEM, its CA first; "" when it has none).
type Answer struct {
	CA string `json:"ca"`
}

// Hello says who this PC is: at start, at once when a card, an address or the people signed in change, and every
// few minutes; and checks the box's CA when it first hears of it, when it changes, and once a day.
type Hello struct {
	Send  func(Body) (Answer, error)
	Trust func(chain []*x509.Certificate, now time.Time) CACheck // this system's check

	last   Identity
	sent   time.Time
	failed time.Time
	ca     *CACheck
	caText string
	dirty  bool // a new CA check to tell the box
}

// Tick is called every few seconds with the PC as it is now; it sends only when due. It reports whether it sent.
func (h *Hello) Tick(now time.Time, id Identity, version, arch string) (bool, error) {
	if !h.failed.IsZero() && now.Sub(h.failed) < time.Minute {
		return false, nil // the box did not answer: not again every few seconds
	}
	if h.ca != nil && h.caText != "" && now.Sub(time.Unix(h.ca.T, 0)) >= Recheck {
		h.check(now)
	}
	if id.Same(h.last) && !h.sent.IsZero() && now.Sub(h.sent) < Every && !h.dirty {
		return false, nil
	}
	ans, err := h.Send(Body{Identity: id, Version: version, Arch: arch, CA: h.ca})
	if err != nil {
		h.failed = now
		return false, err
	}
	h.failed, h.last, h.sent, h.dirty = time.Time{}, id, now, false
	if ans.CA != h.caText {
		h.caText = ans.CA
		h.ca = nil
		if ans.CA != "" {
			h.check(now)
		}
	}
	return true, nil
}

func (h *Hello) check(now time.Time) {
	chain := ParseChain(h.caText)
	if len(chain) == 0 || h.Trust == nil {
		return
	}
	c := h.Trust(chain, now)
	h.ca, h.dirty = &c, true
}
