// Package config is the agent's settings file: the box's address, the enrolment token from the installer, and the
// PC's own id and key once enrolled. Only SYSTEM and administrators may read it (set by the installer on Windows).
package config

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	Box    string `json:"box"`              // https://name[:port] of the box
	Token  string `json:"token,omitempty"`  // enrolment token (used once, then kept for re-enrolling)
	ID     string `json:"id,omitempty"`     // this PC's id at the box
	Key    string `json:"key,omitempty"`    // this PC's key (secret)
	Titles bool   `json:"titles,omitempty"` // send window titles (the box says)
	Shots  Shots  `json:"shots,omitempty"`  // screenshots (the box says; off unless turned on there)
}

// Shots is what the box says about screenshots for this PC's policy group. Every 0: none.
type Shots struct {
	Every   int      `json:"every,omitempty"`   // seconds: one at a random moment in each period
	Notice  string   `json:"notice,omitempty"`  // shown once at each sign-in while screenshots are on ("" none)
	Exclude []string `json:"exclude,omitempty"` // programs never taken (name.exe, lower case)
	// On a switch: one when the person moves to another program or browser tab and stays Switch seconds (0: off),
	// at most SwitchCap an hour.
	Switch    int `json:"switch,omitempty"`
	SwitchCap int `json:"switch_cap,omitempty"`
}

// Equal: the same settings.
func (s Shots) Equal(o Shots) bool {
	if s.Every != o.Every || s.Notice != o.Notice || len(s.Exclude) != len(o.Exclude) || s.Switch != o.Switch ||
		s.SwitchCap != o.SwitchCap {
		return false
	}
	for i := range s.Exclude {
		if s.Exclude[i] != o.Exclude[i] {
			return false
		}
	}
	return true
}

// Excluded: no screenshot while this program is in front.
func (s Shots) Excluded(app string) bool {
	for _, e := range s.Exclude {
		if strings.EqualFold(e, app) {
			return true
		}
	}
	return false
}

// CheckBox accepts only https://host or https://host:port (no path): TLS is always used and always verified.
func CheckBox(box string) (string, error) {
	box = strings.TrimRight(strings.TrimSpace(box), "/")
	u, err := url.Parse(box)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return "", errors.New("the box's address must look like https://filter.example.com (or with :port)")
	}
	return box, nil
}

func Load(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
