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
