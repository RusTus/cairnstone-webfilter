// Package client talks to the box: enrolment (the one-time token for this PC's own key), reports and settings.
// Always HTTPS with the certificate checked against the system's trusted authorities; never skipped.
package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/report"
)

// ErrUnknownKey: the box no longer knows this PC's key (enrol again).
var ErrUnknownKey = errors.New("the box does not know this PC's key")

// ErrTurnedOff: the box has turned this PC off; it keeps nothing it sends.
var ErrTurnedOff = errors.New("turned off on the box")

type Client struct {
	Box  string
	HTTP *http.Client
}

func New(box string) *Client {
	// the default transport: system roots, certificate and name always verified
	return &Client{Box: box, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// Settings is what the box tells the agent.
type Settings struct {
	Titles bool         `json:"titles"`
	Shots  config.Shots `json:"shots"`
}

// Shot is one screenshot (JPEG), sent by itself.
type Shot struct {
	T     int64  `json:"t"`
	User  string `json:"user"`
	App   string `json:"app"`
	Title string `json:"title,omitempty"`
	JPEG  []byte `json:"jpeg"` // base64 in JSON
}

type EnrolAnswer struct {
	ID  string `json:"id"`
	Key string `json:"key"`
	Settings
}

// Report is one batch: who sent it and the minutes.
type Report struct {
	Computer string          `json:"computer"`
	Version  string          `json:"version"`
	Sessions []SessionReport `json:"sessions"`
}

type SessionReport struct {
	User    string          `json:"user"`
	Records []report.Record `json:"records"`
}

func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) post(path string, hdr map[string]string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", c.Box+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	switch {
	case res.StatusCode == 401:
		return ErrUnknownKey
	case res.StatusCode == 403:
		return ErrTurnedOff
	case res.StatusCode != 200:
		return fmt.Errorf("box answered %d: %.200s", res.StatusCode, data)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Enrol trades the token from the installer for this PC's own id and key.
func (c *Client) Enrol(token, computer, version string) (EnrolAnswer, error) {
	var a EnrolAnswer
	err := c.post("/api/agent/enrol", map[string]string{"X-WSA-Agent-Token": token},
		map[string]string{"computer": computer, "version": version}, &a)
	if err == nil && (a.ID == "" || a.Key == "") {
		err = errors.New("the box's answer had no id or key")
	}
	return a, err
}

// SendShot delivers one screenshot (already JSON).
func (c *Client) SendShot(id, key string, shot []byte) error {
	return c.post("/api/agent/shot", map[string]string{"X-WSA-Agent": id, "X-WSA-Key": key}, json.RawMessage(shot), nil)
}

// Send delivers one batch (already JSON). The answer carries the current settings.
func (c *Client) Send(id, key string, batch []byte) (Settings, error) {
	var s Settings
	err := c.post("/api/agent/events", map[string]string{"X-WSA-Agent": id, "X-WSA-Key": key}, json.RawMessage(batch), &s)
	return s, err
}
