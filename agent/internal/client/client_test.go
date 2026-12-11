package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"cairnstone/agent/internal/report"
)

func TestEnrolAndSend(t *testing.T) {
	var got Report
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/enrol":
			if r.Header.Get("X-WSA-Agent-Token") != "tok" {
				w.WriteHeader(403)
				return
			}
			w.Write([]byte(`{"id":"pc1","key":"k1","titles":true}`))
		case "/api/agent/events":
			if r.Header.Get("X-WSA-Key") != "k1" {
				w.WriteHeader(401)
				return
			}
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &got)
			w.Write([]byte(`{"titles":false}`))
		}
	}))
	defer srv.Close()

	// a client that trusts nothing but the system: the test server's own certificate is refused
	if _, err := New(srv.URL).Enrol("tok", "PC-1", "1"); err == nil {
		t.Fatal("an untrusted certificate must be refused")
	}
	c := &Client{Box: srv.URL, HTTP: srv.Client()}
	if _, err := c.Enrol("nope", "PC-1", "1"); err != ErrTurnedOff {
		t.Fatalf("a wrong token: %v", err)
	}
	a, err := c.Enrol("tok", "PC-1", "1")
	if err != nil || a.ID != "pc1" || a.Key != "k1" || !a.Titles {
		t.Fatalf("%+v %v", a, err)
	}
	batch, _ := json.Marshal(Report{Computer: "PC-1", Sessions: []SessionReport{{User: "EXAMPLE\\pat",
		Records: []report.Record{{T: 60, App: "excel.exe", Active: 30}}}}})
	s, err := c.Send("pc1", "k1", batch)
	if err != nil || s.Titles || got.Sessions[0].Records[0].App != "excel.exe" {
		t.Fatalf("%+v %v %+v", s, err, got)
	}
	if _, err := c.Send("pc1", "bad", batch); err != ErrUnknownKey {
		t.Fatalf("an unknown key: %v", err)
	}
}
