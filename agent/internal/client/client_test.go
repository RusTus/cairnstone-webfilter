package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestDownload(t *testing.T) {
	prog := bytes.Repeat([]byte("MZ program "), 1000)
	sum := sha256.Sum256(prog)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/update/amd64" || r.Header.Get("X-WSA-Key") != "k" {
			w.WriteHeader(404)
			return
		}
		w.Write(prog)
	}))
	defer srv.Close()
	c := &Client{Box: srv.URL, HTTP: srv.Client()}
	good := Offer{Version: "0.1.9", Arch: "amd64", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(prog))}
	var b bytes.Buffer
	if err := c.Download("pc", "k", good, &b); err != nil || !bytes.Equal(b.Bytes(), prog) {
		t.Fatalf("download: %v", err)
	}
	bad := good
	bad.SHA256 = strings.Repeat("0", 64)
	if err := c.Download("pc", "k", bad, io.Discard); err == nil {
		t.Error("a checksum that does not match is refused")
	}
	short := good
	short.Size--
	if err := c.Download("pc", "k", short, io.Discard); err == nil {
		t.Error("a size that does not match is refused")
	}
	if err := c.Download("pc", "wrong", good, io.Discard); err == nil {
		t.Error("the box's refusal is an error")
	}
	if err := c.Download("pc", "k", Offer{Arch: "amd64", SHA256: "x", Size: 10}, io.Discard); err == nil {
		t.Error("a broken offer is refused")
	}
}
