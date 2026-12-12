package sender

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/queue"
)

func TestRound(t *testing.T) {
	var enrols, posts atomic.Int32
	down := atomic.Bool{}
	forget := atomic.Bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(502)
			return
		}
		switch r.URL.Path {
		case "/api/agent/enrol":
			enrols.Add(1)
			w.Write([]byte(`{"id":"pc1","key":"k` + string(rune('0'+enrols.Load())) + `","titles":true}`))
		case "/api/agent/events":
			if forget.Load() && r.Header.Get("X-WSA-Key") == "k1" {
				w.WriteHeader(401)
				return
			}
			posts.Add(1)
			w.Write([]byte(`{"titles":false,"update":{"version":"0.1.9","arch":"amd64","sha256":"ab","size":5}}`))
		}
	}))
	defer srv.Close()
	saved := 0
	cfg := &config.Config{Box: srv.URL, Token: "tok"}
	s := &Sender{Q: queue.Queue{Dir: t.TempDir()}, C: &client.Client{Box: srv.URL, HTTP: srv.Client()}, Cfg: cfg,
		Save: func(config.Config) error { saved++; return nil }, Computer: "PC-1", Version: "1"}
	now := time.Now()
	for i := 0; i < 3; i++ {
		s.Q.Put([]byte(`{"computer":"PC-1","sessions":[]}`), now.Add(time.Duration(i)*time.Second))
	}
	if r := s.Round(now, 2); r.Sent != 2 || r.Left != 1 || r.Err != nil || enrols.Load() != 1 || cfg.Key != "k1" {
		t.Fatalf("first round: %+v key %q", r, cfg.Key)
	}
	if cfg.Titles {
		t.Error("the box's settings are kept")
	}
	if s.Offer == nil || s.Offer.Version != "0.1.9" || s.Offer.Arch != "amd64" {
		t.Errorf("the box's update offer is kept: %+v", s.Offer)
	}
	down.Store(true)
	s.Q.Put([]byte(`{}`), now.Add(5*time.Second))
	if r := s.Round(now, 10); r.Sent != 0 || r.Left != 2 || r.Err == nil {
		t.Fatalf("box down: nothing lost: %+v", r)
	}
	down.Store(false)
	forget.Store(true)
	if r := s.Round(now, 10); r.Sent != 2 || r.Left != 0 || enrols.Load() != 2 || cfg.Key != "k2" {
		t.Fatalf("a forgotten key enrols again: %+v key %q", r, cfg.Key)
	}
}

func TestShots(t *testing.T) {
	var shots atomic.Int32
	every := atomic.Int32{}
	every.Store(600)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/events":
			w.Write([]byte(fmt.Sprintf(`{"titles":true,"shots":{"every":%d,"exclude":["keepass.exe"]}}`, every.Load())))
		case "/api/agent/shot":
			shots.Add(1)
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	cfg := &config.Config{Box: srv.URL, ID: "pc1", Key: "k"}
	s := &Sender{Q: queue.Queue{Dir: t.TempDir()}, Shots: queue.Queue{Dir: t.TempDir(), MaxFiles: 5},
		C: &client.Client{Box: srv.URL, HTTP: srv.Client()}, Cfg: cfg, Save: func(config.Config) error { return nil }}
	now := time.Now()
	s.Q.Put([]byte(`{"sessions":[]}`), now)
	for i := 0; i < 7; i++ {
		s.Shots.Put([]byte(`{"t":1,"jpeg":"/9j/"}`), now.Add(time.Duration(i)*time.Second))
	}
	if r := s.Round(now, 10); r.Err != nil || shots.Load() != 5 || cfg.Shots.Every != 600 || !cfg.Shots.Excluded("KeePass.exe") {
		t.Fatalf("shots sent after the reports, at most MaxFiles kept: %+v sent %d cfg %+v", r, shots.Load(), cfg.Shots)
	}
	every.Store(0)
	s.Q.Put([]byte(`{"sessions":[]}`), now)
	s.Shots.Put([]byte(`{"t":2,"jpeg":"/9j/"}`), now)
	if r := s.Round(now, 10); r.Err != nil || shots.Load() != 5 || len(s.Shots.List()) != 0 {
		t.Fatalf("turned off on the box: waiting screenshots dropped, none sent: %+v %d", r, shots.Load())
	}
}
