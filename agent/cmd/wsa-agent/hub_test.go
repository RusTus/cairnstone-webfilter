package main

import (
	"encoding/json"
	"strings"
	"testing"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/queue"
	"cairnstone/agent/internal/report"
	"cairnstone/agent/internal/sender"
)

func TestHubGathersPerPersonAndQueuesOneBatch(t *testing.T) {
	dir := t.TempDir()
	h := newHub(queue.Queue{Dir: dir + "/shots"}, config.Shots{})
	r1, _ := json.Marshal(report.Record{T: 60, App: "safari.app", Title: "Example", Active: 30})
	shot, _ := json.Marshal(shotLine{Shot: &shotMsg{T: 61, App: "safari.app", JPEG: []byte{1}}})
	h.read(strings.NewReader(string(r1)+"\n"+string(shot)+"\nnot json\n{\"error\":\"screenshot: no screen\"}\n"), `MAC1\pat`)
	h.read(strings.NewReader(string(r1)+"\n{\"screen\":\"off\"}\n"), `MAC1\sam`)
	if n := len(h.shotQ.List()); n != 0 {
		t.Fatalf("screenshots are off, yet %d kept", n)
	}
	cfg := config.Config{Titles: false}
	snd := &sender.Sender{Q: queue.Queue{Dir: dir + "/q"}, Cfg: &cfg, Computer: "MAC1", Version: "1.2.3"}
	h.enqueue(snd, true, "mac-arm64")
	names := snd.Q.List()
	if len(names) != 1 {
		t.Fatalf("batches: %d", len(names))
	}
	b, _ := snd.Q.Read(names[0])
	var rep client.Report
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Arch != "mac-arm64" || rep.Computer != "MAC1" || rep.Version != "1.2.3" || len(rep.Sessions) != 2 {
		t.Fatalf("report: %+v", rep)
	}
	for _, s := range rep.Sessions {
		if want := map[string]string{`MAC1\sam`: "off"}[s.User]; s.Screen != want {
			t.Fatalf("%s: permission %q", s.User, s.Screen)
		}
		if len(s.Records) != 1 || s.Records[0].Title != "" {
			t.Fatalf("%s: titles off, records %+v", s.User, s.Records)
		}
	}
	h.enqueue(snd, true, "mac-arm64")
	if len(snd.Q.List()) != 1 {
		t.Fatal("nothing new: no second batch")
	}
	// screenshots on: kept, with the user the system named
	h.setShots(config.Shots{Every: 600})
	h.read(strings.NewReader(string(shot)+"\n"), `MAC1\pat`)
	if n := len(h.shotQ.List()); n != 1 {
		t.Fatalf("screenshot kept: %d", n)
	}
}

func TestSettingsLineCarriesTitles(t *testing.T) {
	h := newHub(queue.Queue{Dir: t.TempDir()}, config.Shots{Every: 300, Notice: "hello"})
	h.setTitles(true)
	var ws watchSettings
	if err := json.Unmarshal(h.settingsLine(), &ws); err != nil || ws.Every != 300 || ws.Notice != "hello" || !ws.Titles {
		t.Fatalf("%+v %v", ws, err)
	}
	// the Windows service passes config.Shots alone: read the same way
	b, _ := json.Marshal(config.Shots{Every: 600})
	ws = watchSettings{}
	if json.Unmarshal(b, &ws) != nil || ws.Every != 600 || ws.Titles {
		t.Fatalf("%+v", ws)
	}
}

func TestHubSendsTheTimeline(t *testing.T) {
	dir := t.TempDir()
	h := newHub(queue.Queue{Dir: dir + "/shots"}, config.Shots{})
	sg, _ := json.Marshal(segLine{Seg: &report.Segment{S: 100, E: 130, App: "excel.exe", Title: "Budget", State: "a"}})
	h.read(strings.NewReader(string(sg)+"\n"), `PC1\pat`) // segments alone (the records come a moment later)
	for _, titles := range []bool{true, false} {
		cfg := config.Config{Titles: titles}
		snd := &sender.Sender{Q: queue.Queue{Dir: dir + "/q" + map[bool]string{true: "t", false: "f"}[titles]}, Cfg: &cfg}
		h.read(strings.NewReader(string(sg)+"\n"), `PC1\pat`)
		h.enqueue(snd, true, "amd64")
		names := snd.Q.List()
		if len(names) != 1 {
			t.Fatalf("batches: %d", len(names))
		}
		b, _ := snd.Q.Read(names[0])
		var rep client.Report
		_ = json.Unmarshal(b, &rep)
		if len(rep.Sessions) != 1 || len(rep.Sessions[0].Segments) == 0 || rep.Sessions[0].Segments[0].E != 130 {
			t.Fatalf("titles %v: %+v", titles, rep)
		}
		if got := rep.Sessions[0].Segments[0].Title; (got != "") != titles {
			t.Fatalf("titles %v: title %q", titles, got)
		}
		if !strings.Contains(string(b), `"records":[]`) {
			t.Fatalf("older boxes need the records list: %s", b)
		}
	}
}

func TestHubPassesWhatTheBoxAskedFor(t *testing.T) {
	h := newHub(queue.Queue{}, config.Shots{})
	h.setShoot([]client.Shoot{{User: `EXAMPLE\pat`, App: "game.exe", Why: "first-not"}, {User: "", Why: "word"}})
	if b := h.shootLine(`EXAMPLE\sam`); b != nil {
		t.Fatalf("not for another person: %s", b)
	}
	b := h.shootLine(`EXAMPLE\pat`)
	var sl shootLine
	if json.Unmarshal(b, &sl) != nil || sl.Shoot == nil || sl.Shoot.App != "game.exe" || sl.Shoot.Why != "first-not" {
		t.Fatalf("passed on: %s", b)
	}
	if b := h.shootLine(`EXAMPLE\pat`); b != nil {
		t.Fatalf("passed once: %s", b)
	}
	// a watcher reading it does not take it for new settings
	var ws watchSettings
	if json.Unmarshal(b, &ws) != nil || ws.Every != 0 {
		t.Fatalf("decoded")
	}
}

func TestPeople(t *testing.T) {
	h := newHub(queue.Queue{}, config.Shots{})
	h.online(`MAC-1\pat`, 1)
	h.online(`MAC-1\ana`, 1)
	h.online(`MAC-1\pat`, 1)
	h.online(`MAC-1\pat`, -1)
	if got := h.people(); len(got) != 2 || got[0] != `MAC-1\ana` {
		t.Fatalf("got %v", got)
	}
	h.online(`MAC-1\pat`, -1)
	h.online(`MAC-1\ana`, -1)
	if got := h.people(); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}
