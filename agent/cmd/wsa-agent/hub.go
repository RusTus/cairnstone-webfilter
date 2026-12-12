package main

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"sync"
	"time"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/queue"
	"cairnstone/agent/internal/report"
	"cairnstone/agent/internal/sender"
)

// hub gathers what the watchers send, per person, until the minute's batch is queued. The Windows service reads its
// watchers' output pipes, the Mac daemon its watchers' socket connections; both hand each one to read.
type hub struct {
	mu      sync.Mutex
	pending map[string][]report.Record // user -> records not yet queued
	shotQ   queue.Queue
	shots   config.Shots // the box's screenshot settings (a copy, for the readers)
}

func newHub(shotQ queue.Queue, shots config.Shots) *hub {
	return &hub{pending: map[string][]report.Record{}, shotQ: shotQ, shots: shots}
}

func (h *hub) setShots(s config.Shots) {
	h.mu.Lock()
	h.shots = s
	h.mu.Unlock()
}

func (h *hub) curShots() config.Shots {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.shots
}

// read takes one watcher's lines until it stops: minute records, and screenshots (kept only while the box wants
// them and the program is not excluded). The user is the one the system says the watcher runs as, never its own word.
func (h *hub) read(r io.Reader, user string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20) // a screenshot line is a few hundred kB
	for sc.Scan() {
		var sh shotLine
		if json.Unmarshal(sc.Bytes(), &sh) == nil && sh.Shot != nil {
			cur := h.curShots()
			if cur.Every > 0 && !cur.Excluded(sh.Shot.App) {
				b, _ := json.Marshal(client.Shot{T: sh.Shot.T, User: user, App: sh.Shot.App, Title: sh.Shot.Title, JPEG: sh.Shot.JPEG})
				if err := h.shotQ.Put(b, time.Now()); err != nil {
					log.Printf("screenshot queue: %v", err)
				}
			}
			continue
		}
		var el errLine
		if json.Unmarshal(sc.Bytes(), &el) == nil && el.Error != "" {
			log.Printf("watcher for %s: %.300s", user, el.Error)
			continue
		}
		var rec report.Record
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		h.mu.Lock()
		h.pending[user] = append(h.pending[user], rec)
		h.mu.Unlock()
	}
}

// enqueue writes what the watchers sent this minute as one batch (window titles left out unless the box wants them).
func (h *hub) enqueue(snd *sender.Sender, titles bool, arch string) {
	h.mu.Lock()
	pending := h.pending
	h.pending = map[string][]report.Record{}
	h.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	rep := client.Report{Computer: snd.Computer, Version: snd.Version, Arch: arch}
	for user, recs := range pending {
		if !titles || !snd.Cfg.Titles {
			for i := range recs {
				recs[i].Title = ""
			}
		}
		rep.Sessions = append(rep.Sessions, client.SessionReport{User: user, Records: recs})
	}
	b, _ := json.Marshal(rep)
	if err := snd.Q.Put(b, time.Now()); err != nil {
		log.Printf("queue: %v", err)
	}
}
