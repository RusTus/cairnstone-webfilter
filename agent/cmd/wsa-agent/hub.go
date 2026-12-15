package main

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"sort"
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
	pending map[string][]report.Record  // user -> records not yet queued
	segs    map[string][]report.Segment // user -> timeline segments not yet queued
	shotQ   queue.Queue
	shots   config.Shots            // the box's screenshot settings (a copy, for the readers)
	titles  bool                    // the box keeps window titles (passed to the Mac watchers: they need a permission)
	screen  map[string]string       // user -> the Screen Recording permission ("on", "off"; Mac only)
	ask     map[string]client.Shoot // user -> a screenshot the box asked for, not yet passed to the watcher
	on      map[string]int          // user -> watchers connected (Mac: the people signed in)
}

func newHub(shotQ queue.Queue, shots config.Shots) *hub {
	return &hub{pending: map[string][]report.Record{}, segs: map[string][]report.Segment{}, shotQ: shotQ, shots: shots, screen: map[string]string{},
		ask: map[string]client.Shoot{}, on: map[string]int{}}
}

// online counts a person's watcher in (+1) or out (-1).
func (h *hub) online(user string, n int) {
	h.mu.Lock()
	if h.on[user] += n; h.on[user] <= 0 {
		delete(h.on, user)
	}
	h.mu.Unlock()
}

// people: those with a watcher connected now.
func (h *hub) people() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(h.on))
	for u := range h.on {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func (h *hub) setShots(s config.Shots) {
	h.mu.Lock()
	h.shots = s
	h.mu.Unlock()
}

// setShoot notes the screenshots the box asked for (the latest one per person).
func (h *hub) setShoot(list []client.Shoot) {
	h.mu.Lock()
	for _, s := range list {
		if s.User != "" {
			h.ask[s.User] = s
		}
	}
	h.mu.Unlock()
}

// shootLine: the line that passes a screenshot the box asked for to the person's watcher ("" when there is none).
func (h *hub) shootLine(user string) []byte {
	h.mu.Lock()
	s, ok := h.ask[user]
	delete(h.ask, user)
	h.mu.Unlock()
	if !ok {
		return nil
	}
	b, _ := json.Marshal(shootLine{Shoot: &shootMsg{App: s.App, Why: s.Why}})
	return append(b, '\n')
}

func (h *hub) setTitles(on bool) {
	h.mu.Lock()
	h.titles = on
	h.mu.Unlock()
}

// settingsLine: what the watchers are told (screenshots, titles), one JSON line.
func (h *hub) settingsLine() []byte {
	h.mu.Lock()
	b, _ := json.Marshal(watchSettings{Shots: h.shots, Titles: h.titles})
	h.mu.Unlock()
	return append(b, '\n')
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
				b, _ := json.Marshal(client.Shot{T: sh.Shot.T, User: user, App: sh.Shot.App, Title: sh.Shot.Title, Why: sh.Shot.Why,
					JPEG: sh.Shot.JPEG})
				if err := h.shotQ.Put(b, time.Now()); err != nil {
					log.Printf("screenshot queue: %v", err)
				}
			}
			continue
		}
		var sg segLine
		if json.Unmarshal(sc.Bytes(), &sg) == nil && sg.Seg != nil {
			h.mu.Lock()
			if len(h.segs[user]) < 10*report.MaxSegments { // the box away for a while: the minute records still count
				h.segs[user] = append(h.segs[user], *sg.Seg)
			}
			h.mu.Unlock()
			continue
		}
		var sl screenLine
		if json.Unmarshal(sc.Bytes(), &sl) == nil && (sl.Screen == "on" || sl.Screen == "off") {
			h.mu.Lock()
			h.screen[user] = sl.Screen
			h.mu.Unlock()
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
	pending, segs := h.pending, h.segs
	h.pending, h.segs = map[string][]report.Record{}, map[string][]report.Segment{}
	screen := map[string]string{}
	for u, v := range h.screen {
		screen[u] = v
	}
	h.mu.Unlock()
	if len(pending) == 0 && len(segs) == 0 {
		return
	}
	users := []string{}
	for u := range pending {
		users = append(users, u)
	}
	for u := range segs {
		if _, ok := pending[u]; !ok {
			users = append(users, u)
		}
	}
	sort.Strings(users)
	keep := titles && snd.Cfg.Titles
	rep := client.Report{Computer: snd.Computer, Version: snd.Version, Arch: arch}
	for _, user := range users {
		recs, sg := pending[user], segs[user]
		if !keep {
			for i := range recs {
				recs[i].Title = ""
			}
			for i := range sg {
				sg[i].Title = ""
			}
		}
		if recs == nil {
			recs = []report.Record{}
		}
		rep.Sessions = append(rep.Sessions, client.SessionReport{User: user, Records: recs, Segments: sg, Screen: screen[user]})
	}
	b, _ := json.Marshal(rep)
	if err := snd.Q.Put(b, time.Now()); err != nil {
		log.Printf("queue: %v", err)
	}
}
