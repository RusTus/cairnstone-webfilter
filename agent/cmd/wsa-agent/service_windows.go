//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/queue"
	"cairnstone/agent/internal/report"
	"cairnstone/agent/internal/sender"
	"cairnstone/agent/internal/win"
)

const serviceName = "wsa-agent"

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "Cairnstone", "Agent")
}

func configPath() string { return filepath.Join(dataDir(), "config.json") }

func runService() error {
	is, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !is {
		return fmt.Errorf("this is started by Windows as a service; use: wsa-agent install --box ... --token ...")
	}
	if f, err := os.OpenFile(filepath.Join(dataDir(), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		if st, _ := f.Stat(); st != nil && st.Size() > 4<<20 {
			_ = f.Truncate(0)
		}
		log.SetOutput(f)
	}
	return svc.Run(serviceName, &agentService{})
}

type agentService struct {
	mu       sync.Mutex
	watchers map[uint32]*watcher
	pending  map[string][]report.Record // user -> records not yet queued
	shotQ    queue.Queue
	shots    config.Shots // the box's screenshot settings (a copy, for the watchers' readers)
}

type watcher struct {
	proc  *win.Proc
	user  string
	start time.Time
	shots *config.Shots // the screenshot settings last passed to it
}

func (a *agentService) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	a.watchers, a.pending = map[uint32]*watcher{}, map[string][]report.Record{}
	cfg, err := config.Load(configPath())
	if err != nil {
		log.Printf("no settings (%v): run the installer with --box and --token", err)
	}
	computer, _ := os.Hostname()
	exe, _ := os.Executable()
	a.shotQ = queue.Queue{Dir: filepath.Join(dataDir(), "shots"), MaxAge: 3 * 24 * time.Hour, MaxFiles: 300}
	a.shots = cfg.Shots
	snd := &sender.Sender{Q: queue.Queue{Dir: filepath.Join(dataDir(), "queue")}, Shots: a.shotQ, C: client.New(cfg.Box), Cfg: &cfg,
		Save: func(c config.Config) error { return config.Save(configPath(), c) }, Computer: computer, Version: version}
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	log.Printf("started, version %s, box %s", version, cfg.Box)
	cleanAfterUpdate()
	var upd updater
	check := time.NewTicker(5 * time.Second)
	minute := time.NewTicker(time.Minute)
	defer check.Stop()
	defer minute.Stop()
	a.watchAll(exe)
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.SessionChange:
				a.watchAll(exe)
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				a.stopAll()
				a.enqueue(snd, cfg.Titles)
				return false, 0
			}
		case <-check.C:
			a.watchAll(exe)
		case <-minute.C:
			a.enqueue(snd, cfg.Titles)
			if cfg.Box != "" {
				if res := snd.Round(time.Now(), 60); res.Err != nil {
					log.Printf("sending: %v (%d waiting)", res.Err, res.Left)
				}
				upd.maybe(snd.Offer, snd.C, &cfg) // (if it starts an update, that stops this service in a moment)
				a.mu.Lock()
				a.shots = cfg.Shots
				a.mu.Unlock()
			}
		}
	}
}

// watchAll starts a watcher in each signed-in session that has none (or whose watcher stopped), and stops the
// watchers of sessions that have ended.
func (a *agentService) watchAll(exe string) {
	live := map[uint32]bool{}
	for _, id := range win.Sessions() {
		live[id] = true
		a.mu.Lock()
		w := a.watchers[id]
		a.mu.Unlock()
		if w != nil && w.proc.Running() {
			a.passSettings(w)
			continue
		}
		if w != nil {
			w.proc.Stop()
			if time.Since(w.start) < 30*time.Second {
				continue // it stopped at once: try again later, not in a loop
			}
		}
		user := win.SessionUser(id)
		if user == "" {
			continue
		}
		p, err := win.Launch(id, exe, "watch")
		if err != nil {
			log.Printf("session %d (%s): cannot start the watcher: %v", id, user, err)
			continue
		}
		nw := &watcher{proc: p, user: user, start: time.Now()}
		a.mu.Lock()
		a.watchers[id] = nw
		a.mu.Unlock()
		go a.read(nw)
		a.passSettings(nw)
	}
	a.mu.Lock()
	for id, w := range a.watchers {
		if !live[id] && !w.proc.Running() {
			w.proc.Stop()
			delete(a.watchers, id)
		}
	}
	a.mu.Unlock()
}

// passSettings gives a watcher the screenshot settings when they changed (the box's answer may change them).
func (a *agentService) passSettings(w *watcher) {
	a.mu.Lock()
	cur := a.shots
	a.mu.Unlock()
	if w.shots != nil && w.shots.Equal(cur) {
		return
	}
	b, _ := json.Marshal(cur)
	if _, err := w.proc.In.Write(append(b, '\n')); err == nil {
		w.shots = &cur
	}
}

func (a *agentService) read(w *watcher) {
	sc := bufio.NewScanner(w.proc.Out)
	sc.Buffer(make([]byte, 64<<10), 4<<20) // a screenshot line is a few hundred kB
	for sc.Scan() {
		var sh shotLine
		if json.Unmarshal(sc.Bytes(), &sh) == nil && sh.Shot != nil {
			a.mu.Lock()
			on := a.shots.Every > 0 && !a.shots.Excluded(sh.Shot.App)
			a.mu.Unlock()
			if on {
				b, _ := json.Marshal(client.Shot{T: sh.Shot.T, User: w.user, App: sh.Shot.App, Title: sh.Shot.Title, JPEG: sh.Shot.JPEG})
				if err := a.shotQ.Put(b, time.Now()); err != nil {
					log.Printf("screenshot queue: %v", err)
				}
			}
			continue
		}
		var r report.Record
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue
		}
		a.mu.Lock()
		a.pending[w.user] = append(a.pending[w.user], r)
		a.mu.Unlock()
	}
}

func (a *agentService) stopAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, w := range a.watchers {
		w.proc.Stop()
		delete(a.watchers, id)
	}
}

// enqueue writes what the watchers sent this minute as one batch (window titles left out unless the box wants them).
func (a *agentService) enqueue(snd *sender.Sender, titles bool) {
	a.mu.Lock()
	pending := a.pending
	a.pending = map[string][]report.Record{}
	a.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	rep := client.Report{Computer: snd.Computer, Version: version, Arch: runtime.GOARCH}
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
