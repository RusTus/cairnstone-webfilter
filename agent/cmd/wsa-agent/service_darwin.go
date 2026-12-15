//go:build darwin

package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	"cairnstone/agent/internal/ident"
	"cairnstone/agent/internal/queue"
	"cairnstone/agent/internal/sender"
)

const (
	daemonLabel = "com.cairnstone.agent"       // the LaunchDaemon (root): enrolment, the queue, sending
	watchLabel  = "com.cairnstone.agent.watch" // the LaunchAgent (each signed-in person): the watcher
	sockPath    = "/var/run/cairnstone-agent.sock"
	maxWatchers = 64
)

func installDir() string { return "/Library/Cairnstone/Agent" }
func dataDir() string    { return "/Library/Application Support/Cairnstone/Agent" }
func configPath() string { return filepath.Join(dataDir(), "config.json") }

// arch: the box offers updates by this; a Mac's is never one of the Windows ones.
func arch() string { return "mac-" + runtime.GOARCH }

// computerName: the Mac's short host name ("Pats-MacBook-Pro", not "Pats-MacBook-Pro.local").
func computerName() string {
	h, _ := os.Hostname()
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}

// runService is the LaunchDaemon: it listens on a socket only this Mac's own processes reach; each signed-in
// person's watcher connects and writes its minute records there. Who the watcher runs as comes from the kernel
// (the socket's peer), never from the watcher.
func runService() error {
	if os.Geteuid() != 0 {
		return errors.New("this is started by launchd as root; use: sudo wsa-agent install --box ... --token ...")
	}
	if err := os.MkdirAll(dataDir(), 0o700); err != nil {
		return err
	}
	if f, err := os.OpenFile(filepath.Join(dataDir(), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		if st, _ := f.Stat(); st != nil && st.Size() > 4<<20 {
			_ = f.Truncate(0)
		}
		log.SetOutput(f)
	}
	cfg, err := config.Load(configPath())
	if err != nil {
		log.Printf("no settings (%v): run the installer with --box and --token", err)
	}
	h := newHub(queue.Queue{Dir: filepath.Join(dataDir(), "shots"), MaxAge: 3 * 24 * time.Hour, MaxFiles: 300}, cfg.Shots)
	h.setTitles(cfg.Titles)
	snd := &sender.Sender{Q: queue.Queue{Dir: filepath.Join(dataDir(), "queue")}, Shots: h.shotQ, C: client.New(cfg.Box), Cfg: &cfg,
		Save: func(c config.Config) error { return config.Save(configPath(), c) }, Computer: computerName(), Version: version}
	ln, err := listen()
	if err != nil {
		return err
	}
	defer ln.Close()
	log.Printf("started, version %s, box %s", version, cfg.Box)
	cleanAfterUpdate()
	go accept(ln, h)
	var upd updater
	hl := &ident.Hello{Send: func(b ident.Body) (ident.Answer, error) { return snd.C.Hello(snd.Cfg.ID, snd.Cfg.Key, b) },
		Trust: ident.SystemTrust}
	check := time.NewTicker(5 * time.Second) // who this Mac is: at once when its addresses or the people signed in change
	defer check.Stop()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	minute := time.NewTicker(time.Minute)
	defer minute.Stop()
	for {
		select {
		case <-stop:
			h.enqueue(snd, cfg.Titles, arch())
			log.Printf("stopped")
			return nil
		case <-check.C:
			if cfg.Box != "" && cfg.Key != "" {
				if _, err := hl.Tick(time.Now(), ident.Local(computerName(), h.people()), version, arch()); err != nil {
					log.Printf("hello: %v", err)
				}
			}
		case <-minute.C:
			h.enqueue(snd, cfg.Titles, arch())
			if cfg.Box != "" {
				if res := snd.Round(time.Now(), 60); res.Err != nil {
					log.Printf("sending: %v (%d waiting)", res.Err, res.Left)
				}
				h.setShots(cfg.Shots)
				h.setTitles(cfg.Titles)
				h.setShoot(snd.TakeShoot())
				if upd.maybe(snd.Offer, snd.C, &cfg) {
					log.Printf("updated: starting the new program")
					return nil // launchd starts the new program at once (KeepAlive)
				}
			}
		}
	}
}

func listen() (net.Listener, error) {
	_ = os.Remove(sockPath)
	old := syscall.Umask(0o111)
	ln, err := net.Listen("unix", sockPath)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", sockPath, err)
	}
	// every signed-in person's watcher connects; each is known by the kernel's word, so anyone may
	return ln, os.Chmod(sockPath, 0o666)
}

func accept(ln net.Listener, h *hub) {
	var mu sync.Mutex
	n := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("socket: %v", err)
			return
		}
		uid, err := peerUID(c)
		mu.Lock()
		full := n >= maxWatchers
		mu.Unlock()
		if err != nil || full {
			c.Close()
			continue
		}
		who := userName(uid)
		if who == "" {
			c.Close()
			continue
		}
		mu.Lock()
		n++
		mu.Unlock()
		log.Printf("watcher for %s connected", who)
		h.online(who, 1)
		go func() {
			defer func() {
				h.online(who, -1)
				c.Close()
				mu.Lock()
				n--
				mu.Unlock()
			}()
			stop := make(chan struct{})
			go passSettings(c, h, who, stop)
			h.read(c, who)
			close(stop)
		}()
	}
}

// passSettings tells a watcher the screenshot and title settings, and again whenever they change.
func passSettings(c net.Conn, h *hub, who string, stop <-chan struct{}) {
	var last string
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		if b := h.settingsLine(); string(b) != last {
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Write(b); err != nil {
				return
			}
			last = string(b)
		}
		if b := h.shootLine(who); b != nil { // a screenshot the box asked for
			_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Write(b); err != nil {
				return
			}
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// peerUID: the user the connecting process runs as, from the kernel.
func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a local socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// userName: COMPUTER\name for a person's account (system accounts, below 500, are not people).
func userName(uid uint32) string {
	if uid < 500 {
		return ""
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || u.Username == "" {
		return ""
	}
	return computerName() + `\` + u.Username
}
