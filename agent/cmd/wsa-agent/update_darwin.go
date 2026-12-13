//go:build darwin

package main

// Updates on a Mac. The box offers the newer agent (arch "mac", one universal file). The daemon:
//  1. downloads it into its own folder (root only), checking size and SHA-256;
//  2. has macOS check its code signature against this program's own designated requirement (our fixed signing
//     certificate and identifier), so the box alone cannot hand the Macs something else, and macOS keeps the
//     Screen Recording permission (it is tied to that same requirement); an agent signed ad hoc never updates;
//  3. runs it once ("version") to see it is the version offered;
//  4. puts it in place (the old one kept aside as wsa-agent.old) and ends, so launchd starts the new one; each
//     watcher sees the new program and ends too, and launchd starts it again.

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	agentversion "cairnstone/agent/internal/version"
)

func updateDir() string { return filepath.Join(dataDir(), "update") }

type updater struct {
	tried map[string]time.Time // version -> when
	req   string               // this program's designated requirement (read once)
}

// requirement: a program's designated requirement, "" when it is signed ad hoc (then it names only its own hash).
func requirement(path string) (string, error) {
	out, err := exec.Command("/usr/bin/codesign", "-d", "-r-", path).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("codesign: %v %s", err, strings.TrimSpace(string(out)))
	}
	for _, ln := range strings.Split(string(out), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "designated => ") {
			r := strings.TrimPrefix(ln, "designated => ")
			if !strings.Contains(r, "certificate") {
				return "", nil // ad hoc: cdhash only
			}
			return r, nil
		}
	}
	return "", nil
}

func (u *updater) maybe(o *client.Offer, c *client.Client, cfg *config.Config) bool {
	if o == nil || o.Arch != "mac" || !agentversion.Newer(o.Version, version) {
		return false
	}
	if t, ok := u.tried[o.Version]; ok && time.Since(t) < 6*time.Hour {
		return false
	}
	if u.tried == nil {
		u.tried = map[string]time.Time{}
	}
	u.tried[o.Version] = time.Now()
	if err := u.install(o, c, cfg); err != nil {
		log.Printf("update to %s: %v", o.Version, err)
		return false
	}
	log.Printf("update to %s: checked and in place", o.Version)
	return true
}

func (u *updater) install(o *client.Offer, c *client.Client, cfg *config.Config) error {
	exe := filepath.Join(installDir(), "wsa-agent")
	if u.req == "" {
		r, err := requirement(exe)
		if err != nil {
			return fmt.Errorf("this program's own signature: %w", err)
		}
		if r == "" {
			return errors.New("this agent is signed ad hoc, so it does not update itself: run the box's install command again")
		}
		u.req = r
	}
	dir := updateDir()
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "wsa-agent")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	err = c.Download(cfg.ID, cfg.Key, *o, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if out, err := exec.Command("/usr/bin/codesign", "--verify", "--strict", "-R="+u.req, path).CombinedOutput(); err != nil {
		return fmt.Errorf("the new program is not signed as this one is: %s", strings.TrimSpace(string(out)))
	}
	out, err := exec.Command(path, "version").Output()
	if got := strings.TrimSpace(string(out)); err != nil || got != o.Version {
		return fmt.Errorf("the new program says it is version %q, not %s", got, o.Version)
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Link(exe, old); err != nil {
		return fmt.Errorf("keeping the old program aside: %w", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := writeRoot(exe, b, 0o755); err != nil {
		return fmt.Errorf("putting the new program in place: %w", err)
	}
	return nil
}

// cleanAfterUpdate: at the daemon's start, what an update left behind.
func cleanAfterUpdate() {
	_ = os.RemoveAll(updateDir())
	_ = os.Remove(filepath.Join(installDir(), "wsa-agent.old"))
}

// verifyCmd shows a program's signature as macOS sees it, and whether this agent would take it as an update.
func verifyCmd(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: wsa-agent verify FILE")
	}
	r, err := requirement(args[0])
	if err != nil {
		return err
	}
	if r == "" {
		fmt.Println("Signed ad hoc (no certificate): it would not update itself.")
		return nil
	}
	fmt.Println("Designated requirement:", r)
	self, _ := os.Executable()
	if mine, _ := requirement(self); mine != "" {
		if out, err := exec.Command("/usr/bin/codesign", "--verify", "--strict", "-R="+mine, args[0]).CombinedOutput(); err != nil {
			fmt.Printf("Not signed as this agent is: %s\n", strings.TrimSpace(string(out)))
		} else {
			fmt.Println("Signed as this agent is: it would take it as an update.")
		}
	}
	return nil
}

func updateFinish() error {
	return errors.New("not used on a Mac: the daemon puts an update in place itself")
}
