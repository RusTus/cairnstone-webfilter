//go:build windows

package main

// Updates. The box offers a newer agent (signed with the customer's own code-signing certificate). The service:
//  1. downloads it into its own folder (SYSTEM and administrators only), checking size and SHA-256;
//  2. asks Windows to check its Authenticode signature, and that its publisher is the same as this program's
//     (so the box alone cannot hand the PCs something else); an unsigned agent never updates itself;
//  3. runs it once ("version") to see it is the version offered;
//  4. starts it as "update-finish", which stops the service, puts itself in place (keeping the old program), starts
//     the service again, and puts the old program back if the new one does not start.

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"cairnstone/agent/internal/client"
	"cairnstone/agent/internal/config"
	agentversion "cairnstone/agent/internal/version"
	"cairnstone/agent/internal/win"
)

func updateDir() string { return filepath.Join(dataDir(), "update") }

// updater remembers what it tried, so a refused or failed update is not tried again every minute.
type updater struct {
	tried map[string]time.Time // version -> when
	self  *win.Publisher       // this program's publisher (checked once)
	said  time.Time
}

// maybe acts on the box's offer, if any. Returns true when the update was started (the service is about to be
// stopped by it).
func (u *updater) maybe(o *client.Offer, c *client.Client, cfg *config.Config) bool {
	if o == nil || !agentversion.Newer(o.Version, version) || o.Arch != runtimeArch() {
		return false
	}
	if t, ok := u.tried[o.Version]; ok && time.Since(t) < 6*time.Hour {
		return false
	}
	if u.tried == nil {
		u.tried = map[string]time.Time{}
	}
	u.tried[o.Version] = time.Now()
	if err := u.start(o, c, cfg); err != nil {
		log.Printf("update to %s: %v", o.Version, err)
		return false
	}
	log.Printf("update to %s: checked, installing", o.Version)
	return true
}

func (u *updater) start(o *client.Offer, c *client.Client, cfg *config.Config) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if u.self == nil {
		p, err := win.Signer(exe)
		if errors.Is(err, win.ErrNotSigned) {
			return errors.New("this agent is not signed, so it does not update itself: put the signed one from the " +
				"box (Settings, Agent) on the share the startup script installs from")
		}
		if err != nil {
			return fmt.Errorf("this program's own signature: %w", err)
		}
		u.self = &p
	}
	dir := updateDir()
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := win.Protect(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, "wsa-agent.exe")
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
	p, err := win.Signer(path)
	if err != nil {
		return fmt.Errorf("the new program's signature: %w", err)
	}
	if !p.Same(*u.self) {
		return fmt.Errorf("the new program is signed by %q, not by this program's publisher %q", p.Subject, u.self.Subject)
	}
	out, err := exec.Command(path, "version").Output()
	if got := strings.TrimSpace(string(out)); err != nil || got != o.Version {
		return fmt.Errorf("the new program says it is version %q, not %s", got, o.Version)
	}
	cmd := exec.Command(path, "update-finish")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	return cmd.Start()
}

func runtimeArch() string { return runtime.GOARCH }

// updateFinish runs from the downloaded program (as SYSTEM, started by the service): stop the service, put this
// program in its place (the old one kept), start the service; put the old one back if the new one does not run.
func updateFinish() error {
	logTo(filepath.Join(dataDir(), "agent.log"))
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Dir(self), updateDir()) {
		return errors.New("update-finish runs only from the downloaded update")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	time.Sleep(2 * time.Second) // let the service finish the minute it is in
	stop(s)
	dst := filepath.Join(installDir(), "wsa-agent.exe")
	old := filepath.Join(installDir(), "wsa-agent.old.exe")
	_ = os.Remove(old)
	if err := os.Rename(dst, old); err != nil {
		_ = s.Start()
		return fmt.Errorf("update: keeping the old program aside: %w", err)
	}
	bin, err := os.ReadFile(self)
	if err == nil {
		err = os.WriteFile(dst, bin, 0o755)
	}
	if err == nil {
		err = s.Start()
		if err == nil {
			err = runningFor(s, 15*time.Second)
		}
	}
	if err != nil {
		log.Printf("update to %s failed (%v): putting the old program back", version, err)
		stop(s)
		_ = os.Remove(dst)
		if rerr := os.Rename(old, dst); rerr != nil {
			log.Printf("update: putting the old program back: %v", rerr)
		}
		return s.Start()
	}
	log.Printf("updated to %s", version)
	return nil
}

// runningFor: the service is (still) running after `d`.
func runningFor(s *mgr.Service, d time.Duration) error {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		time.Sleep(time.Second)
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return errors.New("the service stopped")
		}
	}
	return nil
}

// cleanAfterUpdate: at the service's start, what an update left behind.
func cleanAfterUpdate() {
	_ = os.Remove(filepath.Join(installDir(), "wsa-agent.old.exe"))
	self, _ := os.Executable()
	if !strings.EqualFold(filepath.Dir(self), updateDir()) {
		_ = os.RemoveAll(updateDir())
	}
}

// verifyCmd: `wsa-agent verify FILE` says whether Windows accepts a program's signature and who signed it.
func verifyCmd(args []string) error {
	if len(args) != 1 {
		return errors.New("use: wsa-agent verify FILE")
	}
	p, err := win.Signer(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("signed by: %s\nissued by: %s\nthumbprint: %s\n", p.Subject, p.Issuer, p.Thumbprint)
	return nil
}

func logTo(path string) {
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
}

// installedVersion: the version of the program already in Program Files ("" if none or it does not say).
func installedVersion(path string) string {
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	out, err := exec.Command(path, "version").Output()
	if err != nil {
		return ""
	}
	return string(bytes.TrimSpace(out))
}
