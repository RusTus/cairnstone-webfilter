//go:build windows

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"cairnstone/agent/internal/config"
	agentversion "cairnstone/agent/internal/version"
	"cairnstone/agent/internal/win"
)

func installDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Cairnstone", "Agent")
}

// install copies the program to Program Files, writes the settings, and creates and starts the service. Safe to
// run again and again (a Group Policy startup script runs it at every start): it changes only what differs.
func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	box := fs.String("box", "", "the box's address, https://name[:port]")
	token := fs.String("token", "", "the enrolment token from the box (Settings, Agent)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := config.CheckBox(*box)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*token) == "" {
		return errors.New("--token is needed (Settings, Agent, on the box)")
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("run this as an administrator (or from a computer startup script): %w", err)
	}
	defer m.Disconnect()

	dd := dataDir()
	if err := os.MkdirAll(dd, 0o700); err != nil {
		return err
	}
	if err := win.Protect(dd); err != nil {
		return fmt.Errorf("protecting %s: %w", dd, err)
	}
	cfg, _ := config.Load(configPath())
	changed := cfg.Box != b || cfg.Token != *token
	if cfg.Box != b {
		cfg.ID, cfg.Key = "", "" // another box: enrol there
	}
	cfg.Box, cfg.Token = b, strings.TrimSpace(*token)

	self, err := os.Executable()
	if err != nil {
		return err
	}
	dst := filepath.Join(installDir(), "wsa-agent.exe")
	newBin, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	oldBin, _ := os.ReadFile(dst)
	sameBin := bytes.Equal(newBin, oldBin)
	// a newer program already in place (it updated itself from the box): keep it; the share's copy is older
	if !sameBin && len(oldBin) > 0 {
		if have := installedVersion(dst); agentversion.Newer(have, version) {
			fmt.Printf("Keeping the installed agent %s (newer than this %s).\n", have, version)
			sameBin = true
		}
	}

	s, err := m.OpenService(serviceName)
	exists := err == nil
	if exists {
		defer s.Close()
	}
	if exists && sameBin && !changed {
		if st, err := s.Query(); err == nil && st.State != svc.Running {
			return s.Start()
		}
		fmt.Println("Cairnstone Agent is installed and up to date.")
		return nil
	}
	if exists {
		stop(s)
	}
	if !sameBin {
		if err := os.MkdirAll(installDir(), 0o755); err != nil {
			return err
		}
		tmp := dst + ".new"
		if err := os.WriteFile(tmp, newBin, 0o755); err != nil {
			return err
		}
		if err := os.Rename(tmp, dst); err != nil {
			return fmt.Errorf("replacing %s: %w", dst, err)
		}
	}
	if err := config.Save(configPath(), cfg); err != nil {
		return err
	}
	if !exists {
		s, err = m.CreateService(serviceName, dst, mgr.Config{
			DisplayName: "Cairnstone Agent",
			Description: "Reports which programs are in use, for the Cairnstone Web Filter. Never keystrokes or files.",
			StartType:   mgr.StartAutomatic,
		}, "service")
		if err != nil {
			return fmt.Errorf("creating the service: %w", err)
		}
		defer s.Close()
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
		}, 86400)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	fmt.Println("Cairnstone Agent installed and started.")
	return nil
}

func stop(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	for i := 0; err == nil && st.State != svc.Stopped && i < 40; i++ {
		time.Sleep(250 * time.Millisecond)
		st, err = s.Query()
	}
}

func uninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "also remove the settings and reports not yet sent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("run this as an administrator: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		stop(s)
		err = s.Delete()
		s.Close()
		if err != nil {
			return err
		}
	}
	_ = os.RemoveAll(installDir())
	if *purge {
		_ = os.RemoveAll(dataDir())
	}
	fmt.Println("Cairnstone Agent removed.")
	return nil
}
