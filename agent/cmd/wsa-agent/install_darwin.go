//go:build darwin

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"cairnstone/agent/internal/config"
)

func daemonPlist() string { return "/Library/LaunchDaemons/" + daemonLabel + ".plist" }
func agentPlist() string  { return "/Library/LaunchAgents/" + watchLabel + ".plist" }

const plistHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`

func daemonXML(exe string) string {
	return plistHead + `	<key>Label</key><string>` + daemonLabel + `</string>
	<key>ProgramArguments</key><array><string>` + exe + `</string><string>service</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ThrottleInterval</key><integer>10</integer>
</dict>
</plist>
`
}

func agentXML(exe string) string {
	return plistHead + `	<key>Label</key><string>` + watchLabel + `</string>
	<key>ProgramArguments</key><array><string>` + exe + `</string><string>watch</string></array>
	<key>LimitLoadToSessionType</key><string>Aqua</string>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ProcessType</key><string>Interactive</string>
	<key>ThrottleInterval</key><integer>10</integer>
</dict>
</plist>
`
}

// guiUsers: the people signed in at a screen now (each has a loginwindow), so the watcher starts for them at once
// rather than at their next sign-in.
func guiUsers() []int {
	out, err := exec.Command("/bin/ps", "-axo", "uid=,comm=").Output()
	if err != nil {
		return nil
	}
	seen := map[int]bool{}
	var uids []int
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 || !strings.HasSuffix(f[len(f)-1], "/loginwindow") {
			continue
		}
		if uid, err := strconv.Atoi(f[0]); err == nil && uid >= 500 && !seen[uid] {
			seen[uid] = true
			uids = append(uids, uid)
		}
	}
	return uids
}

func launchctl(args ...string) error {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeRoot(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chown(tmp, 0, 0); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// install copies the program to /Library/Cairnstone/Agent, writes the settings (readable by root only), and starts
// the LaunchDaemon and, for everyone signed in now, the LaunchAgent. Safe to run again (it updates in place).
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
	if os.Geteuid() != 0 {
		return errors.New("run it with sudo")
	}
	dd := dataDir()
	if err := os.MkdirAll(dd, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dd, 0o700); err != nil {
		return err
	}
	cfg, _ := config.Load(configPath())
	if cfg.Box != b {
		cfg.ID, cfg.Key = "", "" // another box: enrol there
	}
	cfg.Box, cfg.Token = b, strings.TrimSpace(*token)

	self, err := os.Executable()
	if err != nil {
		return err
	}
	dst := filepath.Join(installDir(), "wsa-agent")
	newBin, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	oldBin, _ := os.ReadFile(dst)

	users := guiUsers()
	for _, uid := range users {
		_ = launchctl("bootout", fmt.Sprintf("gui/%d/%s", uid, watchLabel))
	}
	_ = launchctl("bootout", "system/"+daemonLabel)
	if !bytes.Equal(newBin, oldBin) {
		if err := os.MkdirAll(installDir(), 0o755); err != nil {
			return err
		}
		if err := writeRoot(dst, newBin, 0o755); err != nil {
			return fmt.Errorf("putting the program in place: %w", err)
		}
	}
	if err := config.Save(configPath(), cfg); err != nil {
		return err
	}
	if err := writeRoot(daemonPlist(), []byte(daemonXML(dst)), 0o644); err != nil {
		return err
	}
	if err := writeRoot(agentPlist(), []byte(agentXML(dst)), 0o644); err != nil {
		return err
	}
	if err := launchctl("bootstrap", "system", daemonPlist()); err != nil {
		return fmt.Errorf("starting the agent: %w", err)
	}
	for _, uid := range users {
		if err := launchctl("bootstrap", fmt.Sprintf("gui/%d", uid), agentPlist()); err != nil {
			fmt.Printf("The watcher starts for user %d at their next sign-in (%v).\n", uid, err)
		}
	}
	fmt.Println("Cairnstone Agent installed and started.")
	return nil
}

func uninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "also remove the settings and reports not yet sent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("run it with sudo")
	}
	// the files first: a watcher that finds them gone ends for good
	_ = os.Remove(agentPlist())
	_ = os.Remove(daemonPlist())
	for _, uid := range guiUsers() {
		_ = launchctl("bootout", fmt.Sprintf("gui/%d/%s", uid, watchLabel))
	}
	_ = launchctl("bootout", "system/"+daemonLabel)
	_ = os.RemoveAll(installDir())
	_ = os.Remove(filepath.Dir(installDir())) // /Library/Cairnstone, when empty
	_ = os.Remove(sockPath)
	if *purge {
		_ = os.RemoveAll(dataDir())
		_ = os.Remove(filepath.Dir(dataDir()))
	}
	fmt.Println("Cairnstone Agent removed.")
	return nil
}

// Signed updates come with Mac part 2 (our own fixed certificate); until then the box offers a Mac none.
func verifyCmd([]string) error {
	return errors.New("on a Mac: codesign -dv /Library/Cairnstone/Agent/wsa-agent")
}
func updateFinish() error { return errors.New("not on a Mac yet") }
