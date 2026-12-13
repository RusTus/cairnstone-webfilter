//go:build darwin

package main

import (
	"errors"
	"image"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"cairnstone/agent/internal/mac"
	"cairnstone/agent/internal/report"
)

type macScreen struct{}

func (macScreen) Locked() bool                     { return mac.Locked() }
func (macScreen) Foreground() (path, title string) { return mac.Foreground() }
func (macScreen) Idle() time.Duration              { return mac.Idle() }
func (macScreen) Input() (report.Input, bool)      { return mac.Input() }
func (macScreen) ScreenOK() bool                   { return mac.ScreenOK() }
func (macScreen) AskScreen()                       { mac.AskScreen() }

// Capture needs the Screen Recording permission; without it the error says so.
func (macScreen) Capture(maxW int) (image.Image, error) {
	img, err := mac.Capture(maxW)
	if err != nil {
		return nil, err
	}
	return img, nil
}
func (macScreen) Notice(title, text string) {
	// a plain system dialog; the text is passed as an argument, never as script
	_ = exec.Command("/usr/bin/osascript", "-e", "on run argv", "-e",
		"display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"OK\"} default button 1 with icon note",
		"-e", "end run", title, strings.TrimSpace(text)).Run()
}

func newScreen() screen { return macScreen{} }

// watch is the LaunchAgent, one per signed-in person: it connects to the daemon's socket and sends what is in
// front. When the agent has been removed it ends with success, so launchd does not start it again; when the program
// has been updated it ends with an error, so launchd starts the new one.
func watch() error {
	exe, _ := os.Executable()
	first, _ := os.Stat(exe)
	for {
		st, err := os.Stat(exe)
		if err != nil {
			return nil // removed
		}
		if first != nil && !os.SameFile(first, st) {
			return errors.New("updated: starting the new program")
		}
		if _, err := os.Stat("/Library/LaunchAgents/" + watchLabel + ".plist"); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		c, err := net.Dial("unix", sockPath)
		if err != nil {
			time.Sleep(10 * time.Second) // the daemon is starting, or restarting after an update
			continue
		}
		_ = watchLoop(c, c, macScreen{})
		c.Close()
		time.Sleep(5 * time.Second)
	}
}
