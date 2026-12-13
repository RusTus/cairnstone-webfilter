//go:build windows

package main

import (
	"image"
	"os"
	"time"

	"cairnstone/agent/internal/report"
	"cairnstone/agent/internal/win"
)

type winScreen struct{}

func (winScreen) Locked() bool                     { return win.Locked() }
func (winScreen) Foreground() (path, title string) { return win.Foreground() }
func (winScreen) Idle() time.Duration              { return win.Idle() }
func (winScreen) Input() (report.Input, bool)      { return win.Input() }
func (winScreen) Notice(title, text string)        { win.Notice(title, text) }
func (winScreen) Capture(maxW int) (image.Image, error) {
	img, err := win.Capture(maxW)
	if err != nil {
		return nil, err
	}
	return img, nil
}

func newScreen() screen {
	win.DPIAware()
	return winScreen{}
}

// watch runs in the user's session, started by the service as the user; its input and output are pipes only the
// service holds. It stops when the service stops reading.
func watch() error {
	return watchLoop(os.Stdin, os.Stdout, newScreen())
}
