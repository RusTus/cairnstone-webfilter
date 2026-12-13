//go:build darwin && !cgo

// Without cgo (a check build from another system, go vet): the calls see nothing. The real build uses cgo.
package mac

import (
	"errors"
	"image"
	"time"

	"cairnstone/agent/internal/report"
)

var ErrNoPermission = errors.New("no Screen Recording permission")

func Foreground() (path, title string) { return "", "" }
func Idle() time.Duration              { return 0 }
func Locked() bool                     { return true }
func ScreenOK() bool                   { return false }
func AskScreen()                       {}
func Capture(int) (*image.RGBA, error) { return nil, ErrNoPermission }
func Input() (report.Input, bool)      { return report.Input{}, false }
