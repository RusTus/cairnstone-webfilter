//go:build darwin && !cgo

// Without cgo (a check build from another system, go vet): the calls see nothing. The real build uses cgo.
package mac

import "time"

func Foreground() (path, title string) { return "", "" }
func Idle() time.Duration              { return 0 }
func Locked() bool                     { return true }
