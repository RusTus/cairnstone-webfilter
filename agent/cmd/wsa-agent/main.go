// wsa-agent: the Cairnstone Agent for Windows. One program, run in several ways:
//
//	wsa-agent install --box https://filter.example.com --token TOKEN   (as an administrator, e.g. a startup script)
//	wsa-agent uninstall [--purge]
//	wsa-agent service   (by Windows: the service; starts a watcher in every signed-in session)
//	wsa-agent watch     (by the service, as the signed-in user: what is in front, once a second)
//	wsa-agent shot [file.jpg]   (a test: one screenshot, as the screenshots the box may turn on)
//	wsa-agent verify FILE   (whether Windows accepts a program's signature, and who signed it)
//	wsa-agent update-finish (run by the service from a checked update: puts it in place)
//	wsa-agent version
//
// See docs/PLAN-AGENT.md. It never records keystrokes, the clipboard, files, the camera or the microphone.
package main

import (
	"fmt"
	"os"
)

// set by the build: -ldflags "-X main.version=..."
var version = "dev"

const usage = `Cairnstone Agent

  wsa-agent install --box https://filter.example.com --token TOKEN
  wsa-agent uninstall [--purge]
  wsa-agent verify FILE
  wsa-agent version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "install":
		exit(install(os.Args[2:]))
	case "uninstall":
		exit(uninstall(os.Args[2:]))
	case "service":
		exit(runService())
	case "watch":
		exit(watch())
	case "shot": // a test: one screenshot into a file
		exit(shotTest(os.Args[2:]))
	case "verify":
		exit(verifyCmd(os.Args[2:]))
	case "update-finish":
		exit(updateFinish())
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "wsa-agent:", err)
		os.Exit(1)
	}
}
