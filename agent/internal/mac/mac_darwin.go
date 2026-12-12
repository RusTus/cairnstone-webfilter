//go:build darwin && cgo

// Package mac holds the macOS calls the watcher makes once a second: the program in front, idle time and the lock
// screen. Plain C through cgo (CoreGraphics, CoreFoundation, libproc); none of them needs a permission. The window
// title comes only when the person has given the Screen Recording permission (macOS hides it otherwise).
package mac

/*
#cgo LDFLAGS: -framework CoreGraphics -framework CoreFoundation
#include <CoreGraphics/CoreGraphics.h>
#include <CoreFoundation/CoreFoundation.h>
#include <libproc.h>

// front_pid: the process owning the frontmost normal window (layer 0; the menu bar, the Dock and floating panels
// are above it), or -1 when there is none. Its title goes into title when macOS gives it.
static int front_pid(char *title, int tlen) {
	title[0] = 0;
	CFArrayRef list = CGWindowListCopyWindowInfo(
		kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements, kCGNullWindowID);
	if (list == NULL) return -1;
	int pid = -1;
	CFIndex n = CFArrayGetCount(list);
	for (CFIndex i = 0; i < n; i++) {
		CFDictionaryRef w = (CFDictionaryRef)CFArrayGetValueAtIndex(list, i);
		int layer = -1, p = -1;
		CFNumberRef l = (CFNumberRef)CFDictionaryGetValue(w, kCGWindowLayer);
		if (l == NULL || !CFNumberGetValue(l, kCFNumberIntType, &layer) || layer != 0) continue;
		CFNumberRef o = (CFNumberRef)CFDictionaryGetValue(w, kCGWindowOwnerPID);
		if (o == NULL || !CFNumberGetValue(o, kCFNumberIntType, &p) || p <= 0) continue;
		pid = p;
		CFStringRef name = (CFStringRef)CFDictionaryGetValue(w, kCGWindowName);
		if (name != NULL && !CFStringGetCString(name, title, tlen, kCFStringEncodingUTF8)) title[0] = 0;
		break;
	}
	CFRelease(list);
	return pid;
}

static int pid_path(int pid, char *buf, unsigned int len) {
	return proc_pidpath(pid, buf, len);
}

static double idle_seconds(void) {
	return CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType);
}

// screen_locked: the lock screen is up, or this person's session is not the one on the screen (fast user
// switching), or there is no screen session at all.
static int screen_locked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (d == NULL) return 1;
	int locked = 0;
	CFBooleanRef b = (CFBooleanRef)CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	if (b != NULL && CFBooleanGetValue(b)) locked = 1;
	CFBooleanRef on = (CFBooleanRef)CFDictionaryGetValue(d, kCGSessionOnConsoleKey);
	if (on != NULL && !CFBooleanGetValue(on)) locked = 1;
	CFRelease(d);
	return locked;
}
*/
import "C"

import (
	"time"
	"unsafe"

	"cairnstone/agent/internal/report"
)

// Foreground: the app in front (its .app bundle, or the program's own path when it has none) and the window title
// ("" without the Screen Recording permission).
func Foreground() (path, title string) {
	tb := make([]byte, 1024)
	pid := C.front_pid((*C.char)(unsafe.Pointer(&tb[0])), C.int(len(tb)))
	title = C.GoString((*C.char)(unsafe.Pointer(&tb[0])))
	if pid <= 0 {
		return "", title
	}
	pb := make([]byte, 4096) // PROC_PIDPATHINFO_MAXSIZE
	n := C.pid_path(pid, (*C.char)(unsafe.Pointer(&pb[0])), C.uint(len(pb)))
	if n <= 0 {
		return "", title
	}
	return report.MacBundle(string(pb[:n])), title
}

// Idle: time since the last keyboard or mouse input in this session.
func Idle() time.Duration {
	return time.Duration(float64(C.idle_seconds()) * float64(time.Second))
}

// Locked: the lock screen is up, or this session is not on the screen.
func Locked() bool { return C.screen_locked() != 0 }
