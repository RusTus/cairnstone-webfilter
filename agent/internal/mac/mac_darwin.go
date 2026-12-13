//go:build darwin && cgo

// Package mac holds the macOS calls the watcher makes: the program in front, idle time and the lock screen once a
// second (none needs a permission), and, with the person's Screen Recording permission, window titles (macOS hides
// them otherwise) and screenshots. Plain C through cgo (CoreGraphics, CoreFoundation, libproc).
package mac

/*
#cgo LDFLAGS: -framework CoreGraphics -framework CoreFoundation
#include <CoreGraphics/CoreGraphics.h>
#include <CoreFoundation/CoreFoundation.h>
#include <libproc.h>
#include <dlfcn.h>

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
// screen_ok: the Screen Recording permission is on for this program (asks nothing).
static int screen_ok(void) { return CGPreflightScreenCaptureAccess() ? 1 : 0; }

// screen_ask: asks macOS to show the person the Screen Recording request (once; after that, only System Settings).
static void screen_ask(void) { CGRequestScreenCaptureAccess(); }

// screens: the union of every active display, in global coordinates (points, origin top left).
static int screens(double *x, double *y, double *w, double *h) {
	CGDirectDisplayID ids[16];
	uint32_t n = 0;
	if (CGGetActiveDisplayList(16, ids, &n) != kCGErrorSuccess || n == 0) return 0;
	CGRect u = CGDisplayBounds(ids[0]);
	for (uint32_t i = 1; i < n; i++) u = CGRectUnion(u, CGDisplayBounds(ids[i]));
	*x = u.origin.x; *y = u.origin.y; *w = u.size.width; *h = u.size.height;
	return (int)n;
}

typedef CGImageRef (*display_image_fn)(CGDirectDisplayID);

// capture: every display drawn where it sits, scaled into buf (tw x th, RGBA). The display call is looked up at run
// time: newer SDKs mark it for ScreenCaptureKit, but macOS still answers it. Returns the displays drawn, or below 0.
static int capture(unsigned char *buf, int tw, int th, double ux, double uy, double uw, double uh) {
	display_image_fn create = (display_image_fn)dlsym(RTLD_DEFAULT, "CGDisplayCreateImage");
	if (create == NULL) return -1;
	CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
	CGContextRef ctx = CGBitmapContextCreate(buf, tw, th, 8, (size_t)tw * 4, cs,
		kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
	CGColorSpaceRelease(cs);
	if (ctx == NULL) return -2;
	CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
	CGDirectDisplayID ids[16];
	uint32_t n = 0;
	int done = 0;
	double sx = tw / uw, sy = th / uh;
	if (CGGetActiveDisplayList(16, ids, &n) == kCGErrorSuccess) {
		for (uint32_t i = 0; i < n; i++) {
			CGImageRef img = create(ids[i]);
			if (img == NULL) continue;
			CGRect b = CGDisplayBounds(ids[i]);
			// global coordinates run downwards; the bitmap's run upwards
			CGRect r = CGRectMake((b.origin.x - ux) * sx, (uh - (b.origin.y - uy) - b.size.height) * sy,
				b.size.width * sx, b.size.height * sy);
			CGContextDrawImage(ctx, r, img);
			CGImageRelease(img);
			done++;
		}
	}
	CGContextRelease(ctx);
	return done;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"image"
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

// ErrNoPermission: the person has not given the Screen Recording permission (System Settings, Privacy & Security).
var ErrNoPermission = errors.New("no Screen Recording permission (System Settings, Privacy & Security, Screen Recording)")

// ScreenOK: the Screen Recording permission is on for this program.
func ScreenOK() bool { return C.screen_ok() != 0 }

// AskScreen shows the person macOS's Screen Recording request (macOS shows it once per program).
func AskScreen() { C.screen_ask() }

// Capture takes every display as one picture, scaled down to at most maxW pixels wide. Never without the
// permission: macOS would then give the desktop picture alone, which tells nothing.
func Capture(maxW int) (*image.RGBA, error) {
	if !ScreenOK() {
		return nil, ErrNoPermission
	}
	var x, y, w, h C.double
	if C.screens(&x, &y, &w, &h) == 0 || w <= 0 || h <= 0 {
		return nil, errors.New("no screen to capture")
	}
	// points, not pixels: a Retina screen is drawn at half its pixels, still sharp enough at this width
	tw, th := int(w), int(h)
	if tw > maxW {
		tw, th = maxW, int(float64(h)*float64(maxW)/float64(w))
	}
	img := image.NewRGBA(image.Rect(0, 0, tw, th))
	n := C.capture((*C.uchar)(unsafe.Pointer(&img.Pix[0])), C.int(tw), C.int(th), x, y, w, h)
	if n <= 0 {
		return nil, fmt.Errorf("the screen could not be captured (%d)", int(n))
	}
	for i := 3; i < len(img.Pix); i += 4 { // the gaps between screens: black, not see-through
		img.Pix[i] = 255
	}
	return img, nil
}
