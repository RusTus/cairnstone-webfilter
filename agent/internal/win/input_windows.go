//go:build windows

package win

import (
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"

	"cairnstone/agent/internal/report"
)

// Keyboard and mouse input, as counts only, through Windows' raw input on a hidden message-only window: nothing is
// hooked into other programs, and which keys were pressed is never kept. Input made by a program (SendInput, as a
// jiggler program uses) comes with no device, and is counted apart.

var (
	procRegisterClassExW        = user32.NewProc("RegisterClassExW")
	procCreateWindowExW         = user32.NewProc("CreateWindowExW")
	procDefWindowProcW          = user32.NewProc("DefWindowProcW")
	procGetMessageW             = user32.NewProc("GetMessageW")
	procDispatchMessageW        = user32.NewProc("DispatchMessageW")
	procRegisterRawInputDevices = user32.NewProc("RegisterRawInputDevices")
	procGetRawInputData         = user32.NewProc("GetRawInputData")
	procGetModuleHandleW        = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmInput         = 0x00FF
	ridInput        = 0x10000003
	rimTypeMouse    = 0
	rimTypeKeybd    = 1
	ridevInputSink  = 0x00000100
	riKeyBreak      = 0x01
	smRemoteSession = 0x1000                                     // GetSystemMetrics: this session is shown through Remote Desktop
	mouseDowns      = 0x0001 | 0x0004 | 0x0010 | 0x0040 | 0x0100 // left, right, middle, X1, X2 pressed
	mouseWheels     = 0x0400 | 0x0800                            // wheel, horizontal wheel
)

type rawHeader struct {
	typ    uint32
	size   uint32
	device uintptr
	wparam uintptr
}

type rawDevice struct {
	usagePage uint16
	usage     uint16
	flags     uint32
	target    uintptr
}

type wndClassEx struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   uintptr
	icon       uintptr
	cursor     uintptr
	background uintptr
	menuName   *uint16
	className  *uint16
	iconSm     uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wparam  uintptr
	lparam  uintptr
	time    uint32
	pt      [2]int32
	private uint32
}

var input struct {
	once                               sync.Once
	ok                                 atomic.Bool
	keys, clicks, scrolls, moved, made atomic.Int64
	held                               uint16 // the make code last pressed (a held key repeats: counted once)
}

// Input returns the input since the last call, and false when raw input could not be set up (the counts then
// say nothing). The first call starts it.
func Input() (report.Input, bool) {
	input.once.Do(func() {
		ready := make(chan bool, 1)
		go rawLoop(ready)
		input.ok.Store(<-ready)
	})
	if !input.ok.Load() {
		return report.Input{}, false
	}
	return report.Input{
		Keys:    int(input.keys.Swap(0)),
		Clicks:  int(input.clicks.Swap(0)),
		Scrolls: int(input.scrolls.Swap(0)),
		Moved:   input.moved.Swap(0) > 0,
		Made:    int(input.made.Swap(0)),
		Remote:  metric(smRemoteSession) != 0,
	}, true
}

func rawLoop(ready chan<- bool) {
	runtime.LockOSThread() // the window and its messages belong to this thread
	inst, _, _ := procGetModuleHandleW.Call(0)
	name, _ := windows.UTF16PtrFromString("CairnstoneAgentInput")
	wc := wndClassEx{wndProc: windows.NewCallback(rawProc), instance: inst, className: name}
	wc.size = uint32(unsafe.Sizeof(wc))
	if r, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		ready <- false
		return
	}
	const hwndMessage = ^uintptr(2) // HWND_MESSAGE (-3): a window that is never shown
	hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(name)), 0, 0, 0, 0, 0, 0, hwndMessage, 0, inst, 0)
	if hwnd == 0 {
		ready <- false
		return
	}
	devs := []rawDevice{
		{usagePage: 1, usage: 2, flags: ridevInputSink, target: hwnd}, // mouse
		{usagePage: 1, usage: 6, flags: ridevInputSink, target: hwnd}, // keyboard
	}
	if r, _, _ := procRegisterRawInputDevices.Call(uintptr(unsafe.Pointer(&devs[0])), uintptr(len(devs)),
		unsafe.Sizeof(devs[0])); r == 0 {
		ready <- false
		return
	}
	ready <- true
	var m winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			input.ok.Store(false)
			return
		}
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func rawProc(hwnd, msg, wparam, lparam uintptr) uintptr {
	if msg == wmInput {
		rawInput(lparam)
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wparam, lparam)
	return r
}

func rawInput(h uintptr) {
	var buf [128]byte
	size := uint32(len(buf))
	hs := unsafe.Sizeof(rawHeader{})
	if r, _, _ := procGetRawInputData.Call(h, ridInput, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
		hs); int32(r) <= 0 || uintptr(r) < hs+16 {
		return
	}
	hd := (*rawHeader)(unsafe.Pointer(&buf[0]))
	d := buf[hs:]
	made := hd.device == 0 // made by a program, not from a keyboard or mouse
	switch hd.typ {
	case rimTypeMouse:
		flags := *(*uint16)(unsafe.Pointer(&d[4]))
		dx, dy := *(*int32)(unsafe.Pointer(&d[12])), *(*int32)(unsafe.Pointer(&d[16]))
		any := flags&(mouseDowns|mouseWheels) != 0 || dx != 0 || dy != 0
		switch {
		case made:
			if any {
				input.made.Add(1)
			}
		case flags&mouseDowns != 0:
			input.clicks.Add(1)
		case flags&mouseWheels != 0:
			input.scrolls.Add(1)
		}
		if !made && (dx != 0 || dy != 0) {
			input.moved.Add(1)
		}
	case rimTypeKeybd:
		code, flags := *(*uint16)(unsafe.Pointer(&d[0])), *(*uint16)(unsafe.Pointer(&d[2]))
		if flags&riKeyBreak != 0 { // let go
			if input.held == code {
				input.held = 0
			}
			return
		}
		if input.held == code && code != 0 { // held down: Windows repeats it
			return
		}
		input.held = code
		if made {
			input.made.Add(1)
		} else {
			input.keys.Add(1)
		}
	}
}
