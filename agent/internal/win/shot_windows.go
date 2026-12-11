//go:build windows

package win

import (
	"errors"
	"image"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	gdi32                  = windows.NewLazySystemDLL("gdi32.dll")
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procGetSystemMetrics   = user32.NewProc("GetSystemMetrics")
	procMessageBoxW        = user32.NewProc("MessageBoxW")
	procSetDpiAwarenessCtx = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procSetStretchBltMode  = gdi32.NewProc("SetStretchBltMode")
	procStretchBlt         = gdi32.NewProc("StretchBlt")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
	errNoScreen            = errors.New("no screen to capture")
)

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

func metric(i uintptr) int {
	v, _, _ := procGetSystemMetrics.Call(i)
	return int(int32(v))
}

// DPIAware makes this process see the screens at their real size (else a scaled screen is captured in part).
func DPIAware() {
	if procSetDpiAwarenessCtx.Find() == nil {
		const perMonitorV2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
		if r, _, _ := procSetDpiAwarenessCtx.Call(perMonitorV2); r != 0 {
			return
		}
	}
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
}

// Capture takes all the screens of this session as one picture, scaled down to at most maxW pixels wide.
func Capture(maxW int) (*image.RGBA, error) {
	x, y, w, h := metric(76), metric(77), metric(78), metric(79) // the virtual screen: every monitor
	if w <= 0 || h <= 0 {
		return nil, errNoScreen
	}
	tw, th := w, h
	if tw > maxW {
		tw, th = maxW, h*maxW/w
	}
	src, _, _ := procGetDC.Call(0)
	if src == 0 {
		return nil, errNoScreen
	}
	defer procReleaseDC.Call(0, src)
	mem, _, _ := procCreateCompatibleDC.Call(src)
	if mem == 0 {
		return nil, errors.New("CreateCompatibleDC failed")
	}
	defer procDeleteDC.Call(mem)
	bi := bitmapInfoHeader{Size: uint32(unsafe.Sizeof(bitmapInfoHeader{})), Width: int32(tw), Height: -int32(th), Planes: 1, BitCount: 32}
	var bits unsafe.Pointer
	bmp, _, _ := procCreateDIBSection.Call(src, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		return nil, errors.New("CreateDIBSection failed")
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(mem, bmp)
	defer procSelectObject.Call(mem, old)
	_, _, _ = procSetStretchBltMode.Call(mem, 4) // HALFTONE: a readable small picture
	const srcCopy, captureBlt = 0x00CC0020, 0x40000000
	ok, _, err := procStretchBlt.Call(mem, 0, 0, uintptr(tw), uintptr(th), src, uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		srcCopy|captureBlt)
	if ok == 0 {
		return nil, err
	}
	n := tw * th * 4
	buf := unsafe.Slice((*byte)(bits), n)
	img := image.NewRGBA(image.Rect(0, 0, tw, th))
	for i := 0; i < n; i += 4 { // BGRA -> RGBA
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = buf[i+2], buf[i+1], buf[i], 255
	}
	return img, nil
}

// Notice shows a message to the person signed in (blocks until they close it).
func Notice(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	const flags = 0x40 | 0x10000 | 0x40000 // MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
}
