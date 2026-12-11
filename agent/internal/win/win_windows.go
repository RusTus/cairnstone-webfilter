//go:build windows

// Package win holds the Win32 calls: the window in front, idle time, the lock screen, user sessions, starting the
// watcher in a session, and file permissions. Everything through golang.org/x/sys/windows (no C compiler).
package win

import (
	"errors"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                   = windows.NewLazySystemDLL("user32.dll")
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	wtsapi32                 = windows.NewLazySystemDLL("wtsapi32.dll")
	procGetWindowTextW       = user32.NewProc("GetWindowTextW")
	procGetLastInputInfo     = user32.NewProc("GetLastInputInfo")
	procOpenInputDesktop     = user32.NewProc("OpenInputDesktop")
	procCloseDesktop         = user32.NewProc("CloseDesktop")
	procGetUserObjectInfoW   = user32.NewProc("GetUserObjectInformationW")
	procGetTickCount         = kernel32.NewProc("GetTickCount")
	procWTSQuerySessionInfoW = wtsapi32.NewProc("WTSQuerySessionInformationW")
)

// Foreground: the program and window title in front ("" when nothing is, e.g. the desktop on the lock screen).
func Foreground() (path, title string) {
	hwnd := windows.GetForegroundWindow()
	if hwnd == 0 {
		return "", ""
	}
	buf := make([]uint16, 512)
	n, _, _ := procGetWindowTextW.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	title = windows.UTF16ToString(buf[:n])
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil || pid == 0 {
		return "", title
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", title
	}
	defer windows.CloseHandle(h)
	name := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(name))
	if err := windows.QueryFullProcessImageName(h, 0, &name[0], &size); err != nil {
		return "", title
	}
	return windows.UTF16ToString(name[:size]), title
}

// Idle: time since the last keyboard or mouse input in this session.
func Idle() time.Duration {
	var li struct {
		size uint32
		time uint32
	}
	li.size = uint32(unsafe.Sizeof(li))
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&li))); r == 0 {
		return 0
	}
	now, _, _ := procGetTickCount.Call()
	return time.Duration(uint32(now)-li.time) * time.Millisecond
}

// Locked: the input desktop is not this user's ("Winlogon" while locked, or none at all while switched away).
func Locked() bool {
	const desktopReadObjects = 0x0001
	d, _, _ := procOpenInputDesktop.Call(0, 0, desktopReadObjects)
	if d == 0 {
		return true
	}
	defer procCloseDesktop.Call(d)
	buf := make([]uint16, 64)
	var need uint32
	const uoiName = 2
	r, _, _ := procGetUserObjectInfoW.Call(d, uoiName, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&need)))
	if r == 0 {
		return false
	}
	return windows.UTF16ToString(buf) != "Default"
}

// Sessions: the ids of sessions with someone signed in on the screen (active), console or Remote Desktop.
func Sessions() []uint32 {
	var infos *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &infos, &n); err != nil {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(infos)))
	const wtsActive = 0
	var out []uint32
	for _, s := range unsafe.Slice(infos, n) {
		if s.State == wtsActive && s.SessionID != 0 {
			out = append(out, s.SessionID)
		}
	}
	return out
}

func sessionString(id uint32, class uintptr) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInfoW.Call(0, uintptr(id), class, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

// SessionUser: DOMAIN\name of the person signed in to a session ("" when nobody is).
func SessionUser(id uint32) string {
	const wtsUserName, wtsDomainName = 5, 7
	u := sessionString(id, wtsUserName)
	if u == "" {
		return ""
	}
	if d := sessionString(id, wtsDomainName); d != "" {
		return d + `\` + u
	}
	return u
}

// Proc is a watcher started in a session: its process and what it writes.
type Proc struct {
	Handle windows.Handle
	Out    *os.File // the watcher's output (records, screenshots)
	In     *os.File // the watcher's input (settings from the service)
}

// Launch starts `exe args` as the user signed in to session `id`, on their desktop, without a window. Its output
// comes back through a pipe only this process holds.
func Launch(id uint32, exe, args string) (*Proc, error) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil {
		return nil, err
	}
	defer tok.Close()
	var r, w windows.Handle
	sa := windows.SecurityAttributes{InheritHandle: 1}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreatePipe(&r, &w, &sa, 0); err != nil {
		return nil, err
	}
	if err := windows.SetHandleInformation(r, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		windows.CloseHandle(r)
		windows.CloseHandle(w)
		return nil, err
	}
	var ir, iw windows.Handle
	if err := windows.CreatePipe(&ir, &iw, &sa, 0); err != nil {
		windows.CloseHandle(r)
		windows.CloseHandle(w)
		return nil, err
	}
	_ = windows.SetHandleInformation(iw, windows.HANDLE_FLAG_INHERIT, 0)
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		env = nil
	} else {
		defer windows.DestroyEnvironmentBlock(env)
	}
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	cmd, _ := windows.UTF16PtrFromString(windows.EscapeArg(exe) + " " + args)
	app, _ := windows.UTF16PtrFromString(exe)
	si := windows.StartupInfo{Desktop: desk, Flags: windows.STARTF_USESTDHANDLES, StdInput: ir, StdOutput: w, StdErr: w}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, true,
		windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW, env, nil, &si, &pi)
	windows.CloseHandle(w)
	windows.CloseHandle(ir)
	if err != nil {
		windows.CloseHandle(r)
		windows.CloseHandle(iw)
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	return &Proc{Handle: pi.Process, Out: os.NewFile(uintptr(r), "watcher"), In: os.NewFile(uintptr(iw), "watcher-in")}, nil
}

// Running: the process has not ended.
func (p *Proc) Running() bool {
	ev, err := windows.WaitForSingleObject(p.Handle, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

func (p *Proc) Stop() {
	_ = windows.TerminateProcess(p.Handle, 0)
	_ = windows.CloseHandle(p.Handle)
	_ = p.Out.Close()
	if p.In != nil {
		_ = p.In.Close()
	}
}

// Protect lets only SYSTEM and administrators into a folder (and what is made in it); nothing inherited.
func Protect(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("no DACL")
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
