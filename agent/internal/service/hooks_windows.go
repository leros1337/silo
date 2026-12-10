package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/procattr"
	"github.com/leros1337/silo/agent/internal/userpath"
)

const (
	runKeyPath      = `Software\Microsoft\Windows\CurrentVersion\Run`
	envKeyPath      = `Environment`
	approvedKeyPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
)

// NewWinHooks returns the real Windows hooks for the agent pipe.
func NewWinHooks(pipe string) WinHooks { return &winHooks{pipe: pipe} }

type winHooks struct{ pipe string }

func setString(path, name, value string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, value)
}

func getString(path, name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

func deleteValue(path, name string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func (h *winHooks) SetRunValue(name, cmd string) error { return setString(runKeyPath, name, cmd) }
func (h *winHooks) DeleteRunValue(name string) error   { return deleteValue(runKeyPath, name) }
func (h *winHooks) GetRunValue(name string) (string, bool, error) {
	return getString(runKeyPath, name)
}
func (h *winHooks) GetUserEnv(name string) (string, bool, error) { return getString(envKeyPath, name) }
func (h *winHooks) SetUserEnv(name, value string) error          { return setString(envKeyPath, name, value) }
func (h *winHooks) DeleteUserEnv(name string) error              { return deleteValue(envKeyPath, name) }

// BroadcastEnvChange tells Explorer to reload the user environment.
func (h *winHooks) BroadcastEnvChange() { userpath.BroadcastEnvChange() }

// StartupApproved reads the 12-byte REG_BINARY Explorer keeps per Run value:
// the first byte is even (0x02, 0x06) when enabled and odd (0x03, 0x07) when
// the user disabled it in Task Manager or Settings.
func (h *winHooks) StartupApproved(name string) (enabled, known bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, approvedKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return true, false
	}
	defer k.Close()
	b, _, err := k.GetBinaryValue(name)
	if err != nil || len(b) == 0 {
		return true, false
	}
	return b[0]&1 == 0, true
}

func (h *winHooks) FileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func (h *winHooks) AgentRunning() bool {
	c, err := listener.Dial(h.pipe, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// StopAgent terminates the process serving the pipe, but only if it is a
// silo-agent binary (never the OpenSSH agent service or anything else).
func (h *winHooks) StopAgent() error {
	c, err := listener.Dial(h.pipe, time.Second)
	if err != nil {
		return nil // nothing running
	}
	defer c.Close()
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("pipe connection has no handle")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return fmt.Errorf("GetNamedPipeServerProcessId: %w", err)
	}
	p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("OpenProcess %d: %w", pid, err)
	}
	defer windows.CloseHandle(p)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(p, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("QueryFullProcessImageName %d: %w", pid, err)
	}
	image := windows.UTF16ToString(buf[:n])
	if base := strings.ToLower(filepath.Base(image)); !strings.HasPrefix(base, "silo-agent") {
		return fmt.Errorf("%s is served by %s (pid %d), not silo-agent; not stopping it", h.pipe, image, pid)
	}
	return windows.TerminateProcess(p, 0)
}

// StartDetached launches the agent without a console and detached from this
// process, so it survives the terminal closing.
func (h *winHooks) StartDetached(exe string, args []string) error {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// noConsoleSession is what WTSGetActiveConsoleSessionId returns while no
// session is attached to the physical console.
const noConsoleSession = 0xFFFFFFFF

// SessionState compares this process's session with the active console
// session. Outside it (Win32-OpenSSH runs in session 0), it reports whether
// this user has an interactive session (active or disconnected) to start
// the agent in.
func (h *winHooks) SessionState() (inConsole, signedIn bool) {
	console := windows.WTSGetActiveConsoleSessionId()
	var mine uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &mine); err != nil {
		return true, true // cannot tell: start it as before
	}
	if console != noConsoleSession && mine == console {
		return true, true
	}
	return false, userHasInteractiveSession()
}

var (
	modwtsapi32                     = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = modwtsapi32.NewProc("WTSQuerySessionInformationW")
)

const (
	wtsUserName   = 5
	wtsDomainName = 7
)

// wtsString reads one WTS_INFO_CLASS string of a session.
func wtsString(session uint32, class uint32) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0 /* WTS_CURRENT_SERVER_HANDLE */, uintptr(session), uintptr(class),
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

// userHasInteractiveSession reports whether the user running this process
// is signed in to an interactive (non-zero, active or disconnected) session.
func userHasInteractiveSession() bool {
	me, err := user.Current()
	if err != nil {
		return false
	}
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil {
		return false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
	for _, s := range unsafe.Slice(sessions, count) {
		if s.SessionID == 0 || (s.State != windows.WTSActive && s.State != windows.WTSDisconnected) {
			continue
		}
		name := wtsString(s.SessionID, wtsUserName)
		if name == "" {
			continue
		}
		if strings.EqualFold(wtsString(s.SessionID, wtsDomainName)+`\`+name, me.Username) {
			return true
		}
	}
	return false
}

// Schtasks runs schtasks.exe without a console window.
func (h *winHooks) Schtasks(args ...string) ([]byte, error) {
	return procattr.HideConsole(exec.Command("schtasks.exe", args...)).CombinedOutput()
}
