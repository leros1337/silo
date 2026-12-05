package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/leros1337/silo/agent/internal/listener"
)

const (
	runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	envKeyPath = `Environment`
)

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimeoutW = user32.NewProc("SendMessageTimeoutW")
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

// BroadcastEnvChange tells Explorer (and other top-level windows) to reload
// the user environment.
func (h *winHooks) BroadcastEnvChange() {
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001A
		smtoAbortIfHung = 0x0002
	)
	env, _ := windows.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(hwndBroadcast, wmSettingChange, 0,
		uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 5000, uintptr(unsafe.Pointer(&result)))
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
