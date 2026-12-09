package procattr

import (
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestHideConsoleSetsNoWindow(t *testing.T) {
	cmd := HideConsole(exec.Command("tailscale", "status"))
	if a := cmd.SysProcAttr; a == nil || !a.HideWindow || a.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatalf("SysProcAttr = %+v, want HideWindow and CREATE_NO_WINDOW", a)
	}
}

func TestHideConsoleKeepsExistingFlags(t *testing.T) {
	cmd := exec.Command("x")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	HideConsole(cmd)
	if cmd.SysProcAttr.CreationFlags&windows.CREATE_NEW_PROCESS_GROUP == 0 {
		t.Fatalf("lost CREATE_NEW_PROCESS_GROUP: %#x", cmd.SysProcAttr.CreationFlags)
	}
}
