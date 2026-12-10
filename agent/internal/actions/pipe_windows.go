package actions

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// overlappedPipe is a one-way named pipe: our end, and the child's end opened
// for overlapped I/O, which Win32-OpenSSH needs. With an anonymous pipe it
// blocks its whole event loop on a stdin read, and never exits after closing
// stdout. childReads is the direction: the child reads (its stdin) or writes.
func overlappedPipe(childReads bool) (ours, child *os.File, err error) {
	var b [12]byte
	_, _ = rand.Read(b[:])
	name, err := windows.UTF16PtrFromString(`\\.\pipe\silo-io-` + hex.EncodeToString(b[:]))
	if err != nil {
		return nil, nil, err
	}
	access, childAccess := uint32(windows.PIPE_ACCESS_INBOUND), uint32(windows.GENERIC_WRITE)
	if childReads {
		access, childAccess = windows.PIPE_ACCESS_OUTBOUND, windows.GENERIC_READ
	}
	srv, err := windows.CreateNamedPipe(name, access|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 64<<10, 64<<10, 0, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("actions: pipe: %w", err)
	}
	cli, err := windows.CreateFile(name, childAccess, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		_ = windows.CloseHandle(srv)
		return nil, nil, fmt.Errorf("actions: pipe: %w", err)
	}
	if err := windows.ConnectNamedPipe(srv, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
		_ = windows.CloseHandle(srv)
		_ = windows.CloseHandle(cli)
		return nil, nil, fmt.Errorf("actions: pipe: %w", err)
	}
	return os.NewFile(uintptr(srv), "silo-io"), os.NewFile(uintptr(cli), "silo-io-child"), nil
}
