package peer

import (
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// connPID works for go-winio pipe connections, which expose Fd().
func connPID(c net.Conn) (int, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("peer: not a named pipe connection")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return 0, err
	}
	return int(pid), nil
}

type snapEntry struct {
	ppid int
	exe  string
}

// newLookup takes one toolhelp snapshot for parent ids / exe names and
// resolves full paths with QueryFullProcessImageNameW.
func newLookup() func(int) (procInfo, error) {
	procs := snapshot()
	return func(pid int) (procInfo, error) {
		e, ok := procs[pid]
		path := imagePath(pid)
		if !ok && path == "" {
			return procInfo{}, errors.New("peer: no such process")
		}
		return procInfo{pid: pid, ppid: e.ppid, name: displayName(path, e.exe), path: path}, nil
	}
}

func snapshot() map[int]snapEntry {
	out := map[int]snapEntry{}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(h)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(h, &pe); err == nil; err = windows.Process32Next(h, &pe) {
		out[int(pe.ProcessID)] = snapEntry{ppid: int(pe.ParentProcessID), exe: windows.UTF16ToString(pe.ExeFile[:])}
	}
	return out
}

func imagePath(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
