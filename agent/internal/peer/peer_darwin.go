package peer

import (
	"bytes"
	"errors"

	"golang.org/x/sys/unix"
)

func fdPID(fd int) (int, error) {
	return unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
}

func newLookup() func(int) (procInfo, error) { return lookupDarwin }

func lookupDarwin(pid int) (procInfo, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return procInfo{}, err
	}
	if int(kp.Proc.P_pid) != pid {
		return procInfo{}, errors.New("peer: no such process")
	}
	short := unix.ByteSliceToString(kp.Proc.P_comm[:])
	path := execPath(pid)
	return procInfo{pid: pid, ppid: int(kp.Eproc.Ppid), name: displayName(path, short), path: path}, nil
}

// execPath reads kern.procargs2 (int32 argc, then the NUL-terminated exec
// path). It fails for other users' processes, which is fine.
func execPath(pid int) string {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(buf) < 5 {
		return ""
	}
	rest := buf[4:]
	if i := bytes.IndexByte(rest, 0); i > 0 {
		return string(rest[:i])
	}
	return ""
}
