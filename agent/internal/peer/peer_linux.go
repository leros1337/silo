package peer

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func fdPID(fd int) (int, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return int(cred.Pid), nil
}

func newLookup() func(int) (procInfo, error) { return lookupLinux }

var errStat = errors.New("peer: bad /proc stat")

func lookupLinux(pid int) (procInfo, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return procInfo{}, err
	}
	// "pid (comm) state ppid ..."; comm may itself contain spaces or parens.
	s := string(stat)
	lp, rp := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if lp < 0 || rp < lp {
		return procInfo{}, errStat
	}
	fields := strings.Fields(s[rp+1:])
	if len(fields) < 2 {
		return procInfo{}, errStat
	}
	ppid, _ := strconv.Atoi(fields[1])
	path, _ := os.Readlink(dir + "/exe")
	path = strings.TrimSuffix(path, " (deleted)")
	return procInfo{pid: pid, ppid: ppid, name: displayName(path, s[lp+1:rp]), path: path}, nil
}
