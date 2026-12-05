//go:build darwin || linux

package peer

import (
	"errors"
	"net"
	"syscall"
)

var errNoFD = errors.New("peer: connection has no file descriptor")

func connPID(c net.Conn) (int, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, errNoFD
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var perr error
	if err := raw.Control(func(fd uintptr) { pid, perr = fdPID(int(fd)) }); err != nil {
		return 0, err
	}
	return pid, perr
}
