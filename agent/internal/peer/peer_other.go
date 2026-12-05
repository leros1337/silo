//go:build !darwin && !linux && !windows

package peer

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("peer: unsupported platform")

func connPID(net.Conn) (int, error) { return 0, errUnsupported }

func newLookup() func(int) (procInfo, error) {
	return func(int) (procInfo, error) { return procInfo{}, errUnsupported }
}
