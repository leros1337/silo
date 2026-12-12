//go:build windows

package main

import "golang.org/x/sys/windows"

// shortPath returns the 8.3 form of p ("C:\Users\JODOE~1\..."), or p when the
// volume keeps no short names. ssh's Match exec on Windows cannot run a
// quoted command, so paths with spaces need it.
func shortPath(p string) string {
	from, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(from, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	return windows.UTF16ToString(buf[:n])
}
