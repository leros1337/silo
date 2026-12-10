package peer

import "net"

// maxAncestry bounds how far DescendsFrom walks up the process tree.
const maxAncestry = 16

// ConnPID returns the process id of the client on an accepted agent
// connection (unix socket or Windows named pipe).
func ConnPID(c net.Conn) (int, error) { return connPID(c) }

// DescendsFrom reports whether pid is ancestor itself or one of its
// descendants. Unknown processes and pids ≤ 0 never match.
func DescendsFrom(pid, ancestor int) bool {
	if pid <= 0 || ancestor <= 0 {
		return false
	}
	if pid == ancestor {
		return true
	}
	lookup := newLookup()
	cur := pid
	for range maxAncestry {
		info, err := lookup(cur)
		if err != nil || info.ppid <= 0 || info.ppid == cur {
			return false
		}
		if info.ppid == ancestor {
			return true
		}
		cur = info.ppid
	}
	return false
}
