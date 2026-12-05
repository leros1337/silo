// Package peer identifies the local process on the other end of an agent
// connection, for display on the phone. Everything here is best effort: any
// failure yields less information, never an error.
package peer

import (
	"net"
	"path/filepath"
	"strings"

	"github.com/leros1337/silo/agent/internal/msg"
)

// maxParents bounds how far up the process tree Describe walks.
const maxParents = 4

type procInfo struct {
	pid, ppid  int
	name, path string
}

// FromConn returns the client process of an accepted agent connection, or nil
// if it cannot be determined.
func FromConn(c net.Conn) *msg.Process {
	if c == nil {
		return nil
	}
	pid, err := connPID(c)
	if err != nil || pid <= 0 {
		return nil
	}
	return Describe(pid)
}

// Describe returns the process and up to four ancestors (Chain[0] is the
// process itself).
func Describe(pid int) *msg.Process {
	lookup := newLookup()
	info, err := lookup(pid)
	if err != nil {
		return &msg.Process{PID: pid}
	}
	p := &msg.Process{PID: pid, Name: info.name, Path: info.path, Chain: []string{info.name}}
	seen := map[int]bool{pid: true}
	cur := info
	for range maxParents {
		if cur.ppid <= 1 || seen[cur.ppid] {
			break
		}
		parent, err := lookup(cur.ppid)
		if err != nil || parent.name == "" {
			break
		}
		seen[cur.ppid] = true
		p.Chain = append(p.Chain, parent.name)
		cur = parent
	}
	return p
}

// displayName prefers the executable basename (untruncated) over the kernel
// short name.
func displayName(path, short string) string {
	if path != "" {
		base := filepath.Base(strings.ReplaceAll(path, `\`, "/"))
		if base != "" && base != "." && base != "/" {
			return base
		}
	}
	return short
}
