//go:build !windows

package listener

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Listen opens a unix socket at path. The parent directory is created with
// mode 0700, a stale socket left by a dead agent is removed, and the socket is
// chmod 0600. The socket file is removed when the listener closes.
func Listen(path string) (net.Listener, error) {
	if max := maxSocketPath(); len(path) > max {
		return nil, fmt.Errorf("%w: %d bytes, the limit on %s is %d; set a shorter socket_path in config.json (e.g. ~/.silo/agent.sock): %s",
			ErrPathTooLong, len(path), runtime.GOOS, max, path)
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("listener: %s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, 500*time.Millisecond); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("%w (an agent is answering on %s)", ErrInUse, path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// maxSocketPath is the longest usable sun_path: 104 bytes including the NUL
// on darwin / BSD, 108 on Linux (Go accepts an unterminated full buffer there).
func maxSocketPath() int {
	if runtime.GOOS == "linux" {
		return 108
	}
	return 103
}

// Dial connects to a running agent socket (used by `silo-agent status`).
func Dial(path string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", path, timeout)
}
