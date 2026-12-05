//go:build darwin || linux

package listener

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "silol")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestListenCreatesPrivateSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "sub", "agent.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket stat %v %v", st, err)
	}
	dst, _ := os.Stat(filepath.Dir(path))
	if dst.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", dst.Mode().Perm())
	}
	if _, err := Listen(path); !errors.Is(err, ErrInUse) {
		t.Fatalf("second listen: %v", err)
	}
	go func() {
		c, _ := l.Accept()
		if c != nil {
			c.Close()
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestListenRemovesStaleSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("stale socket should still exist")
	}
	l2, err := Listen(path)
	if err != nil {
		t.Fatalf("stale: %v", err)
	}
	l2.Close()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket should be removed on close")
	}
}

func TestListenRefusesRegularFile(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	_ = os.WriteFile(path, []byte("x"), 0o600)
	if _, err := Listen(path); err == nil {
		t.Fatal("must not clobber a regular file")
	}
}

func TestListenRejectsOverlongPath(t *testing.T) {
	dir := shortDir(t)
	long := filepath.Join(dir, strings.Repeat("d", 120), "agent.sock")
	_, err := Listen(long)
	if !errors.Is(err, ErrPathTooLong) || !strings.Contains(err.Error(), "socket_path") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Dir(long)); !os.IsNotExist(err) {
		t.Fatal("nothing should be created for a rejected path")
	}
}

func TestListenNeverDeletesLiveSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "agent.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	before, _ := os.Lstat(path)
	if _, err := Listen(path); !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("got %v", err)
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("live socket was replaced or removed")
	}
}
