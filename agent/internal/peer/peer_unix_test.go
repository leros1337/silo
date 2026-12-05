//go:build darwin || linux

package peer

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFromUnixConnIdentifiesThisProcess(t *testing.T) {
	dir, err := os.MkdirTemp("", "silopeer")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := net.Dial("unix", l.Addr().String())
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	p := FromConn(c)
	if p == nil {
		t.Fatal("no process info")
	}
	if p.PID != os.Getpid() {
		t.Fatalf("pid %d, want %d", p.PID, os.Getpid())
	}
	exe, _ := os.Executable()
	if p.Path == "" || !strings.HasPrefix(filepath.Base(exe), p.Name[:min(len(p.Name), 15)]) {
		t.Fatalf("name %q path %q (exe %q)", p.Name, p.Path, exe)
	}
	if len(p.Chain) == 0 || p.Chain[0] != p.Name {
		t.Fatalf("chain %v", p.Chain)
	}
	if os.Getppid() > 1 && len(p.Chain) < 2 {
		t.Fatalf("expected parent in chain: %v", p.Chain)
	}
	if len(p.Chain) > 5 {
		t.Fatalf("chain too long: %v", p.Chain)
	}
}
