package logfile

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestCreatesPrivateFileAndDir(t *testing.T) {
	p := filepath.Join(t.TempDir(), "logs", "agent.log")
	w, err := Open(p, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		dst, _ := os.Stat(filepath.Dir(p))
		if st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
			t.Fatalf("modes %v %v", st.Mode().Perm(), dst.Mode().Perm())
		}
	}
}

func TestAppendsAcrossOpens(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	for _, s := range []string{"a\n", "b\n"} {
		w, _ := Open(p, 1024)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
	}
	if got, _ := os.ReadFile(p); string(got) != "a\nb\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRotatesKeepingOneBackup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	w, _ := Open(p, 100)
	defer w.Close()
	line := []byte(strings.Repeat("x", 39) + "\n") // 40 bytes
	for i := range 3 {                             // 120 bytes: rotates once
		_, _ = w.Write(bytes.Replace(line, []byte("x"), []byte{byte(0x61 + i)}, 1))
	}
	cur, _ := os.ReadFile(p)
	old, _ := os.ReadFile(p + ".1")
	if len(cur) != 40 || len(old) != 80 || cur[0] != 0x63 || old[0] != 0x61 {
		t.Fatalf("cur=%d %q old=%d", len(cur), cur[:1], len(old))
	}
	for range 6 { // more rotations: still exactly one backup
		_, _ = w.Write(line)
	}
	matches, _ := filepath.Glob(p + "*")
	if len(matches) != 2 {
		t.Fatalf("files %v", matches)
	}
}

func TestOversizedSingleWriteStillLands(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	w, _ := Open(p, 10)
	defer w.Close()
	big := bytes.Repeat([]byte("y"), 50)
	if n, err := w.Write(big); n != 50 || err != nil {
		t.Fatal(n, err)
	}
	if got, _ := os.ReadFile(p); len(got) != 50 {
		t.Fatalf("len %d", len(got))
	}
}

func TestConcurrentWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	w, _ := Open(p, 1000)
	defer w.Close()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = w.Write([]byte("0123456789\n")) }()
	}
	wg.Wait()
	a, _ := os.ReadFile(p)
	b, _ := os.ReadFile(p + ".1")
	if len(a)+len(b) != 220 {
		t.Fatalf("lost bytes: %d", len(a)+len(b))
	}
}
