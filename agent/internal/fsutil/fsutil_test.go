package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "f.json")
	if err := WriteFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "two" {
		t.Fatalf("got %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
		dst, _ := os.Stat(filepath.Dir(p))
		if dst.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %v", dst.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}

func TestWipeAndRemove(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(p, []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Keep a second handle to the same inode to observe the overwrite. Not on
	// Windows: there an open handle (without FILE_SHARE_DELETE) blocks removal.
	var f *os.File
	if runtime.GOOS != "windows" {
		var err error
		if f, err = os.Open(p); err != nil {
			t.Fatal(err)
		}
		defer f.Close()
	}
	if err := WipeAndRemove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file still exists")
	}
	if f != nil {
		buf := make([]byte, 10)
		n, _ := f.ReadAt(buf, 0)
		for _, b := range buf[:n] {
			if b != 0 {
				t.Fatalf("content not zeroed: %q", buf[:n])
			}
		}
	}
	if err := WipeAndRemove(p); err == nil {
		t.Fatal("missing file should be an error")
	}
}

func TestRetryRidesOutTransientErrors(t *testing.T) {
	busy := errors.New("sharing violation")
	isBusy := func(err error) bool { return errors.Is(err, busy) }
	n := 0
	if err := retryWith(func() error {
		n++
		if n < 4 {
			return busy
		}
		return nil
	}, isBusy, time.Second); err != nil || n != 4 {
		t.Fatalf("err=%v attempts=%d", err, n)
	}
	other := errors.New("not found")
	n = 0
	if err := retryWith(func() error { n++; return other }, isBusy, time.Second); err != other || n != 1 {
		t.Fatalf("non-transient error must not be retried: err=%v attempts=%d", err, n)
	}
	start := time.Now()
	if err := retryWith(func() error { return busy }, isBusy, 30*time.Millisecond); err != busy || time.Since(start) > time.Second {
		t.Fatalf("budget: err=%v after %v", err, time.Since(start))
	}
}

func TestRemove(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, []byte("x"), 0o600)
	if err := Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("still there")
	}
	if err := Remove(p); err != nil {
		t.Fatalf("missing file: %v", err)
	}
}
