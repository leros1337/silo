package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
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
	// Keep a second handle to the same inode to observe the overwrite.
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := WipeAndRemove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file still exists")
	}
	if runtime.GOOS != "windows" {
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
