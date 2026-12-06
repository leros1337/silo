package secretstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func exercise(t *testing.T, b Backend) {
	t.Helper()
	if _, err := b.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty load: %v", err)
	}
	if err := b.Delete(); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if err := b.Save([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := b.Save([]byte("two")); err != nil { // overwrite
		t.Fatal(err)
	}
	got, err := b.Load()
	if err != nil || string(got) != "two" {
		t.Fatalf("load: %q %v", got, err)
	}
	if err := b.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if b.Name() == "" || b.Location() == "" {
		t.Fatal("name / location must be set")
	}
}

func TestMemory(t *testing.T) { exercise(t, &Memory{}) }

func TestMemoryInjectedErrors(t *testing.T) {
	m := &Memory{LoadErr: errors.New("locked")}
	if _, err := m.Load(); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("load err: %v", err)
	}
	m = &Memory{SaveErr: errors.New("denied")}
	if err := m.Save([]byte("x")); err == nil {
		t.Fatal("save err")
	}
	m = &Memory{Mangle: true}
	_ = m.Save([]byte("abc"))
	if got, _ := m.Load(); string(got) == "abc" {
		t.Fatal("mangle should corrupt the stored value")
	}
}

func TestFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "identity.json")
	f := &File{Path: p}
	exercise(t, f)
	_ = f.Save([]byte("x"))
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	if f.Name() != "file" || f.Location() != p {
		t.Fatalf("%s %s", f.Name(), f.Location())
	}
}

func TestKeychainAccount(t *testing.T) {
	def := filepath.Join("/Users/x/Library/Application Support", "silo")
	if a := KeychainAccount(def, def); a != "identity" {
		t.Fatalf("default home: %q", a)
	}
	if a := KeychainAccount(def+"/", def); a != "identity" {
		t.Fatalf("trailing slash: %q", a)
	}
	other := "/tmp/silo-dev/home"
	sum := sha256.Sum256([]byte(filepath.Clean(other))) // Windows: \tmp\silo-dev\home
	want := "identity:" + hex.EncodeToString(sum[:])[:8]
	if a := KeychainAccount(other, def); a != want {
		t.Fatalf("got %q want %q", a, want)
	}
}

func TestResolve(t *testing.T) {
	dir, def := t.TempDir(), t.TempDir()
	r, err := Resolve("file", dir, def)
	if err != nil || r.Backend.Name() != "file" || r.Backend.Location() != filepath.Join(dir, "identity.json") || r.Warning != "" {
		t.Fatalf("file: %+v %v", r, err)
	}
	r, err = Resolve("", dir, def)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"darwin": "keychain", "windows": "dpapi"}[runtime.GOOS]
	if want == "" || (runtime.GOOS == "darwin" && !KeychainSupported) {
		want = "file"
	}
	if r.Backend.Name() != want {
		t.Fatalf("auto on %s: %s", runtime.GOOS, r.Backend.Name())
	}
	if runtime.GOOS != "windows" {
		if _, err := Resolve("dpapi", dir, def); err == nil {
			t.Fatal("dpapi must be windows-only")
		}
	}
	if runtime.GOOS != "darwin" {
		if _, err := Resolve("keychain", dir, def); err == nil {
			t.Fatal("keychain must be darwin-only")
		}
	}
	if _, err := Resolve("vault", dir, def); err == nil || !strings.Contains(err.Error(), "vault") {
		t.Fatalf("unknown kind: %v", err)
	}
}
