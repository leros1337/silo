package notify

import (
	"os"
	"path/filepath"
	"testing"
)

func mkApp(t *testing.T, dir string) string {
	t.Helper()
	exe := filepath.Join(dir, AppName, "Contents", "MacOS", "silo-notify")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("#!"), 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

// The helper sits next to silo-agent (tarball, ~/.local), or in ../libexec
// (Homebrew, where bin/silo-agent is a symlink into the Cellar).
func TestFindHelper(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var -> /private/var
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	_ = os.MkdirAll(bin, 0o755)
	agent := filepath.Join(bin, "silo-agent")
	_ = os.WriteFile(agent, nil, 0o755)
	if _, ok := findHelper(agent); ok {
		t.Fatal("found a helper that isn't there")
	}
	want := mkApp(t, filepath.Join(root, "libexec"))
	if got, ok := findHelper(agent); !ok || got != want {
		t.Fatalf("libexec: %q %v", got, ok)
	}
	want = mkApp(t, bin)
	if got, ok := findHelper(agent); !ok || got != want {
		t.Fatalf("next to the binary wins: %q %v", got, ok)
	}

	// A symlinked binary (Homebrew's bin/) is resolved first.
	link := filepath.Join(t.TempDir(), "silo-agent")
	if err := os.Symlink(agent, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	if got, ok := findHelper(link); !ok || got != want {
		t.Fatalf("symlink: %q %v", got, ok)
	}
}
