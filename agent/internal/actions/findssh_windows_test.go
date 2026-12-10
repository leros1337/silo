package actions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Git for Windows ships an MSYS ssh that can't reach the agent's named pipe;
// FindSSH prefers Windows OpenSSH even when that ssh comes first on PATH.
func TestFindSSHPrefersWindowsOpenSSH(t *testing.T) {
	want := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	if _, err := os.Stat(want); err != nil {
		t.Skip("Windows OpenSSH not installed")
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "ssh.exe"), []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", other+string(os.PathListSeparator)+os.Getenv("PATH"))
	got, err := FindSSH()
	if err != nil || !strings.EqualFold(got, want) {
		t.Fatalf("FindSSH() = %q, %v; want %q", got, err, want)
	}
	// The resolver uses it for actions too.
	if got, err := (Resolver{}).lookPath("ssh"); err != nil || !strings.EqualFold(got, want) {
		t.Fatalf("lookPath(ssh) = %q, %v", got, err)
	}
}
