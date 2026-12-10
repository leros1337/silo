package notify

import (
	"os"
	"path/filepath"
)

// AppName is the macOS notification helper bundle shipped next to silo-agent.
const AppName = "SiloAgent.app"

// findHelper locates SiloAgent.app's executable for the silo-agent binary at
// exe: next to it, or in ../libexec (Homebrew). Symlinks are resolved first.
func findHelper(exe string) (string, bool) {
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	dir := filepath.Dir(exe)
	for _, d := range []string{dir, filepath.Join(dir, "..", "libexec")} {
		p := filepath.Join(d, AppName, "Contents", "MacOS", "silo-notify")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return filepath.Clean(p), true
		}
	}
	return "", false
}
