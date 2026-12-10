package update

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ManagedBy names the package manager that owns the binary at path, or ""
// when it is a plain install the updater may replace.
func ManagedBy(path string) string {
	p := filepath.ToSlash(path)
	switch {
	case strings.Contains(p, "/Cellar/"):
		return "Homebrew"
	case strings.HasPrefix(p, "/nix/store/"):
		return "Nix"
	case strings.Contains(strings.ToLower(strings.ReplaceAll(path, `\`, "/")), "/microsoft/winget/"):
		return "winget"
	}
	return ""
}

// ReplaceExecutable atomically replaces exe with bin (Linux and macOS; see
// ReplaceFiles for Windows). The new file is written next to exe (so the
// rename stays on one filesystem), gets exe's mode, and is handed to check
// (e.g. run `version`) before it goes live. On any failure the old binary
// stays and the temp file is removed. A running process keeps its old image,
// so the daemon keeps working until it is restarted; the new file is a new
// inode, so macOS never sees a signed binary change under a cached signature.
func ReplaceExecutable(exe string, bin []byte, check func(tmp string) error) (err error) {
	st, err := os.Stat(exe)
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	tmp, err := writeTemp(dir, filepath.Base(exe), bin, st.Mode().Perm()|0o100)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if check != nil {
		if err = check(tmp); err != nil {
			return fmt.Errorf("update: new binary failed its check: %w", err)
		}
	}
	if err = rename(tmp, exe); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}
