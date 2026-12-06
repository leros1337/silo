package update

import (
	"errors"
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

// ReplaceExecutable atomically replaces exe with bin. The new file is written
// next to exe (so the rename stays on one filesystem), gets exe's mode, and is
// handed to check (e.g. run `version`) before it goes live. On any failure the
// old binary stays and the temp file is removed. Linux keeps a running
// process's old image, so the daemon keeps working until it is restarted.
func ReplaceExecutable(exe string, bin []byte, check func(tmp string) error) (err error) {
	st, err := os.Stat(exe)
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	f, err := os.CreateTemp(dir, ".silo-agent-update-*")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("update: cannot write to %s: re-run as the user who owns it (e.g. with sudo)", dir)
		}
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(bin); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Chmod(st.Mode().Perm() | 0o100); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if check != nil {
		if err = check(tmp); err != nil {
			return fmt.Errorf("update: new binary failed its check: %w", err)
		}
	}
	if err = os.Rename(tmp, exe); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
