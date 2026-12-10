package update

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// oldSuffix marks a binary moved aside by an update. Windows cannot delete or
// overwrite a running .exe but can rename it, so the old image stays as
// <name>.old until RemoveOld succeeds (once nothing runs it any more).
const oldSuffix = ".old"

// rename is os.Rename, replaced in tests to inject failures.
var rename = os.Rename

// Moved is one file MoveAside renamed.
type Moved struct{ From, To string }

// oldPath returns a free <name>.old path in dir, removing a stale one if it
// can, and otherwise picking <name>.<random>.old (the stale one may still be
// running).
func oldPath(dir, name string) string {
	p := filepath.Join(dir, name+oldSuffix)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return p
	}
	if os.Remove(p) == nil {
		return p
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return filepath.Join(dir, name+"."+hex.EncodeToString(b[:])+oldSuffix)
}

// MoveAside renames each existing dir/name to <name>.old in to (dir when to
// is empty, or when renaming into to fails, e.g. another volume). Missing
// names are skipped. On error the files already moved are put back.
func MoveAside(dir string, names []string, to string) ([]Moved, error) {
	var moved []Moved
	for _, n := range names {
		from := filepath.Join(dir, n)
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var err error
		dst := ""
		if to != "" && filepath.Clean(to) != filepath.Clean(dir) {
			if err = os.MkdirAll(to, 0o700); err == nil {
				dst = oldPath(to, n)
				err = rename(from, dst)
			}
		}
		if dst == "" || err != nil {
			dst = oldPath(dir, n)
			err = rename(from, dst)
		}
		if err != nil {
			_, _ = RestoreMoved(moved)
			return nil, fmt.Errorf("update: moving %s aside: %w", from, err)
		}
		moved = append(moved, Moved{From: from, To: dst})
	}
	return moved, nil
}

// RestoreMoved renames each moved file back where nothing has taken its
// place, and returns the paths it restored.
func RestoreMoved(moved []Moved) ([]string, error) {
	var restored []string
	var errs []error
	for i := len(moved) - 1; i >= 0; i-- {
		m := moved[i]
		if _, err := os.Lstat(m.From); err == nil {
			continue
		}
		if err := rename(m.To, m.From); err != nil {
			errs = append(errs, fmt.Errorf("update: restoring %s: %w", m.From, err))
			continue
		}
		restored = append([]string{m.From}, restored...)
	}
	return restored, errors.Join(errs...)
}

// ReplaceFiles installs bins into dir, replacing files of the same names. All
// new files are written next to the old ones first, and check (e.g. run
// `version`) gets the first one before anything goes live. Each old file is
// then renamed to <name>.old (a running .exe can be renamed, not overwritten)
// and the new one renamed into place. If any step fails, the new files are
// removed and the old ones put back.
func ReplaceFiles(dir string, bins []Binary, check func(tmp string) error) (err error) {
	if len(bins) == 0 {
		return errors.New("update: nothing to install")
	}
	tmps := make([]string, 0, len(bins))
	defer func() {
		for _, t := range tmps {
			if t != "" {
				_ = os.Remove(t)
			}
		}
	}()
	for _, b := range bins {
		if b.Name == "" || strings.ContainsAny(b.Name, `/\`) || b.Name == "." || b.Name == ".." {
			return fmt.Errorf("update: bad file name %q", b.Name)
		}
		mode := fs.FileMode(0o755)
		if st, err := os.Stat(filepath.Join(dir, b.Name)); err == nil {
			mode = st.Mode().Perm() | 0o100
		}
		tmp, err := writeTemp(dir, b.Name, b.Data, mode)
		if err != nil {
			return err
		}
		tmps = append(tmps, tmp)
	}
	if check != nil {
		if err := check(tmps[0]); err != nil {
			return fmt.Errorf("update: new binary failed its check: %w", err)
		}
	}
	names := make([]string, len(bins))
	for i, b := range bins {
		names[i] = b.Name
	}
	moved, err := MoveAside(dir, names, "")
	if err != nil {
		return err
	}
	for i, b := range bins {
		dst := filepath.Join(dir, b.Name)
		if err := rename(tmps[i], dst); err != nil {
			for _, placed := range names[:i] {
				_ = os.Remove(filepath.Join(dir, placed))
			}
			if _, rerr := RestoreMoved(moved); rerr != nil {
				return fmt.Errorf("update: installing %s: %w (and rolling back: %v)", dst, err, rerr)
			}
			return fmt.Errorf("update: installing %s: %w", dst, err)
		}
		tmps[i] = ""
	}
	syncDir(dir)
	return nil
}

// RemoveOld deletes silo-agent*.old files in dirs, ignoring every error (a
// Windows image that still runs cannot be deleted; a later call gets it).
func RemoveOld(dirs ...string) {
	for _, dir := range dirs {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := strings.ToLower(e.Name())
			if e.Type().IsRegular() && strings.HasPrefix(n, "silo-agent") && strings.HasSuffix(n, oldSuffix) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// writeTemp writes data to a new temp file in dir, named like name (same
// extension, so Windows will run it), synced and with mode.
func writeTemp(dir, name string, data []byte, mode fs.FileMode) (string, error) {
	f, err := os.CreateTemp(dir, ".silo-agent-update-*"+filepath.Ext(name))
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return "", fmt.Errorf("update: cannot write to %s: re-run as the user who owns it (e.g. with sudo)", dir)
		}
		return "", err
	}
	tmp := f.Name()
	if _, err = f.Write(data); err == nil {
		if err = f.Chmod(mode); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
