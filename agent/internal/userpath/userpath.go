// Package userpath puts silo-agent on the user's PATH and takes it off again,
// without admin rights: on Windows by adding the binary's folder to the user
// Path (HKCU\Environment), elsewhere by linking it into a bin directory that
// is on PATH (~/.local/bin by default). A binary a package manager installed
// (Homebrew, Nix, winget) is already on PATH and is left alone.
package userpath

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// LinkName is the name of the link in the bin directory.
const LinkName = "silo-agent"

// splitWin splits a Windows Path value, dropping empty entries.
func splitWin(list string) []string {
	var out []string
	for _, el := range strings.Split(list, ";") {
		if strings.TrimSpace(el) != "" {
			out = append(out, el)
		}
	}
	return out
}

// expandWin expands %VAR% references, leaving unknown ones as they are.
func expandWin(s string, getenv func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		if v := getenv(name); name != "" && v != "" {
			b.WriteString(s[:i])
			b.WriteString(v)
		} else {
			b.WriteString(s[:i+2+j])
		}
		s = s[i+2+j:]
	}
	b.WriteString(s)
	return b.String()
}

func normWin(dir string, getenv func(string) string) string {
	d := strings.TrimSpace(dir)
	d = strings.Trim(d, `"`)
	d = expandWin(d, getenv)
	d = strings.ReplaceAll(d, "/", `\`)
	d = strings.TrimRight(d, `\`)
	return strings.ToLower(d)
}

// AddDir appends dir to a Windows Path value unless an entry already names
// it (ignoring case, quotes, a trailing backslash and %VAR% spelling).
func AddDir(list, dir string, getenv func(string) string) (string, bool) {
	entries := splitWin(list)
	want := normWin(dir, getenv)
	for _, el := range entries {
		if normWin(el, getenv) == want {
			return list, false
		}
	}
	return strings.Join(append(entries, dir), ";"), true
}

// RemoveDir drops every entry of a Windows Path value that names dir.
func RemoveDir(list, dir string, getenv func(string) string) (string, bool) {
	want := normWin(dir, getenv)
	var kept []string
	removed := false
	for _, el := range splitWin(list) {
		if normWin(el, getenv) == want {
			removed = true
			continue
		}
		kept = append(kept, el)
	}
	if !removed {
		return list, false
	}
	return strings.Join(kept, ";"), true
}

// Registry is the user Path value (HKCU\Environment\Path), real in
// userpath_windows.go and faked in tests.
type Registry interface {
	Get() (value string, ok bool, err error)
	Set(value string) error // as REG_EXPAND_SZ, like Windows writes it
	Delete() error
	Broadcast() // tell Explorer the environment changed
}

// Windows adds Dir (the folder holding silo-agent.exe) to the user Path.
type Windows struct {
	Dir       string
	Reg       Registry
	Getenv    func(string) string
	ManagedBy string // package manager that owns the binary, if any
}

func (w *Windows) Install(out io.Writer) error {
	if w.ManagedBy != "" {
		fmt.Fprintf(out, "silo-agent was installed by %s, which already puts it on PATH; nothing to do\n", w.ManagedBy)
		return nil
	}
	cur, _, err := w.Reg.Get()
	if err != nil {
		return fmt.Errorf("path: reading the user Path: %w", err)
	}
	next, changed := AddDir(cur, w.Dir, w.Getenv)
	if !changed {
		fmt.Fprintf(out, "The user PATH already contains %s\n", w.Dir)
		return nil
	}
	if err := w.Reg.Set(next); err != nil {
		return fmt.Errorf("path: writing the user Path: %w", err)
	}
	w.Reg.Broadcast()
	fmt.Fprintf(out, "Added %s to the user PATH: new terminals find silo-agent, open ones keep their old PATH.\n", w.Dir)
	return nil
}

func (w *Windows) Uninstall(out io.Writer) error {
	cur, ok, err := w.Reg.Get()
	if err != nil {
		return fmt.Errorf("path: reading the user Path: %w", err)
	}
	next, changed := RemoveDir(cur, w.Dir, w.Getenv)
	if !ok || !changed {
		fmt.Fprintf(out, "%s is not in the user PATH\n", w.Dir)
		return nil
	}
	if next == "" {
		err = w.Reg.Delete()
	} else {
		err = w.Reg.Set(next)
	}
	if err != nil {
		return fmt.Errorf("path: writing the user Path: %w", err)
	}
	w.Reg.Broadcast()
	fmt.Fprintf(out, "Removed %s from the user PATH (new terminals no longer find silo-agent there)\n", w.Dir)
	return nil
}

func (w *Windows) Status(out io.Writer) error {
	cur, _, err := w.Reg.Get()
	if err != nil {
		return fmt.Errorf("path: reading the user Path: %w", err)
	}
	if _, changed := AddDir(cur, w.Dir, w.Getenv); changed {
		fmt.Fprintf(out, "PATH (user): does not contain %s\n", w.Dir)
	} else {
		fmt.Fprintf(out, "PATH (user): contains %s\n", w.Dir)
	}
	if w.ManagedBy != "" {
		fmt.Fprintf(out, "Installed by %s, which manages PATH itself\n", w.ManagedBy)
	}
	return nil
}

// Unix links BinDir/silo-agent to Exe.
type Unix struct {
	Exe       string // the binary to link to
	BinDir    string
	PATH      string // the current $PATH, to say whether BinDir is on it
	ManagedBy string
}

func (u *Unix) link() string { return filepath.Join(u.BinDir, LinkName) }

func (u *Unix) onPATH() bool {
	want := filepath.Clean(u.BinDir)
	for _, el := range filepath.SplitList(u.PATH) {
		if el != "" && filepath.Clean(el) == want {
			return true
		}
	}
	return false
}

func (u *Unix) pathHint(out io.Writer) {
	if u.onPATH() {
		return
	}
	fmt.Fprintf(out, "\n%s is not on your PATH.\n", u.BinDir)
	if strings.HasSuffix(filepath.ToSlash(filepath.Clean(u.BinDir)), "/.local/bin") {
		fmt.Fprintf(out, "Many distributions add ~/.local/bin at login once it exists, so log out and back in;\notherwise add")
	} else {
		fmt.Fprintf(out, "Add")
	}
	fmt.Fprintf(out, " this line to ~/.profile (or your shell's rc file):\n\n  export PATH=\"%s:$PATH\"\n", u.BinDir)
}

// isSiloAgent reports whether a link target is a silo-agent binary, so an
// old link of ours may be replaced or removed but nothing else.
func isSiloAgent(target string) bool {
	return strings.HasPrefix(filepath.Base(target), "silo-agent")
}

func (u *Unix) Install(out io.Writer) error {
	if u.ManagedBy != "" {
		fmt.Fprintf(out, "silo-agent was installed by %s, which already puts it on PATH; nothing to do\n", u.ManagedBy)
		return nil
	}
	link := u.link()
	if filepath.Clean(filepath.Dir(u.Exe)) == filepath.Clean(u.BinDir) {
		fmt.Fprintf(out, "%s is already in %s\n", u.Exe, u.BinDir)
		u.pathHint(out)
		return nil
	}
	fi, err := os.Lstat(link)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("path: %w", err)
	case fi.Mode()&os.ModeSymlink == 0:
		return fmt.Errorf("path: %s exists and is not a link; remove it or choose another --dir", link)
	default:
		target, err := os.Readlink(link)
		if err != nil {
			return fmt.Errorf("path: %w", err)
		}
		if target == u.Exe {
			fmt.Fprintf(out, "%s already links to %s\n", link, u.Exe)
			u.pathHint(out)
			return nil
		}
		if !isSiloAgent(target) {
			return fmt.Errorf("path: %s links to %s, not silo-agent; remove it or choose another --dir", link, target)
		}
	}
	if err := os.MkdirAll(u.BinDir, 0o755); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	// Link under a temporary name, then rename over the old link: never a
	// moment without one.
	tmp := filepath.Join(u.BinDir, fmt.Sprintf(".%s.%d.tmp", LinkName, os.Getpid()))
	_ = os.Remove(tmp)
	if err := os.Symlink(u.Exe, tmp); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("path: %w", err)
	}
	fmt.Fprintf(out, "Linked %s -> %s\n", link, u.Exe)
	u.pathHint(out)
	return nil
}

func (u *Unix) Uninstall(out io.Writer) error {
	link := u.link()
	fi, err := os.Lstat(link)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(out, "%s: no silo-agent link\n", u.BinDir)
		return nil
	}
	if err != nil {
		return fmt.Errorf("path: %w", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("path: %s is not a link made by `silo-agent path install`; not removing it", link)
	}
	target, err := os.Readlink(link)
	if err != nil {
		return fmt.Errorf("path: %w", err)
	}
	if !isSiloAgent(target) {
		return fmt.Errorf("path: %s links to %s, not silo-agent; not removing it", link, target)
	}
	if err := os.Remove(link); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	fmt.Fprintf(out, "Removed %s\n", link)
	return nil
}

func (u *Unix) Status(out io.Writer) error {
	link := u.link()
	if target, err := os.Readlink(link); err == nil {
		fmt.Fprintf(out, "PATH link: %s -> %s\n", link, target)
		if !u.onPATH() {
			fmt.Fprintf(out, "           but %s is not on your PATH\n", u.BinDir)
		}
	} else {
		fmt.Fprintf(out, "PATH link: not installed (%s)\n", link)
	}
	if u.ManagedBy != "" {
		fmt.Fprintf(out, "Installed by %s, which manages PATH itself\n", u.ManagedBy)
	}
	return nil
}

var errUnsupported = errors.New("the user Path registry value exists only on Windows")
