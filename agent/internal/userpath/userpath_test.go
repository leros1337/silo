package userpath

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func TestAddDir(t *testing.T) {
	getenv := env(map[string]string{"LOCALAPPDATA": `C:\Users\me\AppData\Local`})
	dir := `C:\Users\me\AppData\Local\silo`
	cases := []struct {
		name, list, want string
		changed          bool
	}{
		{"empty", "", dir, true},
		{"appends", `C:\bin;D:\tools`, `C:\bin;D:\tools;` + dir, true},
		{"drops a trailing separator", `C:\bin;`, `C:\bin;` + dir, true},
		{"already there", `C:\bin;` + dir, `C:\bin;` + dir, false},
		{"case and trailing backslash", `C:\bin;c:\users\ME\appdata\local\SILO\`, `C:\bin;c:\users\ME\appdata\local\SILO\`, false},
		{"quoted", `"` + dir + `";C:\bin`, `"` + dir + `";C:\bin`, false},
		{"through a variable", `%LOCALAPPDATA%\silo;C:\bin`, `%LOCALAPPDATA%\silo;C:\bin`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, changed := AddDir(c.list, dir, getenv)
			if got != c.want || changed != c.changed {
				t.Errorf("AddDir(%q) = %q, %v; want %q, %v", c.list, got, changed, c.want, c.changed)
			}
		})
	}
}

func TestRemoveDir(t *testing.T) {
	getenv := env(map[string]string{"LOCALAPPDATA": `C:\Users\me\AppData\Local`})
	dir := `C:\Users\me\AppData\Local\silo`
	cases := []struct {
		name, list, want string
		changed          bool
	}{
		{"absent", `C:\bin;D:\tools`, `C:\bin;D:\tools`, false},
		{"middle", `C:\bin;` + dir + `;D:\tools`, `C:\bin;D:\tools`, true},
		{"only entry", dir, "", true},
		{"every copy, in any spelling", `%LOCALAPPDATA%\silo;C:\bin;` + strings.ToUpper(dir) + `\`, `C:\bin`, true},
		{"keeps unrelated empty-looking entries out", `C:\bin;;` + dir, `C:\bin`, true},
		{"prefix is not a match", dir + `-old;C:\bin`, dir + `-old;C:\bin`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, changed := RemoveDir(c.list, dir, getenv)
			if got != c.want || changed != c.changed {
				t.Errorf("RemoveDir(%q) = %q, %v; want %q, %v", c.list, got, changed, c.want, c.changed)
			}
		})
	}
}

type fakeReg struct {
	value     string
	ok        bool
	sets      []string
	deleted   bool
	broadcast int
	err       error
}

func (r *fakeReg) Get() (string, bool, error) { return r.value, r.ok, r.err }
func (r *fakeReg) Set(v string) error {
	if r.err != nil {
		return r.err
	}
	r.value, r.ok = v, true
	r.sets = append(r.sets, v)
	return nil
}
func (r *fakeReg) Delete() error { r.value, r.ok, r.deleted = "", false, true; return r.err }
func (r *fakeReg) Broadcast()    { r.broadcast++ }

func TestWindowsInstall(t *testing.T) {
	reg := &fakeReg{value: `C:\bin`, ok: true}
	w := &Windows{Dir: `C:\Tools\silo`, Reg: reg, Getenv: env(nil)}
	var out bytes.Buffer
	if err := w.Install(&out); err != nil {
		t.Fatal(err)
	}
	if reg.value != `C:\bin;C:\Tools\silo` || reg.broadcast != 1 {
		t.Fatalf("value %q, broadcasts %d", reg.value, reg.broadcast)
	}
	if !strings.Contains(out.String(), "new terminals") {
		t.Errorf("output does not say new terminals pick it up:\n%s", out.String())
	}

	out.Reset()
	if err := w.Install(&out); err != nil {
		t.Fatal(err)
	}
	if len(reg.sets) != 1 || !strings.Contains(out.String(), "already") {
		t.Errorf("second install wrote again (%d sets) or did not say so:\n%s", len(reg.sets), out.String())
	}
}

func TestWindowsInstallWithoutAUserPath(t *testing.T) {
	reg := &fakeReg{}
	w := &Windows{Dir: `C:\Tools\silo`, Reg: reg, Getenv: env(nil)}
	if err := w.Install(&bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if reg.value != `C:\Tools\silo` {
		t.Fatalf("value %q", reg.value)
	}
}

func TestWindowsManagedByWinget(t *testing.T) {
	reg := &fakeReg{value: `C:\bin`, ok: true}
	w := &Windows{Dir: `C:\x`, Reg: reg, Getenv: env(nil), ManagedBy: "winget"}
	var out bytes.Buffer
	if err := w.Install(&out); err != nil {
		t.Fatal(err)
	}
	if len(reg.sets) != 0 || !strings.Contains(out.String(), "winget") {
		t.Errorf("touched PATH (%v) or did not name winget:\n%s", reg.sets, out.String())
	}
}

func TestWindowsUninstall(t *testing.T) {
	reg := &fakeReg{value: `C:\bin;C:\Tools\silo`, ok: true}
	w := &Windows{Dir: `C:\Tools\silo`, Reg: reg, Getenv: env(nil)}
	var out bytes.Buffer
	if err := w.Uninstall(&out); err != nil {
		t.Fatal(err)
	}
	if reg.value != `C:\bin` || reg.broadcast != 1 {
		t.Fatalf("value %q, broadcasts %d", reg.value, reg.broadcast)
	}

	reg = &fakeReg{value: `C:\Tools\silo`, ok: true}
	w.Reg = reg
	if err := w.Uninstall(&bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !reg.deleted {
		t.Error("an emptied user Path should be deleted, not left as an empty string")
	}

	reg = &fakeReg{value: `C:\bin`, ok: true}
	w.Reg = reg
	out.Reset()
	if err := w.Uninstall(&out); err != nil {
		t.Fatal(err)
	}
	if len(reg.sets) != 0 || reg.deleted || reg.broadcast != 0 || !strings.Contains(out.String(), "not in") {
		t.Errorf("uninstall without an entry changed something or said nothing:\n%s", out.String())
	}
}

func TestWindowsStatus(t *testing.T) {
	reg := &fakeReg{value: `C:\bin;C:\Tools\silo`, ok: true}
	w := &Windows{Dir: `C:\Tools\silo`, Reg: reg, Getenv: env(nil)}
	var out bytes.Buffer
	if err := w.Status(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "PATH (user): contains") {
		t.Errorf("status:\n%s", out.String())
	}
	reg.value = `C:\bin`
	out.Reset()
	_ = w.Status(&out)
	if !strings.Contains(out.String(), "PATH (user): does not contain") {
		t.Errorf("status:\n%s", out.String())
	}
}

func TestWindowsRegistryError(t *testing.T) {
	w := &Windows{Dir: `C:\x`, Reg: &fakeReg{err: errors.New("denied")}, Getenv: env(nil)}
	if err := w.Install(&bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err = %v", err)
	}
}

func skipOnWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows; the Unix linker is not used there")
	}
}

func newExe(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUnixInstall(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	exe := newExe(t, filepath.Join(root, "opt", "silo"), "silo-agent")
	bin := filepath.Join(root, "home", ".local", "bin") // does not exist yet
	u := &Unix{Exe: exe, BinDir: bin, PATH: bin + ":/usr/bin"}
	var out bytes.Buffer
	if err := u.Install(&out); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bin, "silo-agent")
	if got, err := os.Readlink(link); err != nil || got != exe {
		t.Fatalf("link = %q, %v; want %q", got, err, exe)
	}
	if strings.Contains(out.String(), "not on your PATH") {
		t.Errorf("warned although the directory is on PATH:\n%s", out.String())
	}

	out.Reset()
	if err := u.Install(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "already") {
		t.Errorf("second install:\n%s", out.String())
	}
}

func TestUnixInstallWarnsWhenTheDirectoryIsNotOnPATH(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	exe := newExe(t, filepath.Join(root, "opt"), "silo-agent")
	bin := filepath.Join(root, "bin")
	u := &Unix{Exe: exe, BinDir: bin, PATH: "/usr/bin:/bin"}
	var out bytes.Buffer
	if err := u.Install(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not on your PATH") || !strings.Contains(out.String(), bin) {
		t.Errorf("no PATH hint:\n%s", out.String())
	}
}

func TestUnixInstallReplacesALinkToAnotherSiloAgent(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	old := newExe(t, filepath.Join(root, "old"), "silo-agent")
	exe := newExe(t, filepath.Join(root, "new"), "silo-agent")
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bin, "silo-agent")
	if err := os.Symlink(old, link); err != nil {
		t.Fatal(err)
	}
	if err := (&Unix{Exe: exe, BinDir: bin, PATH: bin}).Install(&bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.Readlink(link); got != exe {
		t.Fatalf("link = %q, want %q", got, exe)
	}
}

func TestUnixInstallRefusesToReplaceSomethingElse(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	exe := newExe(t, filepath.Join(root, "opt"), "silo-agent")
	bin := filepath.Join(root, "bin")
	other := newExe(t, bin, "silo-agent") // a regular file, maybe a manual copy
	err := (&Unix{Exe: exe, BinDir: bin, PATH: bin}).Install(&bytes.Buffer{})
	if err == nil {
		t.Fatal("replaced a regular file")
	}
	if b, _ := os.ReadFile(other); string(b) != "#!/bin/sh\n" {
		t.Fatal("the file was changed")
	}

	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/true", other); err != nil {
		t.Fatal(err)
	}
	if err := (&Unix{Exe: exe, BinDir: bin, PATH: bin}).Install(&bytes.Buffer{}); err == nil {
		t.Fatal("replaced a link to another program")
	}
}

func TestUnixInstallWhenTheBinaryIsAlreadyInTheDirectory(t *testing.T) {
	skipOnWindows(t)
	bin := t.TempDir()
	exe := newExe(t, bin, "silo-agent")
	var out bytes.Buffer
	if err := (&Unix{Exe: exe, BinDir: bin, PATH: bin}).Install(&out); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(exe); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("replaced the binary with a link to itself")
	}
	if !strings.Contains(out.String(), "already") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestUnixManagedByHomebrew(t *testing.T) {
	skipOnWindows(t)
	bin := filepath.Join(t.TempDir(), "bin")
	var out bytes.Buffer
	u := &Unix{Exe: "/opt/homebrew/opt/silo-agent/bin/silo-agent", BinDir: bin, PATH: bin, ManagedBy: "Homebrew"}
	if err := u.Install(&out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(bin); !os.IsNotExist(err) {
		t.Error("created the directory for a Homebrew install")
	}
	if !strings.Contains(out.String(), "Homebrew") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestUnixUninstall(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	exe := newExe(t, filepath.Join(root, "opt"), "silo-agent")
	bin := filepath.Join(root, "bin")
	u := &Unix{Exe: exe, BinDir: bin, PATH: bin}
	if err := u.Install(&bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := u.Uninstall(&out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(bin, "silo-agent")); !os.IsNotExist(err) {
		t.Fatal("link still there")
	}
	if _, err := os.Stat(exe); err != nil {
		t.Fatal("removed the binary itself")
	}

	out.Reset()
	if err := u.Uninstall(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "no silo-agent link") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestUnixUninstallKeepsWhatItDidNotCreate(t *testing.T) {
	skipOnWindows(t)
	bin := t.TempDir()
	file := newExe(t, bin, "silo-agent")
	err := (&Unix{Exe: "/elsewhere/silo-agent", BinDir: bin, PATH: bin}).Uninstall(&bytes.Buffer{})
	if err == nil {
		t.Fatal("no error for a regular file")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("removed a regular file")
	}
}

func TestUnixStatus(t *testing.T) {
	skipOnWindows(t)
	root := t.TempDir()
	exe := newExe(t, filepath.Join(root, "opt"), "silo-agent")
	bin := filepath.Join(root, "bin")
	u := &Unix{Exe: exe, BinDir: bin, PATH: "/usr/bin"}
	var out bytes.Buffer
	_ = u.Status(&out)
	if !strings.Contains(out.String(), "PATH link: not installed") {
		t.Errorf("status:\n%s", out.String())
	}
	_ = u.Install(&bytes.Buffer{})
	out.Reset()
	_ = u.Status(&out)
	if !strings.Contains(out.String(), "-> "+exe) || !strings.Contains(out.String(), "not on your PATH") {
		t.Errorf("status:\n%s", out.String())
	}
}
