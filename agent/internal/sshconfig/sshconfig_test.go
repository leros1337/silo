package sshconfig

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const sock = "/Users/me/.silo/agent.sock"

func TestAgentValue(t *testing.T) {
	for _, tc := range []struct{ goos, addr, want string }{
		{"darwin", "/Users/me/.silo/agent.sock", `"/Users/me/.silo/agent.sock"`},
		{"linux", "/home/me/my socks/a.sock", `"/home/me/my socks/a.sock"`},
		{"linux", "/tmp/100%/a.sock", `"/tmp/100%%/a.sock"`}, // % starts an ssh_config token
		// Forward slashes: no backslash-escaping rules to trip over, and
		// Windows maps //./pipe/x to \\.\pipe\x.
		{"windows", `\\.\pipe\silo-ssh-agent`, `"//./pipe/silo-ssh-agent"`},
	} {
		if got := AgentValue(tc.goos, tc.addr); got != tc.want {
			t.Errorf("AgentValue(%s, %s) = %s, want %s", tc.goos, tc.addr, got, tc.want)
		}
	}
}

func TestApplyToEmptyAndIdempotent(t *testing.T) {
	b := Block{Hosts: []string{"*"}, Agent: AgentValue("darwin", sock)}
	out, changed := Apply(nil, b)
	if !changed {
		t.Fatal("not changed")
	}
	want := StartMarker + "\nHost *\n    IdentityAgent \"" + sock + "\"\n" + EndMarker + "\n"
	if string(out) != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
	again, changed := Apply(out, b)
	if changed || !bytes.Equal(again, out) {
		t.Fatalf("second apply changed the file:\n%s", again)
	}
}

func TestApplyPutsBlockFirstAndKeepsUserContent(t *testing.T) {
	user := "# my config\nHost github.com\n    User git\n\nInclude ~/.orbstack/ssh/config\n"
	out, _ := Apply([]byte(user), Block{Hosts: []string{"*"}, Agent: `"` + sock + `"`})
	s := string(out)
	if !strings.HasPrefix(s, StartMarker) {
		t.Fatalf("block must come first (ssh uses the first value it finds):\n%s", s)
	}
	if !strings.HasSuffix(s, "\n"+user) {
		t.Fatalf("user content altered:\n%s", s)
	}
	back, removed := Remove(out)
	if !removed || string(back) != user {
		t.Fatalf("remove did not restore the original:\n%q", back)
	}
}

// A host-scoped block must hand scope back to all hosts, or global options
// that followed in the user's file would only apply to those hosts.
func TestScopedBlockResetsScope(t *testing.T) {
	user := "ServerAliveInterval 30\n"
	out, _ := Apply([]byte(user), Block{Hosts: []string{"github.com", "*.corp"}, Agent: `"` + sock + `"`})
	s := string(out)
	if !strings.Contains(s, "Host github.com *.corp\n") || !strings.Contains(s, "\nHost *\n"+EndMarker) {
		t.Fatalf("missing scope reset:\n%s", s)
	}
	if back, _ := Remove(out); string(back) != user {
		t.Fatalf("remove: %q", back)
	}
}

func TestApplyReplacesOldBlock(t *testing.T) {
	old, _ := Apply([]byte("Host x\n  User y\n"), Block{Hosts: []string{"*"}, Agent: `"/old.sock"`})
	out, changed := Apply(old, Block{Hosts: []string{"*"}, Agent: `"/new.sock"`})
	if !changed || strings.Contains(string(out), "/old.sock") || strings.Count(string(out), StartMarker) != 1 {
		t.Fatalf("%v\n%s", changed, out)
	}
}

func TestCRLFPreserved(t *testing.T) {
	user := "Host x\r\n  User y\r\n"
	out, _ := Apply([]byte(user), Block{Hosts: []string{"*"}, Agent: `"//./pipe/silo-ssh-agent"`})
	if strings.Contains(strings.ReplaceAll(string(out), "\r\n", ""), "\n") {
		t.Fatalf("mixed line endings:\n%q", out)
	}
	if back, _ := Remove(out); string(back) != user {
		t.Fatalf("remove: %q", back)
	}
}

func TestFind(t *testing.T) {
	out, _ := Apply([]byte("Host a\n"), Block{Hosts: []string{"github.com"}, Agent: `"/s.sock"`})
	b, ok, err := Find(out)
	if err != nil || !ok || b.Agent != `"/s.sock"` || len(b.Hosts) != 1 || b.Hosts[0] != "github.com" {
		t.Fatalf("%+v %v %v", b, ok, err)
	}
	if _, ok, err := Find([]byte("Host a\n")); ok || err != nil {
		t.Fatalf("found in a file without a block: %v %v", ok, err)
	}
}

// A start marker without its end (hand-edited file) must never make us
// delete everything after it.
func TestBrokenMarkersRefused(t *testing.T) {
	broken := []byte(StartMarker + "\nHost *\n  IdentityAgent x\nHost mine\n  User me\n")
	if _, ok, err := Find(broken); err == nil || ok {
		t.Fatal("Find accepted an unterminated block")
	}
	if _, err := ApplyChecked(broken, Block{Hosts: []string{"*"}, Agent: "x"}); err == nil {
		t.Fatal("ApplyChecked accepted an unterminated block")
	}
	if _, err := RemoveChecked(broken); err == nil {
		t.Fatal("RemoveChecked accepted an unterminated block")
	}
}

func TestConflicts(t *testing.T) {
	cfg, _ := Apply([]byte(strings.Join([]string{
		"Host github.com",
		"    identityagent ~/.1password/agent.sock",
		"Host *",
		"  # IdentityAgent commented out",
		"  IdentityAgent=SSH_AUTH_SOCK",
		"",
	}, "\n")), Block{Hosts: []string{"*"}, Agent: `"/s.sock"`})
	got := Conflicts(cfg)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Host != "github.com" || !strings.Contains(got[0].Value, "1password") || got[1].Value != "SSH_AUTH_SOCK" {
		t.Fatalf("got %+v", got)
	}
	if got[0].Line < 5 {
		t.Fatalf("line numbers must refer to the file as written: %+v", got[0])
	}
}

func TestValidateHosts(t *testing.T) {
	for _, ok := range []string{"*", "github.com", "*.corp.example", "10.0.0.?", "!bastion"} {
		if err := ValidateHost(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "a b", "a\nIdentityAgent /evil", `"x"`, "#x"} {
		if err := ValidateHost(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// ---- file handling ----

func TestInstallFileCreatesPrivateConfig(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".ssh", "config")
	changed, err := InstallFile(path, Block{Hosts: []string{"*"}, Agent: `"/s.sock"`})
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Dir(path)); st.Mode().Perm() != 0o700 {
			t.Fatalf(".ssh mode %v", st.Mode().Perm())
		}
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Fatalf("config mode %v", st.Mode().Perm())
		}
	}
	if _, err := os.Stat(path + BackupSuffix); err == nil {
		t.Fatal("backup of a file that did not exist")
	}
}

func TestInstallFileKeepsModeBackupAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "dotfiles", "ssh_config")
	_ = os.MkdirAll(filepath.Dir(real), 0o755)
	_ = os.WriteFile(real, []byte("Host a\n  User b\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, ".ssh"), 0o700)
	link := filepath.Join(dir, ".ssh", "config")
	_ = os.Symlink(real, link)

	if _, err := InstallFile(link, Block{Hosts: []string{"*"}, Agent: `"/s.sock"`}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced by a regular file (dotfile managers rely on it)")
	}
	b, _ := os.ReadFile(real)
	if !strings.Contains(string(b), "IdentityAgent") {
		t.Fatalf("target not updated:\n%s", b)
	}
	if st, _ := os.Stat(real); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode changed to %v", st.Mode().Perm())
	}
	if bak, _ := os.ReadFile(real + BackupSuffix); string(bak) != "Host a\n  User b\n" {
		t.Fatalf("backup %q", bak)
	}

	removed, err := UninstallFile(link)
	if err != nil || !removed {
		t.Fatalf("%v %v", removed, err)
	}
	if b, _ := os.ReadFile(real); string(b) != "Host a\n  User b\n" {
		t.Fatalf("after uninstall %q", b)
	}
	if removed, err := UninstallFile(filepath.Join(dir, "missing")); err != nil || removed {
		t.Fatalf("missing file: %v %v", removed, err)
	}
}

func TestWhenAwayBlock(t *testing.T) {
	user := "Host *\n    IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"\n"
	awayCmd := "/opt/homebrew/bin/silo-agent away"
	for _, tc := range []struct {
		hosts []string
		head  string
	}{
		{[]string{"*"}, `Match exec "/opt/homebrew/bin/silo-agent away"`},
		{[]string{"github.com", "*.corp"}, `Match host github.com,*.corp exec "/opt/homebrew/bin/silo-agent away"`},
	} {
		b := Block{Hosts: tc.hosts, Agent: `"` + sock + `"`, Exec: awayCmd}
		out, _ := Apply([]byte(user), b)
		want := StartMarker + "\n" + tc.head + "\n    IdentityAgent \"" + sock + "\"\nHost *\n" + EndMarker + "\n" + user
		if string(out) != want {
			t.Fatalf("got\n%s\nwant\n%s", out, want)
		}
		got, ok, err := Find(out)
		if err != nil || !ok || got.Exec != awayCmd || strings.Join(got.Hosts, " ") != strings.Join(tc.hosts, " ") || got.Agent != b.Agent {
			t.Fatalf("Find = %+v %v %v", got, ok, err)
		}
		// Applying it again changes nothing; a plain block replaces it.
		if _, changed := Apply(out, b); changed {
			t.Fatal("re-apply changed the file")
		}
		plain, _ := Apply(out, Block{Hosts: tc.hosts, Agent: b.Agent})
		if strings.Contains(string(plain), "Match") {
			t.Fatalf("plain block kept Match:\n%s", plain)
		}
	}
}

func TestExecValueRoundTrip(t *testing.T) {
	for _, cmd := range []string{
		"/usr/local/bin/silo-agent away",
		`'/Users/me/my apps/silo-agent' --home '/tmp/100%' away`,
		`"C:/Users/Jo Doe/AppData/Local/silo/silo-agent.exe" away`,
		`C:\Users\me\silo-agent.exe away`,
	} {
		v := ExecValue(cmd)
		if !strings.HasPrefix(v, `"`) || !strings.HasSuffix(v, `"`) || strings.Count(v[1:len(v)-1], `"`) != strings.Count(v, `\"`) {
			t.Fatalf("unescaped quote in %s", v)
		}
		if strings.Contains(cmd, "%") && !strings.Contains(v, "%%") {
			t.Fatalf("%% not doubled: %s", v)
		}
		b := Block{Hosts: []string{"*"}, Agent: `"/a.sock"`, Exec: cmd}
		out, _ := Apply(nil, b)
		got, _, _ := Find(out)
		if got.Exec != cmd {
			t.Fatalf("round trip: %q -> %s -> %q", cmd, v, got.Exec)
		}
	}
}

// ssh itself must read the block the way render meant it: the exec command
// decides, and the user's agent applies otherwise.
func TestWhenAwayBlockWithOpenSSH(t *testing.T) {
	sshBin, err := exec.LookPath("ssh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs OpenSSH ssh on a unix host")
	}
	dir := t.TempDir()
	mine := filepath.Join(dir, "mine.sock")
	user := "Host *\n    IdentityAgent " + filepath.Join(dir, "other.sock") + "\n"
	for _, tc := range []struct{ cmd, want string }{{"true", mine}, {"false", filepath.Join(dir, "other.sock")}} {
		out, _ := Apply([]byte(user), Block{Hosts: []string{"github.com"}, Agent: AgentValue(runtime.GOOS, mine), Exec: tc.cmd})
		file := filepath.Join(dir, "config")
		if err := os.WriteFile(file, out, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := exec.Command(sshBin, "-F", file, "-G", "github.com").Output()
		if err != nil {
			t.Fatalf("ssh -G: %v", err)
		}
		if !strings.Contains(string(res), "identityagent "+tc.want+"\n") {
			t.Fatalf("exec %s: want identityagent %s in\n%s", tc.cmd, tc.want, res)
		}
		// Other hosts keep the user's agent either way.
		res, _ = exec.Command(sshBin, "-F", file, "-G", "example.org").Output()
		if !strings.Contains(string(res), "identityagent "+filepath.Join(dir, "other.sock")+"\n") {
			t.Fatalf("other host:\n%s", res)
		}
	}
}
