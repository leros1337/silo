package actions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"git":           "git",
		"/srv/app":      "/srv/app",
		"--ff-only":     "--ff-only",
		"user@host:1,2": "user@host:1,2",
		"":              "''",
		"my app":        "'my app'",
		"it's":          `'it'\''s'`,
		"$(rm -rf /)":   "'$(rm -rf /)'",
		"a;b":           "'a;b'",
		"~":             "'~'",
		"*":             "'*'",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
	if got := RemoteCommand([]string{"git", "-C", "/srv/my app", "pull"}); got != "git -C '/srv/my app' pull" {
		t.Fatal(got)
	}
}

func TestAuthorizedKeysLine(t *testing.T) {
	a := sshAction(t)
	a.Argv = []string{"echo", `say "hi"`}
	line, err := AuthorizedKeysLine(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, `restrict,command="echo 'say \"hi\"'" ecdsa-sha2-nistp256 AAAA`) ||
		!strings.HasSuffix(line, " silo action prod-pull") {
		t.Fatal(line)
	}
	if _, err := AuthorizedKeysLine(gitAction(t)); err == nil {
		t.Fatal("git actions have no remote command to force")
	}
}

var testPaths = runPaths{Dir: "/tmp/silo-run-1", Socket: "/tmp/silo-run-1/agent.sock",
	KnownHosts: "/tmp/silo-run-1/known_hosts", KeyFile: "/tmp/silo-run-1/key.pub", Log: "/tmp/silo-run-1/ssh.log"}

// opts returns the -o values of an ssh argument list.
func opts(args []string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" {
			k, v, _ := strings.Cut(args[i+1], "=")
			m[k] = v
		}
	}
	return m
}

func TestSSHCommand(t *testing.T) {
	a := sshAction(t)
	cmd := a.command(context.Background(), testPaths, []string{"PATH=/usr/bin", "SSH_AUTH_SOCK=/elsewhere"})
	args := cmd.Args
	if cmd.Path != bin("ssh") || args[1] != "-F" || args[2] != "none" {
		t.Fatalf("must start with ssh -F none: %q", args)
	}
	n := len(args)
	if args[n-2] != "prod.example.com" || args[n-1] != "git -C /srv/app pull --ff-only" {
		t.Fatalf("destination and command must come last: %q", args[n-2:])
	}
	if i := slices.Index(args, "-p"); i < 0 || args[i+1] != "22" {
		t.Fatalf("port: %q", args)
	}
	if i := slices.Index(args, "-l"); i < 0 || args[i+1] != "deploy" {
		t.Fatalf("user: %q", args)
	}
	// The remote command reads no input; without -n, Win32-OpenSSH waits on
	// stdin and never exits after the command ends.
	if !slices.Contains(args, "-n") {
		t.Fatalf("ssh must not read stdin: %q", args)
	}
	// ssh's own messages go to the run's log: Win32-OpenSSH never exits after
	// logging to a stderr pipe.
	if i := slices.Index(args, "-E"); i < 0 || args[i+1] != testPaths.Log {
		t.Fatalf("ssh log: %q", args)
	}
	o := opts(args)
	for k, v := range map[string]string{
		"IdentityAgent": testPaths.Socket, "IdentityFile": testPaths.KeyFile, "IdentitiesOnly": "yes",
		"UserKnownHostsFile": testPaths.KnownHosts, "GlobalKnownHostsFile": "none", "HostKeyAlias": hostKeyAlias,
		"StrictHostKeyChecking": "yes", "HostKeyAlgorithms": "ssh-ed25519", "BatchMode": "yes",
		"ControlMaster": "no", "ControlPath": "none", "ForwardAgent": "no", "ClearAllForwardings": "yes",
		"PermitLocalCommand": "no", "PreferredAuthentications": "publickey", "RequestTTY": "no",
	} {
		if o[k] != v {
			t.Errorf("-o %s=%q, want %q", k, o[k], v)
		}
	}
	if !slices.Contains(cmd.Env, "SSH_AUTH_SOCK="+testPaths.Socket) || slices.Contains(cmd.Env, "SSH_AUTH_SOCK=/elsewhere") {
		t.Fatalf("env: %q", cmd.Env)
	}
}

func TestSSHOptionValuesWithSpacesAreQuoted(t *testing.T) {
	p := testPaths
	p.KnownHosts = `C:\Users\A B\Temp\known_hosts`
	o := opts(sshAction(t).sshOptions(p))
	if o["UserKnownHostsFile"] != `"`+filepath.ToSlash(p.KnownHosts)+`"` {
		t.Fatal(o["UserKnownHostsFile"])
	}
}

func TestGitCommand(t *testing.T) {
	a := gitAction(t)
	cmd := a.command(context.Background(), testPaths, []string{"PATH=/usr/bin", "GIT_CONFIG_PARAMETERS='core.sshCommand=evil'",
		"GIT_SSH=/evil", "HOME=/Users/alice"})
	if cmd.Path != bin("git") || !slices.Equal(cmd.Args, []string{"git", "pull", "--ff-only"}) || cmd.Dir != a.Dir {
		t.Fatalf("%s %q in %s", cmd.Path, cmd.Args, cmd.Dir)
	}
	env := map[string]string{}
	for _, kv := range cmd.Env {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	for _, k := range []string{"GIT_CONFIG_PARAMETERS", "GIT_SSH"} {
		if _, ok := env[k]; ok {
			t.Errorf("inherited %s", k)
		}
	}
	if env["HOME"] != "/Users/alice" || env["GIT_ALLOW_PROTOCOL"] != "ssh" || env["GIT_TERMINAL_PROMPT"] != "0" ||
		env["SSH_AUTH_SOCK"] != testPaths.Socket || env["GIT_SSH_VARIANT"] != "ssh" {
		t.Fatalf("env: %v", env)
	}
	gsc := env["GIT_SSH_COMMAND"]
	if !strings.HasPrefix(gsc, shellQuote(bin("ssh"))+" -F none ") || !strings.Contains(gsc, "-o IdentityAgent="+testPaths.Socket) ||
		!strings.Contains(gsc, " -E "+testPaths.Log+" ") ||
		!strings.Contains(gsc, "-o Hostname=github.com") || !strings.Contains(gsc, "-l git") || !strings.Contains(gsc, "-p 22") ||
		slices.Contains(strings.Fields(gsc), "-n") { // git speaks the pack protocol over ssh's stdin
		t.Fatal(gsc)
	}
}

func TestHostKeyAlgorithms(t *testing.T) {
	for typ, want := range map[string]string{
		"ssh-ed25519":         "ssh-ed25519",
		"ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
		"ssh-rsa":             "rsa-sha2-512,rsa-sha2-256",
	} {
		if got := hostKeyAlgorithms(typ); got != want {
			t.Errorf("%s: %s", typ, got)
		}
	}
}

// Cross-language quoting vectors (the phone shows the same command line).
func TestRemoteCommandVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../proto/vectors/action.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Quoting []struct {
			Argv    []string `json:"argv"`
			Command string   `json:"command"`
		} `json:"quoting"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Quoting) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, c := range v.Quoting {
		if got := RemoteCommand(c.Argv); got != c.Command {
			t.Errorf("%q: got %s, want %s", c.Argv, got, c.Command)
		}
	}
}

// Win32-OpenSSH reads `\\` in an option value as an escaped `\`, which
// turned the run's pipe \\.\pipe\x into \.\pipe\x: ssh never reached the
// run's agent. Paths go to ssh with forward slashes on Windows.
func TestOptValueSlashesWindowsPaths(t *testing.T) {
	cases := map[string]string{`\\.\pipe\silo-run-ab`: `//./pipe/silo-run-ab`, `C:\Temp\silo run\key.pub`: `"C:/Temp/silo run/key.pub"`}
	if runtime.GOOS != "windows" {
		cases = map[string]string{`/tmp/silo-run-1/agent.sock`: `/tmp/silo-run-1/agent.sock`, `/tmp/a b/known_hosts`: `"/tmp/a b/known_hosts"`}
	}
	for in, want := range cases {
		if got := optValue(in); got != want {
			t.Errorf("optValue(%q) = %q, want %q", in, got, want)
		}
	}
}

// On Windows git runs ssh through silo-agent ssh-pipe (overlapped pipes).
func TestGitCommandThroughSSHPipe(t *testing.T) {
	a := gitAction(t)
	p := testPaths
	p.SSHPipe = "/opt/silo/silo-agent"
	cmd := a.command(context.Background(), p, nil)
	for _, kv := range cmd.Env {
		if gsc, ok := strings.CutPrefix(kv, "GIT_SSH_COMMAND="); ok {
			if want := "/opt/silo/silo-agent " + SSHPipeCommand + " " + shellQuote(bin("ssh")) + " -F none "; !strings.HasPrefix(gsc, want) {
				t.Fatalf("%q, want prefix %q", gsc, want)
			}
			return
		}
	}
	t.Fatal("no GIT_SSH_COMMAND")
}
