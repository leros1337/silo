package actions

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestParseGitRemote(t *testing.T) {
	for url, want := range map[string]gitRemote{
		"git@github.com:leros1337/silo.git":       {User: "git", Host: "github.com"},
		"github-work:org/repo.git":                {Host: "github-work"},
		"ssh://git@gitlab.com/group/repo.git":     {User: "git", Host: "gitlab.com"},
		"ssh://deploy@git.example.com:2222/r.git": {User: "deploy", Host: "git.example.com", Port: 2222},
		"git+ssh://git@host/r":                    {User: "git", Host: "host"},
		"ssh://[::1]:2200/r":                      {Host: "::1", Port: 2200},
	} {
		got, err := parseGitRemote(url)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", url, got, err)
		}
	}
	for _, url := range []string{"https://github.com/a/b.git", "file:///tmp/x", "/tmp/repo", "./repo", "C:/repo", "-oProxyCommand=x:y"} {
		if _, err := parseGitRemote(url); err == nil {
			t.Errorf("%s accepted", url)
		}
	}
}

func TestParseSSHG(t *testing.T) {
	out := "user deploy\nhostname 10.0.0.5\nport 2222\nhostkeyalias prod-box\n" +
		"userknownhostsfile /h/.ssh/known_hosts /h/.ssh/known_hosts2\nglobalknownhostsfile /etc/ssh/ssh_known_hosts\n" +
		"identityagent /Users/a/Library/Group Containers/x/agent.sock\n"
	c, err := parseSSHG([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if c.Hostname != "10.0.0.5" || c.Port != 2222 || c.User != "deploy" || c.HostKeyAlias != "prod-box" ||
		!slices.Equal(c.KnownHosts, []string{"/h/.ssh/known_hosts", "/h/.ssh/known_hosts2", "/etc/ssh/ssh_known_hosts"}) {
		t.Fatalf("%+v", c)
	}
	for _, bad := range []string{"proxyjump bastion\n", "proxycommand nc %h %p\n"} {
		if _, err := parseSSHG([]byte(out + bad)); err == nil || !strings.Contains(err.Error(), "proxy") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := parseSSHG([]byte(out + "proxyjump none\nproxycommand none\n")); err != nil {
		t.Fatal(err)
	}
}

func writeKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFindHostKeyPrefersEd25519(t *testing.T) {
	_, ed := hostKeyLine(t)
	ecPriv, _ := userKey(t)
	ec, _ := ssh.NewPublicKey(&ecPriv.PublicKey)
	kh := writeKnownHosts(t,
		knownhosts.Line([]string{"other.example.com"}, ec),
		knownhosts.Line([]string{knownhosts.HashHostname("prod.example.com")}, ec),
		knownhosts.Line([]string{"prod.example.com"}, ed))
	got, err := findHostKey([]string{kh, filepath.Join(t.TempDir(), "missing")}, "prod.example.com", 22)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("picked %s", got.Type())
	}
	got, err = findHostKey([]string{kh}, "other.example.com", 22)
	if err != nil || got.Type() != ec.Type() {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := findHostKey([]string{kh}, "prod.example.com", 2222); err == nil {
		t.Fatal("port is part of the known_hosts name")
	}
	if _, err := findHostKey([]string{kh}, "nowhere", 22); err == nil {
		t.Fatal("unknown host accepted")
	}
}

// fakeExec answers `ssh -G` and `git remote get-url` from a table.
func fakeExec(t *testing.T, answers map[string]string) func(string, ...string) ([]byte, error) {
	return func(name string, args ...string) ([]byte, error) {
		k := strings.TrimSuffix(filepath.Base(name), ".exe") + " " + strings.Join(args, " ")
		if out, ok := answers[k]; ok {
			return []byte(out), nil
		}
		t.Logf("unexpected exec: %s", k)
		return nil, errors.New("exit status 1")
	}
}

func TestBuildSSHAction(t *testing.T) {
	line, hk := hostKeyLine(t)
	kh := writeKnownHosts(t, knownhosts.Line([]string{"[prod.example.com]:2222"}, hk))
	_, blob := userKey(t)
	r := Resolver{
		Exec:     fakeExec(t, map[string]string{"ssh -G prod": "user deploy\nhostname prod.example.com\nport 2222\nuserknownhostsfile " + kh + "\n"}),
		LookPath: func(s string) (string, error) { return bin(s), nil },
	}
	a, err := r.Build(Spec{Name: "prod-pull", SSH: "prod", Argv: []string{"git", "-C", "/srv/app", "pull"}, Key: blob})
	if err != nil {
		t.Fatal(err)
	}
	if a.Via != ViaSSH || a.Host != "prod" || a.Hostname != "prod.example.com" || a.Port != 2222 || a.User != "deploy" ||
		a.HostKey != line || a.SSH != bin("ssh") || a.Added.IsZero() {
		t.Fatalf("%+v", a)
	}
}

func TestBuildGitAction(t *testing.T) {
	_, hk := hostKeyLine(t)
	kh := writeKnownHosts(t, knownhosts.Line([]string{"github.com"}, hk))
	_, blob := userKey(t)
	dir := t.TempDir()
	r := Resolver{
		Exec: fakeExec(t, map[string]string{
			"git -C " + dir + " remote get-url origin": "git@github-work:leros1337/silo.git\n",
			"ssh -G github-work":                       "user lain\nhostname github.com\nport 22\nuserknownhostsfile " + kh + "\n",
		}),
		LookPath: func(s string) (string, error) { return bin(s), nil },
	}
	a, err := r.Build(Spec{Name: "silo-pull", GitDir: dir, Argv: []string{"git", "pull", "--ff-only"}, Key: blob})
	if err != nil {
		t.Fatal(err)
	}
	if a.Via != ViaGit || a.Host != "github-work" || a.Hostname != "github.com" || a.User != "git" || a.Dir != dir || a.Git != bin("git") {
		t.Fatalf("%+v", a)
	}
}

func TestBuildRefusesHTTPSRemote(t *testing.T) {
	_, blob := userKey(t)
	dir := t.TempDir()
	r := Resolver{Exec: fakeExec(t, map[string]string{"git -C " + dir + " remote get-url origin": "https://github.com/a/b.git\n"}),
		LookPath: func(s string) (string, error) { return bin(s), nil }}
	_, err := r.Build(Spec{Name: "x", GitDir: dir, Argv: []string{"git", "pull"}, Key: blob})
	if err == nil || !strings.Contains(err.Error(), "SSH remote") {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildExplicitHostKey(t *testing.T) {
	line, _ := hostKeyLine(t)
	_, blob := userKey(t)
	r := Resolver{
		Exec:     fakeExec(t, map[string]string{"ssh -G prod": "user deploy\nhostname prod.example.com\nport 22\nuserknownhostsfile /nonexistent\n"}),
		LookPath: func(s string) (string, error) { return bin(s), nil },
	}
	if _, err := r.Build(Spec{Name: "p", SSH: "prod", Argv: []string{"uptime"}, Key: blob}); err == nil ||
		!strings.Contains(err.Error(), "known_hosts") {
		t.Fatalf("missing host key: %v", err)
	}
	a, err := r.Build(Spec{Name: "p", SSH: "prod", Argv: []string{"uptime"}, Key: blob, HostKey: line + " comment"})
	if err != nil || a.HostKey != line {
		t.Fatalf("%v %q", err, a.HostKey)
	}
}
