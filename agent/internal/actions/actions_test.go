package actions

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/leros1337/silo/proto/go/msg"
)

func TestValidateAccepts(t *testing.T) {
	for _, a := range []Action{sshAction(t), gitAction(t)} {
		if err := a.Validate(); err != nil {
			t.Fatalf("%s: %v", a.Name, err)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	for name, mut := range map[string]func(a *Action){
		"bad name":         func(a *Action) { a.Name = "Bad Name" },
		"no key":           func(a *Action) { a.Key = nil },
		"bad host key":     func(a *Action) { a.HostKey = "ssh-ed25519 !!!" },
		"no hostname":      func(a *Action) { a.Hostname = "" },
		"dash hostname":    func(a *Action) { a.Hostname = "-oProxyCommand=x" },
		"dash user":        func(a *Action) { a.User = "-x" },
		"dash host":        func(a *Action) { a.Host = "-x" },
		"bad port":         func(a *Action) { a.Port = 70000 },
		"relative ssh":     func(a *Action) { a.SSH = "ssh" },
		"negative timeout": func(a *Action) { a.Timeout = -1 },
		"too many logins":  func(a *Action) { a.MaxLogins = 100 },
		"empty argv":       func(a *Action) { a.Argv = nil },
	} {
		a := sshAction(t)
		mut(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("ssh %s: accepted", name)
		}
	}
	for name, mut := range map[string]func(a *Action){
		"not git":       func(a *Action) { a.Argv = []string{"make", "pull"} },
		"local only":    func(a *Action) { a.Argv = []string{"git", "clean", "-fdx"} },
		"global option": func(a *Action) { a.Argv = []string{"git", "-c", "core.sshCommand=x", "pull"} },
		"dir in argv":   func(a *Action) { a.Argv = []string{"git", "-C", "/tmp", "pull"} },
		"relative git":  func(a *Action) { a.Git = "git" },
		"no dir":        func(a *Action) { a.Dir = "" },
	} {
		a := gitAction(t)
		mut(&a)
		if err := a.Validate(); err == nil {
			t.Errorf("git %s: accepted", name)
		}
	}
}

func TestMsgCarriesFingerprintAndCaller(t *testing.T) {
	a := sshAction(t)
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	caller := &msg.Process{PID: 7, Name: "claude"}
	m := a.Msg(caller)
	if m.HostKey != ssh.FingerprintSHA256(pk) || m.Caller != caller || m.Host != "prod" || m.User != "deploy" || m.Dir != "" {
		t.Fatalf("%+v", m)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("wire action invalid: %v", err)
	}
	g := gitAction(t).Msg(nil)
	if g.Via != msg.ActionViaGit || g.Dir != "/Users/alice/silo" {
		t.Fatalf("%+v", g)
	}
}

func TestLimitsDefault(t *testing.T) {
	a := sshAction(t)
	if a.Logins() != 1 || gitAction(t).Logins() != 3 || a.RunTimeout() != DefaultTimeout {
		t.Fatalf("defaults: %d %d %v", a.Logins(), gitAction(t).Logins(), a.RunTimeout())
	}
}

func TestStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.json")
	s := &Store{Path: path}
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty store: %v %v", list, err)
	}
	a := sshAction(t)
	if err := s.Add(a); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(a); err == nil {
		t.Fatal("duplicate name accepted")
	}
	g := gitAction(t)
	if err := s.Add(g); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get("prod-pull")
	if err != nil || !ok || got.Hostname != a.Hostname || got.Argv[4] != "--ff-only" {
		t.Fatalf("get: %+v %v %v", got, ok, err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode())
		}
	}
	if ok, err := s.Remove("prod-pull"); !ok || err != nil {
		t.Fatalf("remove: %v %v", ok, err)
	}
	if ok, _ := s.Remove("prod-pull"); ok {
		t.Fatal("removed twice")
	}
	list, _ := s.List()
	if len(list) != 1 || list[0].Name != "silo-pull" {
		t.Fatalf("%+v", list)
	}
}

func TestStoreRejectsInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.json")
	if err := os.WriteFile(path, []byte(`{"actions":[{"name":"x y","via":"ssh"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := (&Store{Path: path}).Get("x y"); ok || err == nil {
		t.Fatalf("invalid action served: %v %v", ok, err)
	}
}
