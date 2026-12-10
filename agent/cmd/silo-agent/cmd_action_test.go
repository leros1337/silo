package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/leros1337/silo/agent/internal/actions"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/agent/internal/sshagent"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

func withResolver(t *testing.T, sshG string) {
	t.Helper()
	old := actionResolver
	actionResolver = actions.Resolver{
		Exec: func(name string, args ...string) ([]byte, error) {
			if strings.TrimSuffix(filepath.Base(name), ".exe") == "ssh" && len(args) > 1 && args[0] == "-G" {
				return []byte(sshG), nil
			}
			return nil, errors.New("unexpected exec " + name)
		},
		LookPath: func(s string) (string, error) {
			if runtime.GOOS == "windows" {
				return `C:\bin\` + s + ".exe", nil
			}
			return "/usr/bin/" + s, nil
		},
	}
	t.Cleanup(func() { actionResolver = old })
}

const testHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

func TestActionAddListShowRemove(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	seedPhone(t, home)
	withResolver(t, "user deploy\nhostname prod.example.com\nport 22\nuserknownhostsfile /nonexistent\n")

	code, out, errs := run(t, home, "action", "add", "prod-pull", "--ssh", "prod", "--host-key", testHostKey,
		"--", "git", "-C", "/srv/my app", "pull", "--ff-only")
	if code != 0 {
		t.Fatalf("add: %d %s", code, errs)
	}
	for _, want := range []string{"prod-pull", "deploy@prod", "git -C '/srv/my app' pull --ff-only", "SHA256:",
		`restrict,command="git -C '/srv/my app' pull --ff-only"`, "silo-agent action run prod-pull", "update the Silo app"} {
		if !strings.Contains(out+errs, want) {
			t.Errorf("add output lacks %q:\n%s%s", want, out, errs)
		}
	}
	if code, _, errs := run(t, home, "action", "add", "prod-pull", "--ssh", "prod", "--host-key", testHostKey, "--", "uptime"); code == 0 ||
		!strings.Contains(errs, "already exists") {
		t.Fatalf("duplicate: %d %s", code, errs)
	}
	code, out, _ = run(t, home, "action", "list")
	if code != 0 || !strings.Contains(out, "prod-pull") || !strings.Contains(out, "ssh deploy@prod") {
		t.Fatalf("list: %d\n%s", code, out)
	}
	if code, out, _ = run(t, home, "action", "show", "prod-pull"); code != 0 || !strings.Contains(out, "restrict,command=") {
		t.Fatalf("show: %d\n%s", code, out)
	}
	if code, _, _ = run(t, home, "action", "remove", "prod-pull"); code != 0 {
		t.Fatal("remove")
	}
	if code, out, _ = run(t, home, "action", "list"); code != 0 || !strings.Contains(out, "No actions") {
		t.Fatalf("list after remove: %d\n%s", code, out)
	}
	if code, _, errs := run(t, home, "action", "remove", "prod-pull"); code == 0 || !strings.Contains(errs, "no action") {
		t.Fatalf("remove twice: %d %s", code, errs)
	}
}

func TestActionAddNeedsAPairedKey(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	withResolver(t, "user deploy\nhostname h\nport 22\n")
	code, _, errs := run(t, home, "action", "add", "p", "--ssh", "prod", "--host-key", testHostKey, "--", "uptime")
	if code == 0 || !strings.Contains(errs, "pair") {
		t.Fatalf("%d %s", code, errs)
	}
}

func TestActionAddUsage(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{
		{"action"},
		{"action", "add"},
		{"action", "add", "p", "--ssh", "prod"},
		{"action", "add", "p", "--", "uptime"},
		{"action", "add", "p", "--ssh", "a", "--git", "b", "--", "git", "pull"},
		{"action", "frobnicate"},
	} {
		if code, _, _ := run(t, home, args...); code != 2 {
			t.Errorf("%q: exit %d, want usage error", args, code)
		}
	}
}

// fakeDaemon answers the run-action extension on the configured agent socket.
func fakeDaemon(t *testing.T, home string, result actions.Result) *string {
	t.Helper()
	sockDir, _ := os.MkdirTemp("", "silos")
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	cfg, _ := config.Load(home)
	cfg.SocketPath = filepath.Join(sockDir, "a.sock")
	cfg.PipeName = `\\.\pipe\silo-test-action-` + proto.RandomID()
	_ = config.Save(home, cfg)
	l, err := listener.Listen(cfg.AgentAddress())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var got string
	srv := &sshagent.Server{PeerInfo: func(net.Conn) *msg.Process { return nil },
		RunAction: func(_ context.Context, name string, _ *msg.Process) []byte {
			got = name
			raw, _ := json.Marshal(result)
			return raw
		}}
	go func() { _ = srv.Serve(ctx, l) }()
	return &got
}

func TestActionRunPrintsOutputAndExitsWithItsStatus(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	name := fakeDaemon(t, home, actions.Result{Exit: 3, Output: []byte("Already up to date.\n"), Logins: 1})
	code, out, _ := run(t, home, "action", "run", "prod-pull")
	if code != 3 || out != "Already up to date.\n" || *name != "prod-pull" {
		t.Fatalf("%d %q %q", code, out, *name)
	}
	code, out, _ = run(t, home, "action", "run", "--json", "prod-pull")
	var res actions.Result
	if code != 3 || json.Unmarshal([]byte(out), &res) != nil || res.Exit != 3 || res.Logins != 1 {
		t.Fatalf("json: %d %q", code, out)
	}
}

// The usage line is "run NAME [--json]", so the flag must work after the name too.
func TestActionRunTakesTheFlagAfterTheName(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	name := fakeDaemon(t, home, actions.Result{Exit: 0, Output: []byte("ok\n"), Logins: 1})
	code, out, errs := run(t, home, "action", "run", "prod-pull", "--json")
	var res actions.Result
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || res.Logins != 1 || *name != "prod-pull" {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if code, _, _ := run(t, home, "action", "run", "prod-pull", "extra"); code != 2 {
		t.Fatalf("a second name: exit %d, want the usage error", code)
	}
}

func TestActionRunReportsErrors(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	fakeDaemon(t, home, actions.Result{Exit: -1, Error: `no action "x"`})
	code, _, errs := run(t, home, "action", "run", "x")
	if code != 255 || !strings.Contains(errs, `no action "x"`) {
		t.Fatalf("%d %q", code, errs)
	}
}

func TestActionRunWithoutDaemon(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	cfg, _ := config.Load(home)
	cfg.SocketPath = filepath.Join(t.TempDir(), "none.sock")
	cfg.PipeName = `\\.\pipe\silo-test-none-` + proto.RandomID()
	_ = config.Save(home, cfg)
	code, _, errs := run(t, home, "action", "run", "x")
	if code == 0 || !strings.Contains(errs, "not running") {
		t.Fatalf("%d %q", code, errs)
	}
}
