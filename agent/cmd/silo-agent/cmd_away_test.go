package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/away"
	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/sshconfig"
)

func fakeAway(t *testing.T, isAway bool) *time.Duration {
	t.Helper()
	var got time.Duration
	old, oldSelf := awayCheck, selfExecutable
	t.Cleanup(func() { awayCheck, selfExecutable = old, oldSelf })
	selfExecutable = func() (string, error) { return "/opt/homebrew/opt/silo-agent/bin/silo-agent", nil }
	awayCheck = func(_ string, threshold time.Duration) away.Status {
		got = threshold
		if isAway {
			return away.Status{AgentUp: true, Idle: 2 * time.Minute, Away: true}
		}
		return away.Status{AgentUp: true, Idle: 3 * time.Second}
	}
	return &got
}

func TestAwayExitCode(t *testing.T) {
	home := t.TempDir()
	threshold := fakeAway(t, true)
	if code, out, _ := run(t, home, "away"); code != 0 || out != "" {
		t.Fatalf("away: %d %q (must be silent for ssh)", code, out)
	}
	if *threshold != config.DefaultAwayIdle {
		t.Fatalf("threshold %s", *threshold)
	}
	code, out, _ := run(t, home, "away", "-v", "--idle", "90s")
	if code != 0 || !strings.Contains(out, "away: no keyboard or mouse input for 2m0s") || *threshold != 90*time.Second {
		t.Fatalf("%d %q %s", code, out, *threshold)
	}

	fakeAway(t, false)
	if code, _, _ := run(t, home, "away"); code != 1 {
		t.Fatalf("present: exit %d, want 1", code)
	}
}

func TestAwayCommandQuoting(t *testing.T) {
	for _, tc := range []struct{ goos, exe, home, want string }{
		{"darwin", "/opt/homebrew/opt/silo-agent/bin/silo-agent", "", "/opt/homebrew/opt/silo-agent/bin/silo-agent away"},
		{"linux", "/home/jo/my bin/silo-agent", "/tmp/it's", `'/home/jo/my bin/silo-agent' --home '/tmp/it'\''s' away`},
		{"windows", `C:\Users\lain\Developer\silo-agent\silo-agent.exe`, "", "C:/Users/lain/Developer/silo-agent/silo-agent.exe away"},
	} {
		if got, err := awayCommand(tc.goos, tc.exe, tc.home); err != nil || got != tc.want {
			t.Errorf("awayCommand(%s, %q, %q) = %s, want %s", tc.goos, tc.exe, tc.home, got, tc.want)
		}
	}
}

// Windows' ssh hangs on a quoted Match exec command: no quotes, ever.
func TestAwayCommandWindowsRefusesUnquotable(t *testing.T) {
	for _, p := range []string{`Z:\no-such-dir\Jo Doe\silo-agent.exe`, `C:\a&b\silo-agent.exe`} {
		if got, err := awayCommand("windows", p, ""); err == nil {
			t.Errorf("awayCommand(%q) = %s, want an error", p, got)
		}
	}
	if _, err := awayCommand("windows", `C:\x\silo-agent.exe`, `Z:\no such\home`); err == nil {
		t.Error("home with spaces and no short name accepted")
	}
}

func TestProgramArg(t *testing.T) {
	if got := programArg("windows", `C:\Users\Jo Doe\silo-agent.exe`); got != `"C:/Users/Jo Doe/silo-agent.exe"` {
		t.Error(got)
	}
	if got := programArg("darwin", "/opt/homebrew/opt/silo-agent/bin/silo-agent"); got != "/opt/homebrew/opt/silo-agent/bin/silo-agent" {
		t.Error(got)
	}
}

func TestSSHConfigWhenAway(t *testing.T) {
	home := t.TempDir()
	fakeAway(t, false)
	file := filepath.Join(t.TempDir(), "config")
	user := "Host *\n    IdentityAgent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"\n"
	_ = os.WriteFile(file, []byte(user), 0o600)

	code, out, errs := run(t, home, "ssh-config", "install", "--file", file, "--host", "github.com", "--when-away", "--idle", "90s")
	if code != 0 {
		t.Fatalf("install: %d %s", code, errs)
	}
	b, _ := os.ReadFile(file)
	blk, ok, _ := sshconfig.Find(b)
	want, err := awayCommand(agentGOOS(), "/opt/homebrew/opt/silo-agent/bin/silo-agent", home)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || blk.Exec != want || !strings.Contains(blk.Exec, " --home ") || blk.Hosts[0] != "github.com" {
		t.Fatalf("block %+v in\n%s", blk, b)
	}
	if !strings.HasSuffix(string(b), user) {
		t.Fatalf("user lines changed:\n%s", b)
	}
	if cfg, _ := config.Load(home); cfg.AwayThreshold() != 90*time.Second {
		t.Fatalf("away_idle not saved: %s", cfg.AwayThreshold())
	}
	for _, want := range []string{"Match host github.com exec", "1m30s", "gpg.ssh.program"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}

	code, out, _ = run(t, home, "ssh-config", "status", "--file", file)
	if code != 0 || !strings.Contains(out, "only while you are away") || !strings.Contains(out, "not away") {
		t.Fatalf("status: %d\n%s", code, out)
	}

	// A plain install replaces the conditional block.
	if code, _, _ := run(t, home, "ssh-config", "install", "--file", file); code != 0 {
		t.Fatal(code)
	}
	if b, _ := os.ReadFile(file); strings.Contains(string(b), "Match") {
		t.Fatalf("plain install kept Match:\n%s", b)
	}

	if code, _, _ := run(t, home, "ssh-config", "install", "--file", file, "--idle", "5s"); code != 2 {
		t.Fatalf("--idle without --when-away: exit %d", code)
	}
}
