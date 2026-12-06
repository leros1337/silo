package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/sshconfig"
)

func TestSSHConfigInstallStatusUninstall(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(t.TempDir(), ".ssh", "config")
	user := "Host github.com\n    IdentityAgent ~/.1password/agent.sock\n"
	_ = os.MkdirAll(filepath.Dir(file), 0o700)
	_ = os.WriteFile(file, []byte(user), 0o600)

	code, out, errs := run(t, home, "ssh-config", "install", "--file", file)
	if code != 0 {
		t.Fatalf("install: %d %s", code, errs)
	}
	cfg, _ := config.Load(home)
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "IdentityAgent "+sshconfig.AgentValue(agentGOOS(), cfg.AgentAddress())) {
		t.Fatalf("config:\n%s", b)
	}
	// The 1Password line now loses to the block; say so.
	if !strings.Contains(out, "1password") || !strings.Contains(out, "SSH_AUTH_SOCK") {
		t.Fatalf("install output should warn about the shadowed line and commit signing:\n%s", out)
	}

	code, out, _ = run(t, home, "ssh-config", "status", "--file", file)
	if code != 0 || !strings.Contains(out, "installed") || !strings.Contains(out, "Host *") {
		t.Fatalf("status: %d\n%s", code, out)
	}

	// Installing again with the same settings changes nothing.
	if code, out, _ := run(t, home, "ssh-config", "install", "--file", file); code != 0 || !strings.Contains(out, "already") {
		t.Fatalf("re-install: %d\n%s", code, out)
	}

	if code, _, errs := run(t, home, "ssh-config", "uninstall", "--file", file); code != 0 {
		t.Fatalf("uninstall: %d %s", code, errs)
	}
	if b, _ := os.ReadFile(file); string(b) != user {
		t.Fatalf("uninstall left:\n%s", b)
	}
	if code, out, _ := run(t, home, "ssh-config", "status", "--file", file); code != 0 || !strings.Contains(out, "not installed") {
		t.Fatalf("status after uninstall: %d\n%s", code, out)
	}
}

func TestSSHConfigScopedHosts(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(t.TempDir(), "config")
	if code, _, errs := run(t, home, "ssh-config", "install", "--file", file, "--host", "github.com", "--host", "*.corp"); code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "Host github.com *.corp\n") {
		t.Fatalf("config:\n%s", b)
	}
	if code, _, errs := run(t, home, "ssh-config", "install", "--file", file, "--host", "a\nIdentityFile /x"); code != 2 || !strings.Contains(errs, "not allowed") {
		t.Fatalf("injection: %d %s", code, errs)
	}
}

func TestSSHConfigStaleAgentPath(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(t.TempDir(), "config")
	_, _ = sshconfig.InstallFile(file, sshconfig.Block{Hosts: []string{"*"}, Agent: `"/old/agent.sock"`})
	code, out, _ := run(t, home, "ssh-config", "status", "--file", file)
	if code != 0 || !strings.Contains(out, "re-run") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestSSHConfigUsage(t *testing.T) {
	if code, _, errs := run(t, t.TempDir(), "ssh-config"); code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := run(t, t.TempDir(), "ssh-config", "uninstall", "--host", "x"); code != 2 {
		t.Fatal("--host only applies to install")
	}
}
