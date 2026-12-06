package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDirHonoursSiloHome(t *testing.T) {
	t.Setenv("SILO_HOME", "/tmp/custom-silo")
	d, err := Dir()
	if err != nil || d != "/tmp/custom-silo" {
		t.Fatalf("Dir() = %q, %v", d, err)
	}
}

func TestDirPerOS(t *testing.T) {
	t.Setenv("SILO_HOME", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	d, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	var want string
	switch runtime.GOOS {
	case "darwin":
		want = filepath.Join(home, "Library", "Application Support", "silo")
	case "windows":
		want = filepath.Join(home, "AppData", "silo")
	default:
		want = filepath.Join(home, "xdg", "silo")
	}
	if d != want {
		t.Fatalf("Dir() = %q, want %q", d, want)
	}
}

func TestLoadMissingGivesDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir on Windows
	c, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 7465 || c.RequestTimeout.D() != 60*time.Second || c.ListenAddr != "" {
		t.Fatalf("defaults: %+v", c)
	}
	if c.SocketPath != filepath.Join(home, ".silo", "agent.sock") {
		t.Fatalf("socket path %q", c.SocketPath)
	}
	if c.PipeName != `\\.\pipe\silo-ssh-agent` {
		t.Fatalf("pipe %q", c.PipeName)
	}
	if c.Name == "" {
		t.Fatal("name should default to hostname")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c := Defaults()
	c.RelayURL = "https://relay.example"
	c.ListenAddr = "127.0.0.1"
	c.Port = 9999
	c.RequestTimeout = Duration(15 * time.Second)
	c.SocketPath = "~/x.sock"
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if !strings.Contains(string(raw), `"request_timeout": "15s"`) {
		t.Fatalf("duration encoding: %s", raw)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if got.RelayURL != c.RelayURL || got.Port != 9999 || got.RequestTimeout.D() != 15*time.Second ||
		got.SocketPath != filepath.Join(home, "x.sock") {
		t.Fatalf("round trip %+v", got)
	}
}

func TestLoadRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "config.json"), []byte("{"), 0o600)
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error")
	}
	var d Duration
	if err := json.Unmarshal([]byte(`"nope"`), &d); err == nil {
		t.Fatal("expected duration error")
	}
}

func TestAgentAddressPerOS(t *testing.T) {
	c := Config{SocketPath: "/s.sock", PipeName: `\\.\pipe\p`}
	want := "/s.sock"
	if runtime.GOOS == "windows" {
		want = `\\.\pipe\p`
	}
	if c.AgentAddress() != want {
		t.Fatalf("AgentAddress = %q", c.AgentAddress())
	}
}

func TestLoadOrCreateIdentity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "identity.json")
	a, created, err := LoadOrCreateIdentity(p)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	b, created, err := LoadOrCreateIdentity(p)
	if err != nil || created {
		t.Fatalf("load: %v %v", created, err)
	}
	if a.ID() != b.ID() {
		t.Fatal("identity changed")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("identity mode %v", st.Mode().Perm())
		}
	}
	_ = os.WriteFile(p, []byte(`{"kem":"AA","sig":"AA"}`), 0o600)
	if _, _, err := LoadOrCreateIdentity(p); err == nil {
		t.Fatal("corrupt identity must not be silently replaced")
	}
}

func TestPaths(t *testing.T) {
	p := Paths{Dir: "/d"}
	for _, s := range []string{p.Config(), p.Identity(), p.Phones(), p.Pairing()} {
		if !strings.HasPrefix(s, filepath.Clean("/d")) {
			t.Fatalf("path %q", s)
		}
	}
}

func TestIdentityStoreDefaultAndDefaultDir(t *testing.T) {
	c, err := Load(t.TempDir())
	if err != nil || c.IdentityStore != "auto" {
		t.Fatalf("identity_store default %q %v", c.IdentityStore, err)
	}
	t.Setenv("SILO_HOME", "/tmp/elsewhere")
	d, err := DefaultDir()
	if err != nil || d == "/tmp/elsewhere" || filepath.Base(d) != "silo" {
		t.Fatalf("DefaultDir must ignore SILO_HOME: %q %v", d, err)
	}
}
