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

func TestRelaysListPrimaryFirst(t *testing.T) {
	c := Config{RelayURL: "https://a.example", BackupRelays: []string{"https://b.example", "https://c.example:8443"}}
	got := c.Relays()
	want := []string{"https://a.example", "https://b.example", "https://c.example:8443"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("Relays() = %v", got)
	}
	if l := (Config{}).Relays(); len(l) != 0 {
		t.Fatalf("no relay: %v", l)
	}
	c.SetRelays([]string{"https://x.example"})
	if c.RelayURL != "https://x.example" || c.BackupRelays != nil {
		t.Fatalf("SetRelays one: %+v", c)
	}
	c.SetRelays(nil)
	if c.RelayURL != "" || c.BackupRelays != nil {
		t.Fatalf("SetRelays none: %+v", c)
	}
}

func TestValidateRelays(t *testing.T) {
	ok := [][]string{
		nil,
		{"https://a.example"},
		{"http://127.0.0.1:8787"}, // a single development relay may be plain http
		{"https://a.example", "https://b.example", "https://c.example"},
		{"https://xn--bcher-kva.example"},
	}
	for _, l := range ok {
		if err := ValidateRelays(l); err != nil {
			t.Errorf("%v: %v", l, err)
		}
	}
	bad := map[string][]string{
		"too many":       {"https://a.example", "https://b.example", "https://c.example", "https://d.example"},
		"duplicate":      {"https://a.example", "https://b.example", "https://A.example:0443/"},
		"scheme":         {"https://a.example", "ftp://b.example"},
		"no host":        {"https://"},
		"empty":          {""},
		"http backup":    {"https://a.example", "http://127.0.0.1:8787"}, // phones reject the whole relay_update
		"http primary":   {"http://127.0.0.1:8787", "https://b.example"},
		"non-ASCII host": {"https://bücher.example"},
	}
	for name, l := range bad {
		if err := ValidateRelays(l); err == nil {
			t.Errorf("%s: accepted %v", name, l)
		}
	}
	if err := ValidateRelays([]string{"https://a.example", "http://b.example"}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("the error should say backups need https: %v", err)
	}
}

// Load never fails on the relays (a hand-edited relay_url that v1.1
// tolerated must not lock the user out of `relay set`); bad backups are
// left out of the list and reported.
func TestLoadToleratesBadRelays(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) {
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"port":7465,"relay_url":"https://a.example"}`)
	if c, err := Load(dir); err != nil || len(c.Relays()) != 1 || len(c.RelayWarnings) != 0 {
		t.Fatalf("v1 config: %+v %v %v", c.Relays(), c.RelayWarnings, err)
	}
	write(`{"port":7465,"relay_url":"relay.example.com"}`)
	if c, err := Load(dir); err != nil || c.RelayURL != "relay.example.com" {
		t.Fatalf("hand-edited primary: %v", err)
	}
	write(`{"port":7465,"relay_url":"https://a.example","backup_relays":["https://a.example/","http://b.example","https://c.example","https://d.example","https://e.example"]}`)
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Relays(), " "); got != "https://a.example https://c.example https://d.example" {
		t.Fatalf("relays %q", got)
	}
	if len(c.RelayWarnings) != 3 { // duplicate, http, one too many
		t.Fatalf("warnings %q", c.RelayWarnings)
	}
	write(`{"port":7465,"backup_relays":["https://b.example"]}`)
	if c, err := Load(dir); err != nil || len(c.Relays()) != 0 || len(c.RelayWarnings) != 1 {
		t.Fatalf("backups without a primary: %v %v %v", c.Relays(), c.RelayWarnings, err)
	}
	write(`{"port":7465,"relay_url":"http://127.0.0.1:8787","backup_relays":["https://b.example"]}`)
	if c, err := Load(dir); err != nil || len(c.Relays()) != 1 || len(c.RelayWarnings) != 1 {
		t.Fatalf("http primary with backups: %v %v %v", c.Relays(), c.RelayWarnings, err)
	}
}

func TestSaveOmitsEmptyBackups(t *testing.T) {
	dir := t.TempDir()
	c := Defaults()
	c.RelayURL = "https://a.example"
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if strings.Contains(string(raw), "backup_relays") {
		t.Fatalf("v1 shape must not grow backup_relays: %s", raw)
	}
	c.BackupRelays = []string{"https://b.example"}
	_ = Save(dir, c)
	raw, _ = os.ReadFile(filepath.Join(dir, "config.json"))
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if b, _ := m["backup_relays"].([]any); len(b) != 1 {
		t.Fatalf("%s", raw)
	}
}

func TestNotificationsSetting(t *testing.T) {
	c := Defaults()
	if !c.NotificationsOn() {
		t.Fatal("notifications are on by default")
	}
	c.SetNotifications(false)
	b, _ := json.Marshal(c)
	if c.NotificationsOn() || !strings.Contains(string(b), `"notifications":false`) {
		t.Fatalf("off: %s", b)
	}
	c.SetNotifications(true)
	b, _ = json.Marshal(c)
	if !c.NotificationsOn() || strings.Contains(string(b), "notifications") {
		t.Fatalf("on is stored as absent: %s", b)
	}
}
