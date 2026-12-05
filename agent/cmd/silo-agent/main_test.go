package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/proto"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
)

func run(t *testing.T, home string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runMain(append([]string{"--home", home}, args...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := run(t, t.TempDir(), "version")
	if code != 0 || !strings.HasPrefix(out, "silo-agent ") {
		t.Fatalf("%d %q", code, out)
	}
}

func TestUnknownCommand(t *testing.T) {
	if code, _, errs := run(t, t.TempDir(), "bogus"); code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("%d %q", code, errs)
	}
}

func TestInitCreatesIdentityAndPrintsDesktopsEntry(t *testing.T) {
	home := t.TempDir()
	code, out, errs := run(t, home, "init", "--identity-store", "file", "--relay", "https://relay.example", "--listen", "127.0.0.1", "--name", "testbox")
	if code != 0 {
		t.Fatalf("init: %d %s", code, errs)
	}
	id, created, err := config.LoadOrCreateIdentity(config.Paths{Dir: home}.Identity())
	if err != nil || created {
		t.Fatalf("identity: %v %v", created, err)
	}
	entry := `{"` + id.ID() + `":"` + proto.EncodeB64(id.SigPublic()) + `"}`
	if !strings.Contains(out, entry) {
		t.Fatalf("DESKTOPS entry %s missing from:\n%s", entry, out)
	}
	cfg, _ := config.Load(home)
	if cfg.RelayURL != "https://relay.example" || cfg.ListenAddr != "127.0.0.1" || cfg.Name != "testbox" {
		t.Fatalf("config %+v", cfg)
	}
	// Re-running keeps the identity and existing settings.
	if code, out2, _ := run(t, home, "init"); code != 0 || !strings.Contains(out2, entry) || !strings.Contains(out2, "identity:") {
		t.Fatalf("re-init: %d\n%s", code, out2)
	}
	if cfg2, _ := config.Load(home); cfg2.RelayURL != "https://relay.example" {
		t.Fatal("re-init lost settings")
	}
}

func seedPhone(t *testing.T, home string) *testphone.Phone {
	t.Helper()
	p, _ := testphone.New("Lain's iPhone")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	var keys []store.Key
	for _, k := range p.KeyInfos() {
		keys = append(keys, store.Key{Name: "GitHub", Blob: k.Blob, Policy: "biometry"})
	}
	if err := st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(),
		APNs: "x", APNsEnv: "development", Keys: keys, PairedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKeysPrintsOpenSSHLinesAndHints(t *testing.T) {
	home := t.TempDir()
	p := seedPhone(t, home)
	code, out, errs := run(t, home, "keys", "--email", "dev@example.com")
	if code != 0 {
		t.Fatalf("keys: %d %s", code, errs)
	}
	pub, _ := ssh.ParsePublicKey(p.KeyBlob())
	keyText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	for _, want := range []string{
		keyText + " GitHub",
		`dev@example.com namespaces="git" ` + keyText,
		`git config --global gpg.format ssh`,
		`git config --global user.signingkey "key::` + keyText + `"`,
		ssh.FingerprintSHA256(pub),
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	// The key line must parse as an authorized_keys entry.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "ecdsa-sha2-nistp256 ") {
			if _, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil || comment != "GitHub" {
				t.Fatalf("parse %q: %v %q", line, err, comment)
			}
		}
	}
}

func TestKeysWithoutPhones(t *testing.T) {
	code, out, _ := run(t, t.TempDir(), "keys")
	if code != 1 || !strings.Contains(out+"", "") {
		t.Fatalf("code %d", code)
	}
}

func TestStatusAndUnpair(t *testing.T) {
	home := t.TempDir()
	p := seedPhone(t, home)
	if code, _, errs := run(t, home, "init", "--identity-store", "file"); code != 0 {
		t.Fatal(errs)
	}
	cfg := config.Defaults()
	cfg.IdentityStore = "file"
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1 // nothing listening: health check fails fast
	cfg.SocketPath = filepath.Join(home, "none.sock")
	if err := config.Save(home, cfg); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, home, "status")
	if code != 0 || !strings.Contains(out, "Lain's iPhone") || !strings.Contains(out, "not running") || !strings.Contains(out, "identity: file") {
		t.Fatalf("status: %d %s\n%s", code, errs, out)
	}
	code, out, _ = run(t, home, "status", "--json")
	var js map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &js) != nil || js["id"] == nil {
		t.Fatalf("status --json: %d %s", code, out)
	}
	if code, _, errs := run(t, home, "unpair", p.ID()); code != 0 {
		t.Fatalf("unpair: %s", errs)
	}
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	if len(st.Phones()) != 0 {
		t.Fatal("phone still paired")
	}
	if code, _, _ := run(t, home, "unpair", "nobody"); code != 1 {
		t.Fatal("unpair of unknown phone should fail")
	}
}

func TestMain(m *testing.M) {
	// Keep the test hermetic: never touch the developer's real config dir.
	os.Setenv("SILO_HOME", os.TempDir())
	os.Exit(m.Run())
}

func TestInitMigratesNothingWithFileStore(t *testing.T) {
	home := t.TempDir()
	if code, out, errs := run(t, home, "init", "--identity-store", "file"); code != 0 || !strings.Contains(out, "identity: file") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if code, _, errs := run(t, home, "init", "--identity-store", "vault"); code == 0 || !strings.Contains(errs, "vault") {
		t.Fatalf("bad store accepted: %s", errs)
	}
}

func TestServiceRefusesGoTestBinary(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	code, _, errs := run(t, home, "service", "install")
	if code != 1 || !strings.Contains(errs, "go build") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, _ := run(t, home, "service", "frobnicate"); code != 2 {
		t.Fatalf("unknown subcommand: %d", code)
	}
	if code, _, _ := run(t, home, "service"); code != 2 {
		t.Fatalf("missing subcommand: %d", code)
	}
}

func TestRunRejectsBadFlagsBeforeStarting(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	if runtime.GOOS != "darwin" {
		if code, _, errs := run(t, home, "run", "--launchd-setenv"); code != 2 || !strings.Contains(errs, "macOS") {
			t.Fatalf("%d %s", code, errs)
		}
	}
	// A socket path over the OS limit fails early with a clear message.
	cfg, _ := config.Load(home)
	cfg.SocketPath = filepath.Join(home, strings.Repeat("s", 120), "agent.sock")
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	if runtime.GOOS != "windows" {
		code, _, errs := run(t, home, "run", "--log-file", filepath.Join(home, "logs", "agent.log"))
		if code != 1 || !strings.Contains(errs, "socket_path") {
			t.Fatalf("%d %s", code, errs)
		}
		logged, _ := os.ReadFile(filepath.Join(home, "logs", "agent.log"))
		if !strings.Contains(string(logged), "silo-agent starting") {
			t.Fatalf("log file: %q", logged)
		}
	}
}

func TestStatusShowsLiveEndpointsFromRunningDaemon(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file")
	sockDir, _ := os.MkdirTemp("", "silos")
	defer os.RemoveAll(sockDir)
	cfg, _ := config.Load(home)
	cfg.SocketPath = filepath.Join(sockDir, "a.sock")
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	// Something answering on the agent socket, as a running daemon would.
	l, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(agent.NewKeyring(), c)
		}
	}()
	raw, _ := json.Marshal(daemon.State{PID: 4242, Endpoints: []string{"http://100.64.9.9:7465"}})
	_ = os.WriteFile(config.Paths{Dir: home}.State(), raw, 0o600)

	code, out, errs := run(t, home, "status")
	if code != 0 || !strings.Contains(out, "http://100.64.9.9:7465") || !strings.Contains(out, "live") {
		t.Fatalf("%d %s\n%s", code, errs, out)
	}
}

func TestKeysPrintsMLDSAWithWarning(t *testing.T) {
	home := t.TempDir()
	p, _ := testphone.New("Lain's iPhone")
	ml, _ := p.AddMLDSAKey("PQ", "biometry")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	_ = st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(),
		APNs: "x", APNsEnv: "development", PairedAt: time.Now(), Keys: []store.Key{
			{Name: "PQ", Blob: ml.Blob(), Policy: "biometry"}, // listed first on purpose
			{Name: "Everyday", Blob: p.KeyBlob(), Policy: "presence"},
		}})
	code, out, errs := run(t, home, "keys")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	mlLine := "ssh-mldsa-87 " + base64.StdEncoding.EncodeToString(ml.Blob()) + " PQ"
	if !strings.Contains(out, mlLine) {
		t.Fatalf("missing ML-DSA line in:\n%s", out)
	}
	if !strings.Contains(out, "not accepted by stock OpenSSH") {
		t.Fatal("missing compatibility warning")
	}
	ec, _ := ssh.ParsePublicKey(p.KeyBlob())
	ecText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ec)))
	if !strings.Contains(out, `user.signingkey "key::`+ecText+`"`) {
		t.Fatalf("git hints should use the P-256 key:\n%s", out)
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(mlLine)); err != nil {
		t.Fatalf("x/crypto cannot parse the printed ML-DSA line: %v", err)
	}
}
