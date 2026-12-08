package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/leros1337/silo/agent/internal/listener"
	"github.com/leros1337/silo/proto/go/proto"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/agent/internal/tombstone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/relayapi"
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
	// The relay is unreachable in tests: the allowlist entry is shown, marked
	// as needed for private relays only.
	entry := `["` + id.ID() + `"]`
	if !strings.Contains(out, entry) || !strings.Contains(out, "private") {
		t.Fatalf("allowlist entry %s missing from:\n%s", entry, out)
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

func TestInitDefaultsRelayAndAllowsOff(t *testing.T) {
	home := t.TempDir()
	if code, _, errs := run(t, home, "init", "--identity-store", "file"); code != 0 {
		t.Fatalf("init: %d %s", code, errs)
	}
	if cfg, _ := config.Load(home); cfg.RelayURL != config.DefaultRelayURL {
		t.Fatalf("relay = %q, want default %q", cfg.RelayURL, config.DefaultRelayURL)
	}
	if code, _, errs := run(t, home, "init", "--relay", "off"); code != 0 {
		t.Fatalf("init --relay off: %d %s", code, errs)
	}
	if cfg, _ := config.Load(home); cfg.RelayURL != "" {
		t.Fatalf("relay = %q after --relay off", cfg.RelayURL)
	}
	// An explicit "off" sticks on re-init.
	if code, _, _ := run(t, home, "init"); code != 0 {
		t.Fatal("re-init failed")
	}
	if cfg, _ := config.Load(home); cfg.RelayURL != "" {
		t.Fatalf("re-init re-enabled the relay: %q", cfg.RelayURL)
	}
}

func seedPhone(t *testing.T, home string) *testphone.Phone {
	t.Helper()
	p, _ := testphone.New("Alice's iPhone")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	var keys []store.Key
	for _, k := range p.KeyInfos() {
		keys = append(keys, store.Key{Name: "GitHub", Blob: k.Blob, Policy: "biometry"})
	}
	if err := st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(),
		Keys: keys, PairedAt: time.Now()}); err != nil {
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
	cfg.PipeName = `\\.\pipe\silo-test-none-` + proto.RandomID()
	if err := config.Save(home, cfg); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, home, "status")
	if code != 0 || !strings.Contains(out, "Alice's iPhone") || !strings.Contains(out, "not running") || !strings.Contains(out, "identity: file") {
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
	// Keep the test hermetic: never touch the developer's real config dir,
	// and never contact a real relay (init defaults to the public one).
	os.Setenv("SILO_HOME", os.TempDir())
	relayInfoFunc = offlineRelay
	stdinIsTTY = func() bool { return false }
	os.Exit(m.Run())
}

func offlineRelay(context.Context, string) (relayapi.Info, error) {
	return relayapi.Info{}, errors.New("relay unreachable (test)")
}

func withRelayInfo(t *testing.T, info relayapi.Info) {
	t.Helper()
	relayInfoFunc = func(context.Context, string) (relayapi.Info, error) { return info, nil }
	t.Cleanup(func() { relayInfoFunc = offlineRelay })
}

func TestInitAllowlistOnlyForPrivateRelays(t *testing.T) {
	cases := []struct {
		info      relayapi.Info
		allowlist bool
		want      string
	}{
		{relayapi.Info{V: 1, Mode: "public", Push: "direct", APNsTopics: []string{"pro.neechan.silo"}}, false, "public"},
		{relayapi.Info{V: 1, Mode: "private", Push: "direct", APNsTopics: []string{"pro.neechan.silo"}}, true, "allowlist"},
		{relayapi.Info{V: 1, Mode: "public", Push: "none"}, false, "no notifications"},
	}
	for _, c := range cases {
		withRelayInfo(t, c.info)
		home := t.TempDir()
		code, out, errs := run(t, home, "init", "--identity-store", "file", "--relay", "https://relay.example")
		if code != 0 {
			t.Fatalf("%d %s", code, errs)
		}
		if strings.Contains(out, "DESKTOPS") != c.allowlist || !strings.Contains(out, c.want) {
			t.Fatalf("mode=%s push=%s:\n%s", c.info.Mode, c.info.Push, out)
		}
	}
	// --relay off: nothing about relays to configure.
	_, out, _ := run(t, t.TempDir(), "init", "--identity-store", "file", "--relay", "off")
	if strings.Contains(out, "DESKTOPS") {
		t.Fatalf("relay off:\n%s", out)
	}
}

func TestStatusShowsRelayInfo(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "https://relay.example")
	cfg, _ := config.Load(home)
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	withRelayInfo(t, relayapi.Info{V: 1, Impl: "silo-relayd", Version: "0.3.0", Mode: "private", Push: "upstream",
		Upstream: "https://silo-relay.neechan.pro", APNsTopics: []string{"pro.neechan.silo"}})
	code, out, errs := run(t, home, "status")
	if code != 0 || !strings.Contains(out, "private") || !strings.Contains(out, "upstream") || !strings.Contains(out, "silo-relayd") {
		t.Fatalf("%d %s\n%s", code, errs, out)
	}
	code, out, _ = run(t, home, "status", "--json")
	var js struct {
		Relay struct {
			URL  string         `json:"url"`
			Info *relayapi.Info `json:"info"`
		} `json:"relay"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &js) != nil || js.Relay.Info == nil || js.Relay.Info.Push != "upstream" {
		t.Fatalf("status --json relay: %s", out)
	}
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
		if code, _, errs := run(t, home, "start", "--launchd-setenv"); code != 2 || !strings.Contains(errs, "macOS") {
			t.Fatalf("%d %s", code, errs)
		}
	}
	// A socket path over the OS limit fails early with a clear message.
	cfg, _ := config.Load(home)
	cfg.SocketPath = filepath.Join(home, strings.Repeat("s", 120), "agent.sock")
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	if runtime.GOOS != "windows" {
		code, _, errs := run(t, home, "start", "--log-file", filepath.Join(home, "logs", "agent.log"))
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
	cfg.PipeName = `\\.\pipe\silo-test-live-` + proto.RandomID()
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	// Something answering on the agent socket (pipe on Windows), as a running daemon would.
	l, err := listener.Listen(cfg.AgentAddress())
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
	p, _ := testphone.New("Alice's iPhone")
	ml, _ := p.AddMLDSAKey("PQ", "biometry")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	_ = st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(),
		PairedAt: time.Now(), Keys: []store.Key{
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

func TestSoftwareKeysAreLabelledAndHintsPreferSecureEnclave(t *testing.T) {
	home := t.TempDir()
	p, _ := testphone.New("Alice's iPhone")
	soft, _ := p.AddSoftwareKey("Old laptop key", "user_presence", "ssh-ed25519")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	_ = st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(),
		PairedAt: time.Now(), Keys: []store.Key{
			{Name: "Old laptop key", Blob: soft.Blob(), Policy: "user_presence", Storage: "software"}, // first on purpose
			{Name: "Everyday", Blob: p.KeyBlob(), Policy: "user_presence"},
		}})
	code, out, errs := run(t, home, "keys")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	edPub, _ := ssh.ParsePublicKey(soft.Blob())
	if !strings.Contains(out, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edPub)))+" Old laptop key") ||
		!strings.Contains(out, "software key, not hardware-protected") {
		t.Fatalf("software key line / label missing:\n%s", out)
	}
	ec, _ := ssh.ParsePublicKey(p.KeyBlob())
	if !strings.Contains(out, `user.signingkey "key::`+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ec)))+`"`) {
		t.Fatalf("hints should prefer the Secure Enclave key:\n%s", out)
	}

	run(t, home, "init", "--identity-store", "file", "--relay", "off")
	cfg, _ := config.Load(home)
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	code, out, _ = run(t, home, "status")
	if code != 0 || !strings.Contains(out, "Old laptop key") || !strings.Contains(out, "software key, not hardware-protected") {
		t.Fatalf("status:\n%s", out)
	}
	code, out, _ = run(t, home, "status", "--json")
	if code != 0 || !strings.Contains(out, `"storage": "software"`) {
		t.Fatalf("status --json:\n%s", out)
	}
}

func TestPairRefusesWithoutTTY(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off")
	code, _, errs := run(t, home, "pair", "--no-qr")
	if code == 0 || !strings.Contains(errs, "not a terminal") || !strings.Contains(errs, "--yes") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(config.Paths{Dir: home}.Pairing()); err == nil {
		t.Fatal("no pairing session may be created")
	}
}

func TestFingerprintsInStatusAndKeys(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off")
	p := seedPhone(t, home)
	cfg, _ := config.Load(home)
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	_ = config.Save(home, cfg)
	id, _, _ := config.LoadOrCreateIdentity(config.Paths{Dir: home}.Identity())
	phoneFP := msg.Fingerprint(p.Identity.SigPublic())
	code, out, _ := run(t, home, "status")
	if code != 0 || !strings.Contains(out, msg.Fingerprint(id.SigPublic())) || !strings.Contains(out, phoneFP) {
		t.Fatalf("status lacks fingerprints:\n%s", out)
	}
	code, out, _ = run(t, home, "keys")
	if code != 0 || !strings.Contains(out, phoneFP) {
		t.Fatalf("keys lacks the phone fingerprint:\n%s", out)
	}
	code, out, _ = run(t, home, "status", "--json")
	if code != 0 || !strings.Contains(out, `"fingerprint": "`+msg.Fingerprint(id.SigPublic())+`"`) {
		t.Fatalf("status --json:\n%s", out)
	}
}

func TestUnpairPushesPairRevokeOrKeepsTombstone(t *testing.T) {
	for _, tc := range []struct {
		relayStatus int
		wantOut     string
		tombstone   bool
	}{
		{http.StatusOK, "told the phone", false},
		{http.StatusBadGateway, "retries", true},
		{http.StatusNotFound, "no longer knows", false},
	} {
		var mu sync.Mutex
		var kinds []string
		relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Envelope *struct {
					Kind string `json:"kind"`
				} `json:"envelope"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Envelope != nil {
				mu.Lock()
				kinds = append(kinds, body.Envelope.Kind)
				mu.Unlock()
			}
			w.WriteHeader(tc.relayStatus)
			_, _ = w.Write([]byte(`{"apns_id":"x"}`))
		}))
		home := t.TempDir()
		run(t, home, "init", "--identity-store", "file", "--relay", relaySrv.URL)
		id, _, _ := config.LoadOrCreateIdentity(config.Paths{Dir: home}.Identity())
		p, _ := testphone.New("Alice's iPhone")
		g, _ := msg.SignGrant(p.Identity, id.ID(), time.Now())
		st, _ := store.Open(config.Paths{Dir: home}.Phones())
		_ = st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(), Grant: &g, PairedAt: time.Now()})

		code, out, errs := run(t, home, "unpair", p.Name)
		relaySrv.Close()
		if code != 0 || !strings.Contains(out, tc.wantOut) {
			t.Fatalf("relay %d: %d %s %s", tc.relayStatus, code, out, errs)
		}
		mu.Lock()
		if len(kinds) != 1 || kinds[0] != "pair_revoke" {
			t.Fatalf("relay %d: pushed %v", tc.relayStatus, kinds)
		}
		mu.Unlock()
		if _, ok := st.Get(p.ID()); ok {
			t.Fatal("phone not forgotten")
		}
		ts, _ := (&tombstone.Store{Path: config.Paths{Dir: home}.Tombstones()}).List()
		if (len(ts) == 1) != tc.tombstone {
			t.Fatalf("relay %d: tombstones %v", tc.relayStatus, ts)
		}
		if tc.tombstone {
			cfg, _ := config.Load(home)
			cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
			_ = config.Save(home, cfg)
			if code, out, _ := run(t, home, "status"); code != 0 || !strings.Contains(out, "still to be told") || !strings.Contains(out, p.Name) {
				t.Fatalf("status must list the tombstone:\n%s", out)
			}
		}
	}
}

func TestUnpairWithoutGrantExplains(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off")
	p := seedPhone(t, home)
	code, out, _ := run(t, home, "unpair", p.ID())
	if code != 0 || !strings.Contains(out, "next tries to reach this desktop") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestKeysWritePub(t *testing.T) {
	home := t.TempDir()
	p, _ := testphone.New("Alice's iPhone")
	k2, _ := p.AddKey("../evil name", "user_presence")
	k3, _ := p.AddSoftwareKey("GitHub", "user_presence", "ssh-ed25519")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	_ = st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(), PairedAt: time.Now(),
		Keys: []store.Key{
			{Name: "GitHub", Blob: p.KeyBlob(), Policy: "user_presence"},
			{Name: "../evil name", Blob: k2.Blob(), Policy: "user_presence"},
			{Name: "GitHub", Blob: k3.Blob(), Policy: "user_presence", Storage: "software"}, // duplicate name
		}})
	dir := filepath.Join(t.TempDir(), "pubkeys")
	code, out, errs := run(t, home, "keys", "--write-pub", dir)
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"GitHub-2.pub", "GitHub.pub", "_evil_name.pub"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("files %v, want %v", names, want)
	}
	for i, f := range []string{"GitHub.pub", "_evil_name.pub", "GitHub-2.pub"} {
		path := filepath.Join(dir, f)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(raw)
		blobs := [][]byte{p.KeyBlob(), k2.Blob(), k3.Blob()}
		if err != nil || !bytes.Equal(pub.Marshal(), blobs[i]) {
			t.Fatalf("%s: %v", f, err)
		}
		if runtime.GOOS != "windows" {
			st, _ := os.Stat(path)
			if st.Mode().Perm() != 0o644 {
				t.Fatalf("%s mode %v", f, st.Mode().Perm())
			}
		}
		if !strings.Contains(out, path) {
			t.Fatalf("output should name %s:\n%s", path, out)
		}
	}
	// Nothing escaped the directory.
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil name.pub")); err == nil {
		t.Fatal("path traversal")
	}
}

// Phone ids are random base64url and can start with "-": unpair must take its
// argument literally, not as a flag.
func TestUnpairIDStartingWithDash(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off")
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	_ = st.Put(store.Phone{ID: "-dashedPhoneId0000000A", Name: "dash"})
	if code, out, errs := run(t, home, "unpair", "-dashedPhoneId0000000A"); code != 0 || !strings.Contains(out, "Removed") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if code, _, _ := run(t, home, "unpair"); code != 2 {
		t.Fatal("no argument must be a usage error")
	}
	if code, _, _ := run(t, home, "unpair", "a", "b"); code != 2 {
		t.Fatal("two arguments must be a usage error")
	}
}

// Package validators (winget) and users expect --version to exit 0.
func TestVersionFlags(t *testing.T) {
	for _, flag := range []string{"--version", "-version", "-v"} {
		code, out, errs := run(t, t.TempDir(), flag)
		if code != 0 || !strings.HasPrefix(out, "silo-agent ") {
			t.Fatalf("%s: %d %q %q", flag, code, out, errs)
		}
	}
	var out, errb bytes.Buffer
	if code := runMain([]string{"--version"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "silo-agent ") {
		t.Fatalf("without --home: %d %q %q", code, out.String(), errb.String())
	}
}

func TestPathUsage(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{{"path"}, {"path", "add"}} {
		if code, _, errs := run(t, home, args...); code != 2 || !strings.Contains(errs, "usage: silo-agent path") {
			t.Fatalf("%v: %d %q", args, code, errs)
		}
	}
	if !strings.Contains(usage, "path install") {
		t.Error("the command list does not mention path")
	}
}

// status never writes, so it can run against the test binary.
func TestPathStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("reads the real user Path")
	}
	bin := t.TempDir()
	code, out, errs := run(t, t.TempDir(), "path", "status", "--dir", bin)
	if code != 0 || !strings.Contains(out, "PATH link: not installed ("+filepath.Join(bin, "silo-agent")+")") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
}

// winget's validator launches the portable executable with no arguments and
// flags a non-zero exit (Validation-Executable-Error): print the usage to
// stdout and succeed. An unknown command is still a usage error.
func TestNoArgumentsPrintsUsageAndSucceeds(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runMain(nil, &out, &errb); code != 0 || !strings.Contains(out.String(), "usage: silo-agent") || errb.Len() != 0 {
		t.Fatalf("no arguments: %d stdout=%q stderr=%q", code, out.String(), errb.String())
	}
	if code, _, _ := run(t, t.TempDir()); code != 0 {
		t.Fatalf("--home only: %d", code)
	}
}

func TestStartIsTheDaemonAndRunStillWorks(t *testing.T) {
	if !strings.Contains(usage, "  start ") || strings.Contains(usage, "\n  run ") {
		t.Errorf("usage should list start, not run:\n%s", usage)
	}
	home := t.TempDir()
	// Auto-start entries written by 0.1 and 0.2 run `silo-agent run`.
	for _, cmd := range []string{"start", "run"} {
		if code, _, errs := run(t, home, cmd, "--bogus-flag"); code != 2 || !strings.Contains(errs, "silo-agent start") {
			t.Fatalf("%s: %d %q", cmd, code, errs)
		}
	}
}

func TestRestart(t *testing.T) {
	home := t.TempDir()
	if code, _, errs := run(t, home, "restart", "now"); code != 2 || !strings.Contains(errs, "usage: silo-agent restart") {
		t.Fatalf("extra argument: %d %q", code, errs)
	}
	if !strings.Contains(usage, "  restart ") {
		t.Error("usage does not list restart")
	}
}
