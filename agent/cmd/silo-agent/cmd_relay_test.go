package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/relayapi"
)

// pushRecorder is a relay that answers POST /v1/push with status and records
// the envelope kinds.
func pushRecorder(t *testing.T, status int) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var kinds []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Envelope struct {
				Kind string `json:"kind"`
			} `json:"envelope"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		kinds = append(kinds, body.Envelope.Kind)
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"apns_id":"x"}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), kinds...) }
}

// tlsPushRecorder is pushRecorder over https (backup lists are https only);
// the CLI is made to trust it.
func tlsPushRecorder(t *testing.T, status int) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var kinds []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Envelope struct {
				Kind string `json:"kind"`
			} `json:"envelope"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		kinds = append(kinds, body.Envelope.Kind)
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"apns_id":"x"}`))
	}))
	t.Cleanup(srv.Close)
	old := relayHTTP
	relayHTTP = srv.Client() // every httptest TLS server uses the same test certificate
	t.Cleanup(func() { relayHTTP = old })
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), kinds...) }
}

func seedGrantedPhone(t *testing.T, home, name string) *testphone.Phone {
	t.Helper()
	id, _, _ := config.LoadOrCreateIdentity(config.Paths{Dir: home}.Identity())
	p, _ := testphone.New(name)
	g, _ := msg.SignGrant(p.Identity, id.ID(), time.Now())
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	if err := st.Put(store.Phone{ID: p.ID(), Name: p.Name, KEM: p.Identity.KEMPublic(), Sig: p.Identity.SigPublic(), Grant: &g, PairedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return p
}

func stubRestart(t *testing.T) *int {
	t.Helper()
	n := 0
	old := restartAgent
	restartAgent = func(*env, config.Config) { n++ }
	t.Cleanup(func() { restartAgent = old })
	return &n
}

func TestRelaySetTellsPhonesThroughTheOldRelay(t *testing.T) {
	oldRelay, kinds := pushRecorder(t, http.StatusOK)
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", oldRelay.URL, "--listen", "127.0.0.1")
	p := seedGrantedPhone(t, home, "Alice's iPhone")
	noGrant := seedPhone(t, home) // paired without a relay: cannot be told
	_ = noGrant
	withRelayInfo(t, relayapi.Info{V: 1, Mode: relayapi.ModePublic, Push: relayapi.PushDirect})
	restarts := stubRestart(t)

	code, out, errs := run(t, home, "relay", "set", "https://relay.example.com")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if cfg, _ := config.Load(home); cfg.RelayURL != "https://relay.example.com" {
		t.Fatalf("config relay %q", cfg.RelayURL)
	}
	if k := kinds(); len(k) != 1 || k[0] != "relay_update" {
		t.Fatalf("pushed %v", k)
	}
	moves, _ := (&relaymove.Store{Path: config.Paths{Dir: home}.RelayMoves()}).List()
	if len(moves) != 1 || moves[0].PhoneID != p.ID() || !moves[0].Pushed || moves[0].Via != oldRelay.URL {
		t.Fatalf("moves %+v", moves)
	}
	if !strings.Contains(out, "Open Silo") || !strings.Contains(out, "pair it again") || *restarts != 1 {
		t.Fatalf("restarts=%d out:\n%s", *restarts, out)
	}

	// status lists the move until the phone confirms.
	if code, out, _ := run(t, home, "status"); code != 0 || !strings.Contains(out, "Moving to") || !strings.Contains(out, p.Name) {
		t.Fatalf("status:\n%s", out)
	}
	// Setting the same relay again is a no-op.
	if code, out, _ := run(t, home, "relay", "set", "https://relay.example.com/"); code != 0 || !strings.Contains(out, "already") {
		t.Fatalf("again: %d %s", code, out)
	}
	// Unpairing the phone drops its move.
	run(t, home, "unpair", p.ID())
	if l, _ := (&relaymove.Store{Path: config.Paths{Dir: home}.RelayMoves()}).List(); len(l) != 0 {
		t.Fatalf("move kept after unpair: %+v", l)
	}
}

func TestRelaySetOff(t *testing.T) {
	oldRelay, kinds := pushRecorder(t, http.StatusOK)
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", oldRelay.URL, "--listen", "127.0.0.1")
	seedGrantedPhone(t, home, "Alice's iPhone")
	stubRestart(t)
	code, out, errs := run(t, home, "relay", "set", "off", "--no-restart")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if cfg, _ := config.Load(home); cfg.RelayURL != "" {
		t.Fatalf("relay %q", cfg.RelayURL)
	}
	if k := kinds(); len(k) != 1 || k[0] != "relay_update" {
		t.Fatalf("pushed %v", k)
	}
	if l, _ := (&relaymove.Store{Path: config.Paths{Dir: home}.RelayMoves()}).List(); len(l) != 0 {
		t.Fatalf("a move to no relay is done once pushed: %+v", l)
	}
	if !strings.Contains(out, "Tailscale") {
		t.Fatalf("should explain requests then only arrive while Silo is open:\n%s", out)
	}
}

func TestRelaySetRefusesUnreachableRelayWithoutForce(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "off")
	stubRestart(t)
	// relayInfoFunc is offline in tests.
	if code, _, errs := run(t, home, "relay", "set", "https://relay.example.com"); code != 1 || !strings.Contains(errs, "--force") {
		t.Fatalf("%d %s", code, errs)
	}
	if cfg, _ := config.Load(home); cfg.RelayURL != "" {
		t.Fatal("config changed")
	}
	if code, _, errs := run(t, home, "relay", "set", "--force", "https://relay.example.com"); code != 0 {
		t.Fatalf("--force: %d %s", code, errs)
	}
	if code, _, _ := run(t, home, "relay", "set", "ftp://x"); code != 2 {
		t.Fatal("bad URL must be a usage error")
	}
	if code, _, _ := run(t, home, "relay"); code != 2 {
		t.Fatal("usage")
	}
}

// Until phones are moved with `relay set`, changing the relay with init
// leaves them unreachable: say so and name them.
func TestInitRelayChangeWarnsAboutPairedPhones(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "https://old.example")
	seedGrantedPhone(t, home, "Alice's iPhone")
	code, out, _ := run(t, home, "init", "--relay", "https://new.example")
	if code != 0 || !strings.Contains(out, "Alice's iPhone") || !strings.Contains(out, "relay set") {
		t.Fatalf("%d\n%s", code, out)
	}
	// No warning when the relay does not change.
	if _, out, _ := run(t, home, "init", "--relay", "https://new.example"); strings.Contains(out, "relay set") {
		t.Fatalf("spurious warning:\n%s", out)
	}
}

// seedV12Phone pairs a phone that supports backup relays (§6.8).
func seedV12Phone(t *testing.T, home, name string) *testphone.Phone {
	t.Helper()
	p := seedGrantedPhone(t, home, name)
	st, _ := store.Open(config.Paths{Dir: home}.Phones())
	rec, _ := st.Get(p.ID())
	rec.Features = []string{msg.FeatureRelays}
	if err := st.Put(rec); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRelaySetSeveralRelays(t *testing.T) {
	primary, kinds := tlsPushRecorder(t, http.StatusOK)
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", primary.URL, "--listen", "127.0.0.1")
	v12 := seedV12Phone(t, home, "New iPhone")
	seedGrantedPhone(t, home, "Old iPhone")
	withRelayInfo(t, relayapi.Info{V: 1, Mode: relayapi.ModePublic, Push: relayapi.PushDirect})
	stubRestart(t)

	// Same primary plus a backup: only the phone that supports backups is told.
	code, out, errs := run(t, home, "relay", "set", primary.URL, "https://backup.example", "--no-restart")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	cfg, _ := config.Load(home)
	if cfg.RelayURL != primary.URL || len(cfg.BackupRelays) != 1 || cfg.BackupRelays[0] != "https://backup.example" {
		t.Fatalf("config %+v %v", cfg.RelayURL, cfg.BackupRelays)
	}
	if k := kinds(); len(k) != 1 || k[0] != "relay_update" {
		t.Fatalf("pushed %v", k)
	}
	moves, _ := (&relaymove.Store{Path: config.Paths{Dir: home}.RelayMoves()}).List()
	if len(moves) != 1 || moves[0].PhoneID != v12.ID() || !moves[0].List {
		t.Fatalf("moves %+v", moves)
	}
	if !strings.Contains(out, "Old iPhone") || !strings.Contains(out, "primary relay only") {
		t.Fatalf("should say the old phone keeps the primary only:\n%s", out)
	}
	// Setting the same list again is a no-op.
	if code, out, _ := run(t, home, "relay", "set", primary.URL+"/", "https://backup.example", "--no-restart"); code != 0 || !strings.Contains(out, "already") {
		t.Fatalf("again: %d %s", code, out)
	}
}

func TestRelayAddRemove(t *testing.T) {
	primary, kinds := tlsPushRecorder(t, http.StatusOK)
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", primary.URL, "--listen", "127.0.0.1")
	withRelayInfo(t, relayapi.Info{V: 1, Mode: relayapi.ModePublic, Push: relayapi.PushDirect})
	restarts := stubRestart(t)

	if code, out, errs := run(t, home, "relay", "add", "https://b.example"); code != 0 {
		t.Fatalf("add: %d %s %s", code, out, errs)
	}
	if code, _, errs := run(t, home, "relay", "add", "--no-restart", "https://c.example"); code != 0 {
		t.Fatalf("add: %s", errs)
	}
	cfg, _ := config.Load(home)
	if got := cfg.Relays(); len(got) != 3 || got[1] != "https://b.example" || got[2] != "https://c.example" {
		t.Fatalf("relays %v", got)
	}
	if *restarts != 1 {
		t.Fatalf("restarts %d", *restarts)
	}
	// A fourth relay is too many; a duplicate is refused.
	if code, _, errs := run(t, home, "relay", "add", "https://d.example"); code != 2 || !strings.Contains(errs, "at most") {
		t.Fatalf("fourth: %d %s", code, errs)
	}
	if code, out, _ := run(t, home, "relay", "add", "https://B.example/"); code != 0 || !strings.Contains(out, "already") {
		t.Fatalf("duplicate: %d %s", code, out)
	}
	// Removing the primary promotes the first backup.
	if code, _, errs := run(t, home, "relay", "remove", primary.URL, "--no-restart"); code != 0 {
		t.Fatalf("remove: %s", errs)
	}
	cfg, _ = config.Load(home)
	if got := cfg.Relays(); len(got) != 2 || cfg.RelayURL != "https://b.example" {
		t.Fatalf("after remove %v", got)
	}
	if code, _, errs := run(t, home, "relay", "remove", "https://nowhere.example"); code != 1 || !strings.Contains(errs, "not one of") {
		t.Fatalf("remove unknown: %d %s", code, errs)
	}
	if k := kinds(); len(k) != 0 {
		t.Fatalf("no phones, nothing to push: %v", k)
	}
	// set off clears the whole list.
	if code, _, errs := run(t, home, "relay", "set", "off", "--no-restart"); code != 0 {
		t.Fatalf("off: %s", errs)
	}
	if cfg, _ = config.Load(home); len(cfg.Relays()) != 0 || cfg.BackupRelays != nil {
		t.Fatalf("off: %v", cfg.Relays())
	}
	for _, args := range [][]string{
		{"relay", "set", "off", "https://a.example"},
		{"relay", "set", "https://a.example", "https://a.example/"},
		{"relay", "set", "https://a.example", "ftp://b"},
		{"relay", "add"},
		{"relay", "remove"},
		{"relay", "add", "https://a.example", "https://b.example"},
		{"relay", "move"},
	} {
		if code, _, _ := run(t, home, args...); code != 2 {
			t.Errorf("%v: code %d, want usage error", args, code)
		}
	}
}

// relay add checks the new relay like relay set does.
func TestRelayAddRefusesUnreachableRelayWithoutForce(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "https://a.example")
	stubRestart(t)
	if code, _, errs := run(t, home, "relay", "add", "https://b.example"); code != 1 || !strings.Contains(errs, "--force") {
		t.Fatalf("%d %s", code, errs)
	}
	if code, _, errs := run(t, home, "relay", "add", "https://b.example", "--force", "--no-restart"); code != 0 {
		t.Fatalf("--force: %s", errs)
	}
}

// Old phones are told when the primary changes even though they never see
// the backups; pushes go through the previous list with failover.
func TestRelaySetNewPrimaryTellsEveryPhoneThroughThePreviousList(t *testing.T) {
	down := httptest.NewTLSServer(http.NotFoundHandler())
	down.Close()
	backup, kinds := tlsPushRecorder(t, http.StatusOK)
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", down.URL, "--listen", "127.0.0.1")
	cfg, _ := config.Load(home)
	cfg.BackupRelays = []string{backup.URL}
	_ = config.Save(home, cfg)
	seedGrantedPhone(t, home, "Old iPhone")
	withRelayInfo(t, relayapi.Info{V: 1, Mode: relayapi.ModePublic, Push: relayapi.PushDirect})
	stubRestart(t)
	code, out, errs := run(t, home, "relay", "set", "https://new.example", "--no-restart")
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if k := kinds(); len(k) != 1 || k[0] != "relay_update" {
		t.Fatalf("the backup should have carried the relay_update: %v\n%s", k, out)
	}
}

func TestStatusListsEveryRelay(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "https://a.example")
	cfg, _ := config.Load(home)
	cfg.ListenAddr, cfg.Port = "127.0.0.1", 1
	cfg.BackupRelays = []string{"https://b.example"}
	_ = config.Save(home, cfg)
	withRelayInfo(t, relayapi.Info{V: 1, Impl: "silo-relayd", Version: "0.3.0", Mode: "public", Push: "direct"})
	code, out, errs := run(t, home, "status")
	if code != 0 || !strings.Contains(out, "https://a.example (primary") || !strings.Contains(out, "https://b.example (backup") {
		t.Fatalf("%d %s\n%s", code, errs, out)
	}
	code, out, _ = run(t, home, "status", "--json")
	var js struct {
		Relay struct {
			URL string `json:"url"`
		} `json:"relay"`
		Relays []struct {
			URL  string         `json:"url"`
			Role string         `json:"role"`
			Info *relayapi.Info `json:"info"`
		} `json:"relays"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &js) != nil || js.Relay.URL != "https://a.example" || len(js.Relays) != 2 ||
		js.Relays[1].Role != "backup" || js.Relays[1].Info == nil {
		t.Fatalf("status --json: %s", out)
	}
}

func TestInitRelayKeepsBackupsDistinct(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "https://a.example")
	cfg, _ := config.Load(home)
	cfg.BackupRelays = []string{"https://b.example", "https://c.example"}
	_ = config.Save(home, cfg)
	if code, _, errs := run(t, home, "init", "--relay", "https://b.example"); code != 0 {
		t.Fatal(errs)
	}
	if cfg, _ = config.Load(home); strings.Join(cfg.Relays(), " ") != "https://b.example https://c.example" {
		t.Fatalf("%v", cfg.Relays())
	}
	if code, out, _ := run(t, home, "init", "--relay", "off"); code != 0 || !strings.Contains(out, "backup") {
		t.Fatalf("off: %s", out)
	}
	if cfg, _ = config.Load(home); len(cfg.Relays()) != 0 || cfg.BackupRelays != nil {
		t.Fatalf("%v", cfg.Relays())
	}
}

func TestSetWebSockets(t *testing.T) {
	rs := []relayStatus{{URL: "https://a.example"}, {URL: "https://b.example"}, {URL: "https://c.example"}}
	setWebSockets(rs, []daemon.RelayState{{URL: "https://A.example/", Connected: true}, {URL: "https://b.example"}})
	if rs[0].WebSocket != "connected" || rs[1].WebSocket != "disconnected" || rs[2].WebSocket != "" {
		t.Fatalf("%+v", rs)
	}
}

// Phones reject a relay list with an http entry, so backups need https; a
// single http relay stays allowed for development.
func TestRelayBackupsNeedHTTPS(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "http://127.0.0.1:8787")
	stubRestart(t)
	if code, _, errs := run(t, home, "relay", "add", "https://b.example", "--force", "--no-restart"); code != 2 || !strings.Contains(errs, "https") {
		t.Fatalf("http primary + backup: %d %s", code, errs)
	}
	if code, _, errs := run(t, home, "relay", "set", "https://a.example", "http://127.0.0.1:9", "--force", "--no-restart"); code != 2 || !strings.Contains(errs, "https") {
		t.Fatalf("http backup: %d %s", code, errs)
	}
	if code, _, errs := run(t, home, "relay", "set", "http://127.0.0.1:9", "--force", "--no-restart"); code != 0 {
		t.Fatalf("single http relay: %d %s", code, errs)
	}
	run(t, home, "relay", "set", "https://a.example", "https://b.example", "--force", "--no-restart")
	if code, _, errs := run(t, home, "init", "--relay", "http://127.0.0.1:9"); code != 2 || !strings.Contains(errs, "https") {
		t.Fatalf("init --relay http with backups: %d %s", code, errs)
	}
}

// A hand-edited config.json with bad backups does not lock the user out:
// commands work, say what was ignored, and `relay set` fixes it.
func TestBadBackupsInConfigAreReportedNotFatal(t *testing.T) {
	home := t.TempDir()
	run(t, home, "init", "--identity-store", "file", "--relay", "https://a.example")
	raw, _ := os.ReadFile(config.Paths{Dir: home}.Config())
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["backup_relays"] = []string{"http://b.example", "https://a.example/"}
	raw, _ = json.Marshal(m)
	_ = os.WriteFile(config.Paths{Dir: home}.Config(), raw, 0o600)
	stubRestart(t)
	code, out, errs := run(t, home, "status")
	if code != 0 || !strings.Contains(out+errs, "ignored") {
		t.Fatalf("status: %d\n%s\n%s", code, out, errs)
	}
	if code, _, errs := run(t, home, "relay", "set", "https://a.example", "https://c.example", "--force", "--no-restart"); code != 0 {
		t.Fatalf("relay set: %s", errs)
	}
	if cfg, _ := config.Load(home); len(cfg.RelayWarnings) != 0 || len(cfg.Relays()) != 2 {
		t.Fatalf("%v %v", cfg.Relays(), cfg.RelayWarnings)
	}
}
