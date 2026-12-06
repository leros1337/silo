package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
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
