package e2e

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/fakerelay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// startWithBackup starts a relayed daemon whose list is the relayed fake
// relay (primary) and a second fake relay (backup) that hands pushes to the
// same phone.
func startWithBackup(t *testing.T) (*relayed, *fakerelay.Relay, *httptest.Server) {
	t.Helper()
	frB := fakerelay.New(fakerelay.Options{})
	srvB := httptest.NewServer(frB)
	t.Cleanup(srvB.Close)
	r := startRelayed(t, func(c *config.Config) { c.BackupRelays = []string{srvB.URL} })
	frB.OnPush, frB.OnFetch = r.fr.OnPush, r.fr.OnFetch
	return r, frB, srvB
}

func waitConnected(t *testing.T, fr *fakerelay.Relay, id string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fr.WaitConnected(ctx, id); err != nil {
		t.Fatalf("desktop websocket: %v", err)
	}
}

// TestBackupRelayCarriesPushAndReply: §6.8 end to end. A phone that supports
// backups learns the list right after pairing, registers at both relays,
// and when the primary goes down the sign request is pushed through the
// backup and the answer comes back over the backup's WebSocket.
func TestBackupRelayCarriesPushAndReply(t *testing.T) {
	r, frB, srvB := startWithBackup(t)
	r.phone.SetFeatures(msg.FeatureRelays)
	desk := r.d.Identity().ID()
	waitConnected(t, r.fr, desk)
	waitConnected(t, frB, desk) // a WebSocket to every relay
	// ... and `status` sees both through the state file.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err := daemon.ReadState(config.Paths{Dir: r.dir}.State())
		if err == nil && len(st.Relays) == 2 && st.Relays[0].Connected && st.Relays[1].Connected && st.Relays[1].URL == srvB.URL {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state file relays: %+v %v", st.Relays, err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	r.pair()
	r.waitMove(t) // relay_update with the list, then phone_update
	waitMovesCleared(t, &relaymove.Store{Path: config.Paths{Dir: r.dir}.RelayMoves()})
	d := r.phone.Desktop(desk)
	if got := d.RelayList(); len(got) != 2 || got[0] != r.url || got[1] != srvB.URL {
		t.Fatalf("phone's relay list %v", got)
	}
	if !frB.Registered(r.phone.ID()) {
		t.Fatal("the phone did not register at the backup")
	}

	// The primary goes down.
	r.fr.SetOffline(desk, true)
	srvA := r.url
	closeServer(t, r)
	r.mu.Lock()
	r.relayOnly = true
	r.mu.Unlock()
	before := frB.Pushes()

	c, closeFn := r.client()
	defer closeFn()
	data := []byte("through the backup")
	sig, err := c.Sign(r.pub(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if frB.Pushes() != before+1 {
		t.Fatalf("backup pushes %d -> %d", before, frB.Pushes())
	}
	if log := r.logBuf.String(); !strings.Contains(log, "trying the next relay") || !strings.Contains(log, "pushed through a backup relay") {
		t.Fatalf("failover not logged:\n%s", log)
	}
	r.mu.Lock()
	via := r.answeredVia[len(r.answeredVia)-1]
	r.mu.Unlock()
	if !strings.HasPrefix(via, srvB.URL) || strings.HasPrefix(via, srvA) {
		t.Fatalf("answer went via %s, want the backup %s", via, srvB.URL)
	}
}

// closeServer stops the primary relay's HTTP server (connections refused).
func closeServer(t *testing.T, r *relayed) {
	t.Helper()
	r.srv.Close()
}

// testphoneDeliverInbox sends a phone -> desktop envelope to the inbox.
func testphoneDeliverInbox(r *relayed, env *proto.Envelope) (string, int, error) {
	return testphone.Deliver(context.Background(), r.d.Endpoints(), "", "", false, env)
}

// TestExistingPairingLearnsBackups: a phone paired before it supported
// backups (or with an app that does not) gets no relay list; once a
// phone_update announces the feature, the desktop sends it (§6.8).
func TestExistingPairingLearnsBackups(t *testing.T) {
	r, frB, srvB := startWithBackup(t)
	desk := r.d.Identity().ID()
	waitConnected(t, r.fr, desk)
	r.pair()
	moves := &relaymove.Store{Path: config.Paths{Dir: r.dir}.RelayMoves()}
	time.Sleep(200 * time.Millisecond)
	if l, _ := moves.List(); len(l) != 0 {
		t.Fatalf("a phone without the feature must not be told: %+v", l)
	}
	if got := r.phone.Desktop(desk).RelayList(); len(got) != 1 {
		t.Fatalf("relay list %v", got)
	}

	r.phone.SetFeatures(msg.FeatureRelays)
	env, err := r.phone.PhoneUpdate(desk)
	if err != nil {
		t.Fatal(err)
	}
	if _, code, err := testphoneDeliverInbox(r, env); err != nil || code != 202 {
		t.Fatalf("phone_update: %d %v", code, err)
	}
	r.waitMove(t)
	waitMovesCleared(t, moves)
	if got := r.phone.Desktop(desk).RelayList(); len(got) != 2 || got[1] != srvB.URL {
		t.Fatalf("relay list %v", got)
	}
	if !frB.Registered(r.phone.ID()) {
		t.Fatal("not registered at the backup")
	}
}
