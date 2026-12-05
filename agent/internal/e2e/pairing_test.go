package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/daemon"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// TestPairConfirmedOnDesktop: direct long-poll answers 200 after the user
// says yes, the phone is stored, and pair_ack "paired" goes through the relay.
func TestPairConfirmedOnDesktop(t *testing.T) {
	r := startRelayed(t)
	res := r.pairAs(r.phone, nil, "y\n")
	if res.code != http.StatusOK || !res.confirmed || res.err != nil {
		t.Fatalf("%+v", res)
	}
	if _, ok := r.d.Store().Get(r.phone.ID()); !ok {
		t.Fatal("phone not stored")
	}
	if !r.phone.IsConfirmed(r.d.Identity().ID()) {
		t.Fatal("phone does not consider the desktop confirmed")
	}
	if acks := r.waitAcks(1); acks[0] != msg.PairAckPaired {
		t.Fatalf("acks %v", acks)
	}
}

// TestPairDeclinedOnDesktop: "n" → 403, nothing stored, pair_ack declined.
func TestPairDeclinedOnDesktop(t *testing.T) {
	r := startRelayed(t)
	res := r.pairAs(r.phone, nil, "n\n")
	if res.code != http.StatusForbidden || res.confirmed {
		t.Fatalf("%+v", res)
	}
	if len(r.d.Store().Phones()) != 0 {
		t.Fatal("declined phone stored")
	}
	if r.phone.Desktop(r.d.Identity().ID()) != nil {
		t.Fatal("phone must forget the desktop after 403")
	}
	if acks := r.waitAcks(1); acks[0] != msg.PairAckDeclined {
		t.Fatalf("acks %v", acks)
	}
}

// TestPairNotConfirmedInTime: nobody answers; the hold ends with 408.
func TestPairNotConfirmedInTime(t *testing.T) {
	e := startWith(t, daemon.Options{PairHold: 300 * time.Millisecond})
	start := time.Now()
	res := e.pairAs(e.phone, nil, "")
	if res.code != http.StatusRequestTimeout {
		t.Fatalf("%+v", res)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("hold did not end with PairHold")
	}
	if len(e.d.Store().Phones()) != 0 {
		t.Fatal("unconfirmed phone stored")
	}
}

// TestCapturedQRSecondPhone: an attacker's phone uses a captured QR first.
// The desktop prompt names the attacker's phone and fingerprint; the user
// declines and nothing is paired, and the secret is spent for everyone.
func TestCapturedQRSecondPhone(t *testing.T) {
	r := startRelayed(t)
	attacker, _ := testphone.New("Definitely Your iPhone")
	scanned, secret := r.startPairing()
	res := r.pairScanned(attacker, scanned, secret, nil, "n\n")
	if res.code != http.StatusForbidden {
		t.Fatalf("attacker: %+v", res)
	}
	wantPrompt := `Phone "Definitely Your iPhone" (fingerprint ` + msg.Fingerprint(attacker.Identity.SigPublic()) + `) wants to pair. Code: ` +
		msg.FormatSAS(msg.SAS(r.d.Identity().ID(), attacker.ID(), secret))
	if !strings.Contains(res.prompt, wantPrompt) {
		t.Fatalf("prompt %q\nwant %q", res.prompt, wantPrompt)
	}
	if len(r.d.Store().Phones()) != 0 {
		t.Fatal("attacker phone stored")
	}
	// The owner's phone can't reuse the spent code.
	pc, _ := r.phone.PairConfirm(scanned)
	if _, code, _ := testphone.Deliver(context.Background(), scanned.Endpoints, "", "", false, pc); code != http.StatusUnauthorized {
		t.Fatalf("reused code: %d", code)
	}
}

// TestPairViaRelay: the phone can't reach the inbox; pair_confirm travels
// over the relay WebSocket, the user confirms, and pair_ack tells the phone.
func TestPairViaRelay(t *testing.T) {
	r := startRelayed(t)
	r.connected(t)
	res := r.pairAs(r.phone, []string{"http://127.0.0.1:1"}, "y\n")
	if res.code != http.StatusAccepted || !strings.Contains(res.via, "/v1/relay/") || !res.confirmed {
		t.Fatalf("%+v", res)
	}
	if acks := r.waitAcks(1); acks[0] != msg.PairAckPaired {
		t.Fatalf("acks %v", acks)
	}
	if !r.phone.IsConfirmed(r.d.Identity().ID()) {
		t.Fatal("pair_ack did not confirm the desktop on the phone")
	}
	if _, ok := r.d.Store().Get(r.phone.ID()); !ok {
		t.Fatal("phone not stored")
	}
}

// TestRelayFloodFromUnknownSenderDoesNotBlockPairedPhone: junk aimed at the
// desktop over the relay uses the shared bucket; the paired phone's answer
// gets through on its own bucket.
func TestRelayFloodFromUnknownSenderDoesNotBlockPairedPhone(t *testing.T) {
	r := startRelayed(t, func(c *config.Config) { c.Endpoints = []string{"http://127.0.0.1:1"} }) // replies go via the relay
	r.pairVia([]string{r.inbox})
	r.connected(t)

	stranger, _ := proto.GenerateIdentity()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var sent atomic.Int64
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				pt, _ := json.Marshal(msg.SignResponse{Status: msg.StatusDenied})
				env, _ := proto.Seal(stranger, r.d.Identity().Peer(), proto.KindSignResponse, proto.RandomID(), time.Now(), pt)
				raw, _ := json.Marshal(env)
				if resp, err := http.Post(r.url+"/v1/relay/"+r.d.Identity().ID(), "application/json", bytes.NewReader(raw)); err == nil {
					resp.Body.Close()
					sent.Add(1)
				}
			}
		}()
	}
	defer func() { cancel(); wg.Wait() }()
	for sent.Load() < 50 { // the unknown bucket (burst 10) is long exhausted
		time.Sleep(5 * time.Millisecond)
	}
	c, closeFn := r.client()
	defer closeFn()
	data := []byte("signed during a flood")
	sig, err := c.Sign(r.pub(), data)
	if err != nil {
		t.Fatalf("sign during flood: %v", err)
	}
	if err := r.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	waitLog(t, r.env, "dropping relay envelopes over the rate limit")
}
