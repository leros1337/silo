package e2e

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/testphone"
	"github.com/leros1337/silo/agent/internal/tombstone"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// staleResponse is a sign_response from the phone, as it would send after
// being unpaired.
func staleResponse(t *testing.T, e *env) *proto.Envelope {
	t.Helper()
	pt := []byte(`{"status":"denied"}`)
	env, err := proto.Seal(e.phone.Identity, e.d.Identity().Peer(), proto.KindSignResponse, proto.RandomID(), time.Now(), pt)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// TestPhoneUnpairsDesktop: the phone sends pair_revoke; the desktop drops
// the phone's keys at once and fails its pending sign promptly; afterwards
// the phone is an unknown sender.
func TestPhoneUnpairsDesktop(t *testing.T) {
	e := start(t, 30*time.Second, directPush, "")
	e.pair()
	e.phone.Decide = func(msg.SignRequest) testphone.Decision { return testphone.Ignore } // a request left pending
	c, closeFn := e.client()
	defer closeFn()
	signErr := make(chan error, 1)
	go func() { _, err := c.Sign(e.pub(), []byte("pending")); signErr <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for e.d.Pending() != 1 {
		if time.Now().After(deadline) {
			t.Fatal("request never pending")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	delivered, err := e.phone.Unpair(context.Background(), e.d.Identity().ID())
	if err != nil || !delivered {
		t.Fatalf("unpair: %v %v", delivered, err)
	}
	select {
	case err := <-signErr:
		if err == nil {
			t.Fatal("pending sign must fail")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pending sign not failed promptly")
	}
	if time.Since(start) > 3*time.Second || e.d.Pending() != 0 {
		t.Fatal("not prompt")
	}
	c2, close2 := e.client()
	defer close2()
	if keys, err := c2.List(); err != nil || len(keys) != 0 {
		t.Fatalf("keys still listed: %v %v", keys, err)
	}
	waitLog(t, e, "the phone unpaired this desktop")
	if _, code, _ := testphone.Deliver(context.Background(), []string{e.inbox}, "", "", false, staleResponse(t, e)); code != http.StatusUnauthorized {
		t.Fatalf("envelope from the removed phone: %d", code)
	}
}

// TestPhoneUnpairsWhileDesktopOffline: pair_revoke can't be delivered (no
// endpoint, desktop off the relay); the phone keeps a tombstone and the
// retry gets through once the desktop is back.
func TestPhoneUnpairsWhileDesktopOffline(t *testing.T) {
	r := startRelayed(t, func(c *config.Config) { c.Endpoints = []string{"http://127.0.0.1:1"} })
	r.pairVia([]string{r.inbox})
	r.connected(t)
	r.fr.SetOffline(r.d.Identity().ID(), true)

	delivered, err := r.phone.Unpair(context.Background(), r.d.Identity().ID())
	if err != nil || delivered || len(r.phone.Tombstones()) != 1 {
		t.Fatalf("offline: delivered=%v err=%v tombstones=%v", delivered, err, r.phone.Tombstones())
	}
	if _, ok := r.d.Store().Get(r.phone.ID()); !ok {
		t.Fatal("the desktop cannot know yet")
	}

	r.fr.SetOffline(r.d.Identity().ID(), false)
	r.connected(t)
	if n, pending := r.phone.RetryTombstones(context.Background()); n != 1 || pending != 0 {
		t.Fatalf("retry: %d %d", n, pending)
	}
	// 202 from the relay means forwarded; the desktop applies it just after.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := r.d.Store().Get(r.phone.ID()); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pair_revoke not applied after the retry")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(r.phone.Tombstones()) != 0 {
		t.Fatal("tombstone kept after delivery")
	}
}

// TestDesktopUnpairsPhone: `silo-agent unpair` pushes pair_revoke through
// the relay; the phone drops the desktop, and the desktop rejects the phone.
func TestDesktopUnpairsPhone(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	res, err := r.d.Unpair(context.Background(), r.phone.ID())
	if err != nil || res != tombstone.Delivered {
		t.Fatalf("unpair: %v %v", res, err)
	}
	r.mu.Lock()
	revokes := r.revokes
	r.mu.Unlock()
	if revokes != 1 || r.phone.Desktop(r.d.Identity().ID()) != nil {
		t.Fatalf("phone still knows the desktop (revokes=%d)", revokes)
	}
	c, closeFn := r.client()
	defer closeFn()
	if keys, _ := c.List(); len(keys) != 0 {
		t.Fatal("keys still listed")
	}
	if _, code, _ := testphone.Deliver(context.Background(), []string{r.inbox}, "", "", false, staleResponse(t, r.env)); code != http.StatusUnauthorized {
		t.Fatalf("envelope from the unpaired phone: %d", code)
	}
}

// TestDesktopUnpairRetriedOnReconnect: the relay can't take the push now; a
// tombstone is kept and the daemon delivers it after the relay reconnects.
func TestDesktopUnpairRetriedOnReconnect(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	r.fr.SetPushError(func(kind proto.Kind) error {
		if kind == proto.KindPairRevoke {
			return errors.New("apns temporarily unavailable")
		}
		return nil
	})
	res, err := r.d.Unpair(context.Background(), r.phone.ID())
	if err != nil || res != tombstone.Pending {
		t.Fatalf("unpair: %v %v", res, err)
	}
	tombs := &tombstone.Store{Path: config.Paths{Dir: r.dir}.Tombstones()}
	if l, _ := tombs.List(); len(l) != 1 {
		t.Fatalf("tombstones %v", l)
	}
	r.fr.SetPushError(nil)
	// Bounce the desktop's relay connection: the reconnect triggers a retry.
	r.fr.SetOffline(r.d.Identity().ID(), true)
	r.fr.SetOffline(r.d.Identity().ID(), false)
	r.connected(t)
	deadline := time.Now().Add(10 * time.Second)
	for {
		l, _ := tombs.List()
		if len(l) == 0 && r.phone.Desktop(r.d.Identity().ID()) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not delivered on reconnect: tombstones=%v", l)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
