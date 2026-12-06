package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/fakerelay"
	"github.com/leros1337/silo/proto/go/relayapi"
)

// waitLog polls the daemon log for a substring.
func waitLog(t *testing.T, e *env, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.logBuf.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log never contained %q:\n%s", want, e.logBuf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestPairWithGrantThenSignViaRelay: the phone registers with the relay,
// pairs with a grant, and a sign request reaches it through POST /v1/push.
func TestPairWithGrantThenSignViaRelay(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	p, _ := r.d.Store().Get(r.phone.ID())
	if p.Grant == nil || p.Grant.Desktop != r.d.Identity().ID() {
		t.Fatalf("grant not stored: %+v", p.Grant)
	}
	c, closeFn := r.client()
	defer closeFn()
	data := []byte("signed via the relay push")
	sig, err := c.Sign(r.pub(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if inline, _, _ := r.counts(); inline != 1 || r.fr.Pushes() != 2 || len(r.waitAcks(1)) != 1 { // pushes: pair_ack + sign request
		t.Fatalf("inline=%d pushes=%d", inline, r.fr.Pushes())
	}
}

// TestPairWithoutGrantFailsFast: a phone that could not register pairs
// without a grant; sign requests fail at once with a clear message and never
// reach the relay.
func TestPairWithoutGrantFailsFast(t *testing.T) {
	r := startRelayed(t)
	r.phone.NoGrant = true
	r.pair()
	if p, _ := r.d.Store().Get(r.phone.ID()); p.Grant != nil {
		t.Fatal("unexpected grant")
	}
	c, closeFn := r.client()
	defer closeFn()
	start := time.Now()
	if _, err := c.Sign(r.pub(), []byte("x")); err == nil {
		t.Fatal("sign without a grant must fail")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("took %v; must fail fast", el)
	}
	if r.fr.Pushes() != 0 {
		t.Fatal("request reached the relay")
	}
	waitLog(t, r.env, "phone has not authorised push through the relay; open Silo on the phone")
	if r.d.Pending() != 0 {
		t.Fatal("pending left")
	}
}

// TestRevokedGrantIsRejected: after the phone revokes the desktop at the
// relay, the desktop's push gets 403 and the user sees why.
func TestRevokedGrantIsRejected(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	c, closeFn := r.client()
	defer closeFn()
	if _, err := c.Sign(r.pub(), []byte("before revoke")); err != nil {
		t.Fatal(err)
	}
	if err := r.phone.Revoke(context.Background(), r.url, r.d.Identity().ID()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := c.Sign(r.pub(), []byte("after revoke")); err == nil {
		t.Fatal("push with a revoked grant must fail")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("revoked push must fail fast")
	}
	waitLog(t, r.env, "push grant rejected (re-pair or open Silo on the phone)")

	// Re-pairing issues a newer grant and pushes work again.
	time.Sleep(1100 * time.Millisecond) // grants have 1 s resolution; revoke covered iat <= now
	r.pairVia([]string{r.inbox})
	if _, err := c.Sign(r.pub(), []byte("after re-pair")); err != nil {
		t.Fatalf("after re-pair: %v", err)
	}
}

// TestUpstreamRelayGetsFetchPushesOnly: when /v1/info says push=upstream,
// even small requests go out as fetch notices (§6.4).
func TestUpstreamRelayGetsFetchPushesOnly(t *testing.T) {
	r := startRelayedWith(t, fakerelay.Options{Push: relayapi.PushUpstream})
	r.pair()
	r.connected(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if info, ok := r.d.RelayInfo(); ok && info.Push == relayapi.PushUpstream {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("relay info never fetched")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, closeFn := r.client()
	defer closeFn()
	data := []byte("small P-256 request")
	sig, err := c.Sign(r.pub(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.pub().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	inline, fetches, at := r.counts()
	if inline != 0 || fetches != 1 || len(at) != 1 || !strings.Contains(at[0], "/stash/") {
		t.Fatalf("inline=%d fetches=%d via=%v (want the relay stash)", inline, fetches, at)
	}
}
