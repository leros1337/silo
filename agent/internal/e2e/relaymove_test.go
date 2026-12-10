package e2e

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/config"
	"github.com/leros1337/silo/agent/internal/fakerelay"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/relaymove"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// pushVia is what `silo-agent relay set` uses: an inline push through a
// given relay with the phone's grant.
func pushVia(id *proto.Identity) relaymove.PushFunc {
	return func(ctx context.Context, via []string, p store.Phone, env *proto.Envelope) error {
		_, err := relay.PushAny(ctx, relay.Clients(via, id, nil), p.ID, *p.Grant, env)
		return err
	}
}

func (r *relayed) waitMove(t *testing.T) {
	t.Helper()
	select {
	case err := <-r.movesDone:
		if err != nil {
			t.Fatalf("phone finishing the move: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the phone never got the relay_update")
	}
}

// waitMovesCleared waits for the daemon to complete the move when the
// phone's phone_update arrives.
func waitMovesCleared(t *testing.T, moves *relaymove.Store) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if l, _ := moves.List(); len(l) == 0 {
			return
		}
		if time.Now().After(deadline) {
			l, _ := moves.List()
			t.Fatalf("move not completed by the phone_update: %+v", l)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRelayMoveToAnotherRelay: §4.6 end to end. The desktop tells the phone
// through relay A; the phone registers at B, hands over a fresh grant in a
// phone_update, and unregisters at A, which no other desktop uses.
func TestRelayMoveToAnotherRelay(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	frB := fakerelay.New(fakerelay.Options{})
	srvB := httptest.NewServer(frB)
	t.Cleanup(srvB.Close)
	before, _ := r.d.Store().Get(r.phone.ID())

	moves := &relaymove.Store{Path: config.Paths{Dir: r.dir}.RelayMoves()}
	ctx := context.Background()
	res, err := relaymove.Start(ctx, r.d.Identity(), r.d.Store().Phones(), moves, []string{r.url}, []string{srvB.URL},
		msg.Reply{Endpoints: r.d.Endpoints(), Relay: true}, pushVia(r.d.Identity()), time.Now())
	if err != nil || len(res) != 1 || res[0].Outcome != relaymove.Pushed {
		t.Fatalf("start: %+v %v", res, err)
	}
	r.waitMove(t)
	waitMovesCleared(t, moves)

	if d := r.phone.Desktop(r.d.Identity().ID()); d.Relay != srvB.URL {
		t.Fatalf("phone still on %s", d.Relay)
	}
	after, _ := r.d.Store().Get(r.phone.ID())
	if after.Grant == nil || after.Grant.IAT < before.Grant.IAT {
		t.Fatalf("no fresh grant: %+v", after.Grant)
	}
	// The new grant works at B; A forgot the phone.
	probe, _ := proto.Seal(r.d.Identity(), mustPeer(t, after), proto.KindPairAck, proto.RandomID(), time.Now(), []byte(`{"status":"paired"}`))
	if _, err := (&relay.Client{BaseURL: srvB.URL, Identity: r.d.Identity()}).Push(ctx, after.ID, *after.Grant, probe); err != nil {
		t.Fatalf("push through B: %v", err)
	}
	if _, err := (&relay.Client{BaseURL: r.url, Identity: r.d.Identity()}).Push(ctx, after.ID, *after.Grant, probe); !errors.Is(err, relay.ErrNotRegistered) {
		t.Fatalf("push through A after the move: %v, want not registered", err)
	}
}

// TestRelayMoveToNoRelay: `relay set off`. Done as soon as A took the push;
// the phone answers over Tailscale without a grant and leaves A.
func TestRelayMoveToNoRelay(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	moves := &relaymove.Store{Path: config.Paths{Dir: r.dir}.RelayMoves()}
	res, err := relaymove.Start(context.Background(), r.d.Identity(), r.d.Store().Phones(), moves, []string{r.url}, nil,
		msg.Reply{Endpoints: r.d.Endpoints()}, pushVia(r.d.Identity()), time.Now())
	if err != nil || res[0].Outcome != relaymove.Done {
		t.Fatalf("start: %+v %v", res, err)
	}
	r.waitMove(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if p, _ := r.d.Store().Get(r.phone.ID()); p.Grant == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("grant not dropped by the phone_update")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d := r.phone.Desktop(r.d.Identity().ID()); d.Relay != "" {
		t.Fatalf("phone relay %q", d.Relay)
	}
}

// TestRelayMoveRetriedOnReconnect: relay A can't take the push now; the
// daemon re-sends the relay_update after its relay connection comes back.
func TestRelayMoveRetriedOnReconnect(t *testing.T) {
	r := startRelayed(t)
	r.pair()
	r.connected(t)
	frB := fakerelay.New(fakerelay.Options{})
	srvB := httptest.NewServer(frB)
	t.Cleanup(srvB.Close)
	r.fr.SetPushError(func(kind proto.Kind) error {
		if kind == proto.KindRelayUpdate {
			return errors.New("apns temporarily unavailable")
		}
		return nil
	})
	moves := &relaymove.Store{Path: config.Paths{Dir: r.dir}.RelayMoves()}
	res, _ := relaymove.Start(context.Background(), r.d.Identity(), r.d.Store().Phones(), moves, []string{r.url}, []string{srvB.URL},
		msg.Reply{Endpoints: r.d.Endpoints(), Relay: true}, pushVia(r.d.Identity()), time.Now())
	if res[0].Outcome != relaymove.Pending {
		t.Fatalf("%+v", res)
	}
	r.fr.SetPushError(nil)
	r.fr.SetOffline(r.d.Identity().ID(), true)
	r.fr.SetOffline(r.d.Identity().ID(), false)
	r.connected(t)
	r.waitMove(t)
	waitMovesCleared(t, moves)
}

func mustPeer(t *testing.T, p store.Phone) *proto.Peer {
	t.Helper()
	peer, err := p.Peer()
	if err != nil {
		t.Fatal(err)
	}
	return peer
}
