package relaymove

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

type phone struct {
	id  *proto.Identity
	rec store.Phone
}

func newPhone(t *testing.T, name string, desktop *proto.Identity, withGrant bool) phone {
	t.Helper()
	id, err := proto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rec := store.Phone{ID: id.ID(), Name: name, KEM: id.KEMPublic(), Sig: id.SigPublic()}
	if withGrant {
		g, err := msg.SignGrant(id, desktop.ID(), time.Unix(1_700_000_000, 0))
		if err != nil {
			t.Fatal(err)
		}
		rec.Grant = &g
	}
	return phone{id, rec}
}

type pushCall struct {
	via   []string
	phone string
	env   *proto.Envelope
}

type fakePush struct {
	calls []pushCall
	err   map[string]error // phone id -> error
}

func (f *fakePush) push(_ context.Context, via []string, p store.Phone, env *proto.Envelope) error {
	f.calls = append(f.calls, pushCall{via, p.ID, env})
	return f.err[p.ID]
}

func open(t *testing.T, ph phone, desktop *proto.Identity, env *proto.Envelope, now time.Time) msg.RelayUpdate {
	t.Helper()
	dp, _ := proto.NewPeer(desktop.KEMPublic(), desktop.SigPublic())
	if env.Kind != proto.KindRelayUpdate {
		t.Fatalf("kind %s", env.Kind)
	}
	pt, err := proto.Open(ph.id, dp, env, now)
	if err != nil {
		t.Fatal(err)
	}
	var u msg.RelayUpdate
	if err := json.Unmarshal(pt, &u); err != nil {
		t.Fatal(err)
	}
	return u
}

var now = time.Unix(1_800_000_000, 0)

// l is a relay list of one ("" = none).
func l(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func TestStartPushesThroughTheOldRelay(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	b := newPhone(t, "b", desk, true)
	nogrant := newPhone(t, "c", desk, false)
	moves := &Store{Path: filepath.Join(t.TempDir(), "relay-moves.json")}
	fp := &fakePush{err: map[string]error{b.rec.ID: errors.New("connection refused")}}
	reply := msg.Reply{Endpoints: []string{"http://100.64.0.1:7465"}, Relay: true}

	res, err := Start(context.Background(), desk, []store.Phone{a.rec, b.rec, nogrant.rec}, moves,
		l("https://old.example"), l("https://new.example"), reply, fp.push, now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Outcome{}
	for _, r := range res {
		got[r.Phone.Name] = r.Outcome
	}
	if got["a"] != Pushed || got["b"] != Pending || got["c"] != NeedsRepair {
		t.Fatalf("outcomes %v", got)
	}
	if len(fp.calls) != 2 || fp.calls[0].via[0] != "https://old.example" {
		t.Fatalf("calls %+v", fp.calls)
	}
	u := open(t, a, desk, fp.calls[0].env, now)
	if u.Relay != "https://new.example" || !u.Reply.Relay || u.Reply.Endpoints[0] != "http://100.64.0.1:7465" {
		t.Fatalf("payload %+v", u)
	}
	list, _ := moves.List()
	if len(list) != 2 {
		t.Fatalf("stored moves %+v", list)
	}
	for _, m := range list {
		if m.PhoneID == a.rec.ID && (!m.Pushed || m.Via != "https://old.example" || m.To != "https://new.example") {
			t.Fatalf("a: %+v", m)
		}
		if m.PhoneID == b.rec.ID && (m.Pushed || m.Attempts != 1 || m.LastError == "") {
			t.Fatalf("b: %+v", m)
		}
	}

	// The phone answers with phone_update through the new relay: done.
	if ok, _ := moves.Complete(a.rec.ID); !ok {
		t.Fatal("complete")
	}
	if ok, _ := moves.Complete(a.rec.ID); ok {
		t.Fatal("completed twice")
	}
}

func TestMoveToNoRelayIsDoneOncePushed(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	res, _ := Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://old.example"), l(""), msg.Reply{Endpoints: []string{"http://100.64.0.1:7465"}}, fp.push, now)
	if res[0].Outcome != Done {
		t.Fatalf("%v", res[0].Outcome)
	}
	if u := open(t, a, desk, fp.calls[0].env, now); u.Relay != "" || u.Reply.Relay {
		t.Fatalf("payload %+v", u)
	}
	if list, _ := moves.List(); len(list) != 0 {
		t.Fatalf("left %+v", list)
	}
}

func TestFinalRelayAnswerMeansRepair(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	for _, e := range []error{relay.ErrNotRegistered, relay.ErrGrantRejected, relay.ErrTokenInvalid} {
		fp := &fakePush{err: map[string]error{a.rec.ID: e}}
		res, _ := Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://old.example"), l("https://new.example"), msg.Reply{}, fp.push, now)
		if res[0].Outcome != NeedsRepair {
			t.Fatalf("%v: %v", e, res[0].Outcome)
		}
		if list, _ := moves.List(); len(list) != 0 {
			t.Fatalf("%v left %+v", e, list)
		}
	}
}

func TestNoPreviousRelayMeansRepair(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	res, _ := Start(context.Background(), desk, []store.Phone{a.rec}, moves, l(""), l("https://new.example"), msg.Reply{}, fp.push, now)
	if res[0].Outcome != NeedsRepair || len(fp.calls) != 0 {
		t.Fatalf("%v %v", res[0].Outcome, fp.calls)
	}
}

// A phone that has not confirmed an earlier move is still reachable only
// through the relay it was on before that move.
func TestSecondMoveKeepsTheRelayThePhoneIsOn(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://A"), l("https://B"), msg.Reply{}, fp.push, now)
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://B"), l("https://C"), msg.Reply{}, fp.push, now.Add(time.Minute))
	if len(fp.calls) != 2 || fp.calls[1].via[0] != "https://A" {
		t.Fatalf("second push via %q, want https://A", fp.calls[1].via)
	}
	m, ok, _ := moves.Get(a.rec.ID)
	if !ok || m.Via != "https://A" || m.To != "https://C" {
		t.Fatalf("%+v", m)
	}
}

func TestRetryAll(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	b := newPhone(t, "b", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{err: map[string]error{a.rec.ID: errors.New("down"), b.rec.ID: errors.New("down")}}
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec, b.rec}, moves, l("https://old"), l("https://new"), msg.Reply{}, fp.push, now)

	// a recovers; b stays down. Already-pushed moves are not pushed again.
	delete(fp.err, a.rec.ID)
	fp.calls = nil
	pushed, done, failed, pending := RetryAll(context.Background(), desk, moves, msg.Reply{Relay: true}, fp.push, now.Add(time.Hour), nil)
	if pushed != 1 || done != 0 || failed != 0 || pending != 1 {
		t.Fatalf("%d %d %d %d", pushed, done, failed, pending)
	}
	fp.calls = nil
	RetryAll(context.Background(), desk, moves, msg.Reply{Relay: true}, fp.push, now.Add(2*time.Hour), nil)
	if len(fp.calls) != 1 || fp.calls[0].phone != b.rec.ID {
		t.Fatalf("pushed moves were pushed again: %+v", fp.calls)
	}
	// Every retry is freshly sealed (the phone's clock window is 120 s).
	if u := open(t, b, desk, fp.calls[0].env, now.Add(2*time.Hour)); u.Relay != "https://new" {
		t.Fatalf("%+v", u)
	}

	// After 7 days everything is dropped.
	_, _, failed, pending = RetryAll(context.Background(), desk, moves, msg.Reply{}, fp.push, now.Add(MaxAge+time.Hour), nil)
	if failed != 2 || pending != 0 {
		t.Fatalf("expiry: failed=%d pending=%d", failed, pending)
	}
	if list, _ := moves.List(); len(list) != 0 {
		t.Fatalf("left %+v", list)
	}
}

func TestCompleteIfMovedIgnoresUpdatesFromBeforeTheMove(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true) // grant iat 1_700_000_000, long before now
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://old"), l("https://new"), msg.Reply{}, fp.push, now)
	if ok, _ := moves.CompleteIfMoved(a.rec); ok {
		t.Fatal("a phone_update with the old grant completed the move")
	}
	fresh := a.rec
	g, _ := msg.SignGrant(a.id, desk.ID(), now.Add(time.Second))
	fresh.Grant = &g
	if ok, _ := moves.CompleteIfMoved(fresh); !ok {
		t.Fatal("fresh grant should complete the move")
	}
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://old"), l("https://new"), msg.Reply{}, fp.push, now)
	noGrant := a.rec
	noGrant.Grant = nil
	if ok, _ := moves.CompleteIfMoved(noGrant); !ok {
		t.Fatal("no grant (cannot notify yet / no relay) completes the move")
	}
}

// A fast phone answers (phone_update -> Complete) while the push call is
// still returning; the move must not be resurrected as pending afterwards.
func TestPhoneAnsweringDuringThePushCompletesTheMove(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	push := func(_ context.Context, _ []string, p store.Phone, _ *proto.Envelope) error {
		if ok, _ := moves.Complete(p.ID); !ok {
			t.Error("the move must be recorded before the push, so the phone's answer finds it")
		}
		return nil
	}
	res, err := Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://old"), l("https://new"), msg.Reply{}, push, now)
	if err != nil || res[0].Outcome != Pushed {
		t.Fatalf("%+v %v", res, err)
	}
	if l, _ := moves.List(); len(l) != 0 {
		t.Fatalf("completed move came back: %+v", l)
	}
}

// Separate Store instances stand in for separate processes (the CLI and the
// daemon): their read-modify-writes must not lose each other's moves.
func TestConcurrentWritersFromSeparateStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.json")
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := &Store{Path: path}
			if err := s.Put(Move{PhoneID: fmt.Sprintf("p%02d", i), Via: "https://old"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if l, _ := (&Store{Path: path}).List(); len(l) != 16 {
		t.Fatalf("lost updates: %d of 16 moves stored", len(l))
	}
}

func withFeature(p phone) phone {
	p.rec.Features = []string{msg.FeatureRelays}
	return p
}

// §6.8: phones with the "relays" feature learn every change of the list and
// get it in relays; the others only hear about a new primary, in v1 shape.
func TestBackupListChangesTellOnlyPhonesThatCare(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	v12 := withFeature(newPhone(t, "v12", desk, true))
	v11 := newPhone(t, "v11", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	from := []string{"https://a.example"}
	to := []string{"https://a.example", "https://b.example"}
	res, err := Start(context.Background(), desk, []store.Phone{v12.rec, v11.rec}, moves, from, to, msg.Reply{Relay: true}, fp.push, now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Outcome{}
	for _, r := range res {
		got[r.Phone.Name] = r.Outcome
	}
	if got["v12"] != Pushed || got["v11"] != Unchanged {
		t.Fatalf("outcomes %v", got)
	}
	if len(fp.calls) != 1 || fp.calls[0].phone != v12.rec.ID || len(fp.calls[0].via) != 1 || fp.calls[0].via[0] != "https://a.example" {
		t.Fatalf("calls %+v", fp.calls)
	}
	u := open(t, v12, desk, fp.calls[0].env, now)
	if u.Relay != "https://a.example" || len(u.Relays) != 2 || u.Relays[1] != "https://b.example" {
		t.Fatalf("payload %+v", u)
	}
	m, ok, _ := moves.Get(v12.rec.ID)
	if !ok || !m.List || m.Via != "https://a.example" || m.To != "https://a.example" || len(m.ToBackups) != 1 {
		t.Fatalf("move %+v", m)
	}

	// The primary changes: both are told, through the previous list (with
	// its backups), and only the v1.2 phone gets the list.
	fp.calls = nil
	_, _ = moves.Complete(v12.rec.ID)
	to2 := []string{"https://c.example", "https://b.example"}
	res, _ = Start(context.Background(), desk, []store.Phone{v12.rec, v11.rec}, moves, to, to2, msg.Reply{Relay: true}, fp.push, now)
	if len(res) != 2 || res[0].Outcome != Pushed || res[1].Outcome != Pushed || len(fp.calls) != 2 {
		t.Fatalf("%+v calls %+v", res, fp.calls)
	}
	for _, c := range fp.calls {
		if len(c.via) != 2 || c.via[0] != "https://a.example" || c.via[1] != "https://b.example" {
			t.Fatalf("via %v", c.via)
		}
	}
	if u := open(t, v12, desk, fp.calls[0].env, now); u.Relay != "https://c.example" || len(u.Relays) != 2 {
		t.Fatalf("v12 payload %+v", u)
	}
	if u := open(t, v11, desk, fp.calls[1].env, now); u.Relay != "https://c.example" || u.Relays != nil {
		t.Fatalf("v11 payload %+v", u)
	}
	m, _, _ = moves.Get(v11.rec.ID)
	if m.List || m.Via != "https://a.example" || len(m.ViaRelays()) != 2 || m.ToRelays()[0] != "https://c.example" {
		t.Fatalf("v11 move %+v", m)
	}
}

func TestRelaysPayloadPassesThePhonesCheck(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := withFeature(newPhone(t, "a", desk, true))
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	to := []string{"https://a.example", "https://b.example", "https://c.example"}
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://a.example"), to, msg.Reply{Relay: true}, fp.push, now)
	u := open(t, a, desk, fp.calls[0].env, now)
	if list, err := u.List(); err != nil || len(list) != 3 {
		t.Fatalf("%v %v", list, err)
	}
	// Dropping every backup is a change too: relays then names the primary alone.
	fp.calls = nil
	_, _ = moves.Complete(a.rec.ID)
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, to, l("https://a.example"), msg.Reply{Relay: true}, fp.push, now)
	if u := open(t, a, desk, fp.calls[0].env, now); len(u.Relays) != 1 {
		t.Fatalf("%+v", u)
	}
	// Moving to no relay: v1 shape (no relay, no relays) for everyone.
	fp.calls = nil
	_, _ = moves.Complete(a.rec.ID)
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://a.example"), nil, msg.Reply{}, fp.push, now)
	if u := open(t, a, desk, fp.calls[0].env, now); u.Relay != "" || u.Relays != nil {
		t.Fatalf("%+v", u)
	}
}

// Tell sends the current list to one phone even though the desktop's list
// did not change (after pairing, or when a phone announces the feature).
func TestTellSendsTheListThroughItself(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := withFeature(newPhone(t, "a", desk, true))
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	list := []string{"https://a.example", "https://b.example"}
	r, err := Tell(context.Background(), desk, a.rec, moves, list, msg.Reply{Relay: true}, fp.push, now)
	if err != nil || r.Outcome != Pushed || len(fp.calls) != 1 || len(fp.calls[0].via) != 2 {
		t.Fatalf("%+v %v %+v", r, err, fp.calls)
	}
	if u := open(t, a, desk, fp.calls[0].env, now); len(u.Relays) != 2 {
		t.Fatalf("%+v", u)
	}
	noGrant := a.rec
	noGrant.Grant = nil
	if r, _ := Tell(context.Background(), desk, noGrant, moves, list, msg.Reply{}, fp.push, now); r.Outcome != NeedsRepair {
		t.Fatalf("%+v", r)
	}
}

// A pushed but unconfirmed move: the phone may already be on the new list,
// so the next move goes through the old list and then the new one.
func TestMoveAfterAnUnconfirmedPushTriesBothLists(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://A"), l("https://B"), msg.Reply{}, fp.push, now)
	_, _ = Start(context.Background(), desk, []store.Phone{a.rec}, moves, l("https://B"), l("https://C"), msg.Reply{}, fp.push, now)
	if len(fp.calls) != 2 || len(fp.calls[1].via) != 2 || fp.calls[1].via[0] != "https://A" || fp.calls[1].via[1] != "https://B" {
		t.Fatalf("calls %+v", fp.calls)
	}
}

// relay-moves.json from v1.1 (single via / to) still loads and retries.
func TestOldMovesFileLoads(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	path := filepath.Join(t.TempDir(), "m.json")
	old, _ := json.Marshal(map[string]any{"moves": []map[string]any{{
		"phone_id": a.rec.ID, "name": "a", "kem": proto.B64(a.rec.KEM), "sig": proto.B64(a.rec.Sig), "grant": a.rec.Grant,
		"via": "https://old", "to": "https://new", "created": now}}})
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	moves := &Store{Path: path}
	fp := &fakePush{}
	if pushed, _, _, _ := RetryAll(context.Background(), desk, moves, msg.Reply{Relay: true}, fp.push, now.Add(time.Minute), nil); pushed != 1 {
		t.Fatalf("pushed %d", pushed)
	}
	if len(fp.calls[0].via) != 1 || fp.calls[0].via[0] != "https://old" {
		t.Fatalf("via %v", fp.calls[0].via)
	}
	if u := open(t, a, desk, fp.calls[0].env, now.Add(time.Minute)); u.Relay != "https://new" || u.Relays != nil {
		t.Fatalf("%+v", u)
	}
}

// §6.8: a move is given up (pair again) only when every relay answered final.
func TestMoveKeptWhileAnyRelayFailedTransiently(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := newPhone(t, "a", desk, true)
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	failover := func(errs ...error) error {
		_, err := relay.Failover(context.Background(), len(errs), func(_ context.Context, i int) error { return errs[i] })
		return err
	}
	fp := &fakePush{err: map[string]error{a.rec.ID: failover(relay.ErrNotRegistered, context.DeadlineExceeded)}}
	via := []string{"https://a.example", "https://b.example"}
	res, _ := Start(context.Background(), desk, []store.Phone{a.rec}, moves, via, l("https://c.example"), msg.Reply{}, fp.push, now)
	if res[0].Outcome != Pending {
		t.Fatalf("%v", res[0].Outcome)
	}
	fp.err[a.rec.ID] = failover(relay.ErrNotRegistered, relay.ErrTokenInvalid)
	if _, _, failed, pending := RetryAll(context.Background(), desk, moves, msg.Reply{}, fp.push, now.Add(time.Minute), nil); failed != 1 || pending != 0 {
		t.Fatalf("all final: failed %d pending %d", failed, pending)
	}
}

// Right after pairing the phone's grant is seconds old. A phone_update that
// still carries it (e.g. the user added a key before Silo applied the
// relay_update) must not complete the move: only a new grant, issued after
// applying the relay_update, does.
func TestTellIsNotCompletedByThePairingGrant(t *testing.T) {
	desk, _ := proto.GenerateIdentity()
	a := withFeature(newPhone(t, "a", desk, false))
	g, _ := msg.SignGrant(a.id, desk.ID(), now.Add(-10*time.Second)) // the pairing grant
	a.rec.Grant = &g
	moves := &Store{Path: filepath.Join(t.TempDir(), "m.json")}
	fp := &fakePush{}
	if r, _ := Tell(context.Background(), desk, a.rec, moves, []string{"https://a.example", "https://b.example"}, msg.Reply{}, fp.push, now); r.Outcome != Pushed {
		t.Fatalf("%+v", r)
	}
	if ok, _ := moves.CompleteIfMoved(a.rec); ok {
		t.Fatal("a phone_update with the pairing grant completed the move")
	}
	fresh := a.rec
	g2, _ := msg.SignGrant(a.id, desk.ID(), now.Add(time.Second))
	fresh.Grant = &g2
	if ok, _ := moves.CompleteIfMoved(fresh); !ok {
		t.Fatal("the grant issued after the relay_update completes it")
	}
}
