package tombstone

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

var t0 = time.Unix(1764800000, 0)

type rig struct {
	desktop *proto.Identity
	phone   *proto.Identity
	store   *store.Store
	tombs   *Store
	mu      sync.Mutex
	pushes  []*proto.Envelope
	via     [][]string // relays each push went through
	result  error
}

var relays = []string{"https://a.example", "https://b.example"}

func newRig(t *testing.T, withGrant bool) *rig {
	t.Helper()
	r := &rig{}
	r.desktop, _ = proto.GenerateIdentity()
	r.phone, _ = proto.GenerateIdentity()
	dir := t.TempDir()
	r.store, _ = store.Open(filepath.Join(dir, "phones.json"))
	r.tombs = &Store{Path: filepath.Join(dir, "tombstones.json")}
	p := store.Phone{ID: r.phone.ID(), Name: "Alice's iPhone", KEM: r.phone.KEMPublic(), Sig: r.phone.SigPublic(),
		Keys: []store.Key{{Name: "k", Blob: []byte("b"), Policy: msg.PolicyUserPresence}}}
	if withGrant {
		g, _ := msg.SignGrant(r.phone, r.desktop.ID(), t0)
		p.Grant = &g
	}
	_ = r.store.Put(p)
	return r
}

func (r *rig) push(_ context.Context, via []string, p store.Phone, env *proto.Envelope) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pushes = append(r.pushes, env)
	r.via = append(r.via, via)
	if p.Grant == nil {
		return errors.New("no grant passed to push")
	}
	return r.result
}

func (r *rig) setResult(err error) { r.mu.Lock(); r.result = err; r.mu.Unlock() }

func (r *rig) pushed() []*proto.Envelope {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*proto.Envelope(nil), r.pushes...)
}

func TestStorePutListRemove(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "sub", "tombstones.json")}
	if l, err := s.List(); err != nil || len(l) != 0 {
		t.Fatalf("empty: %v %v", l, err)
	}
	_ = s.Put(Tombstone{PhoneID: "a", Name: "A", Created: t0})
	_ = s.Put(Tombstone{PhoneID: "b", Name: "B", Created: t0})
	_ = s.Put(Tombstone{PhoneID: "a", Name: "A2", Created: t0}) // upsert
	l, _ := s.List()
	if len(l) != 2 || l[0].Name != "A2" {
		t.Fatalf("list %+v", l)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(s.Path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	_ = s.Remove("a")
	if l, _ := s.List(); len(l) != 1 || l[0].PhoneID != "b" {
		t.Fatalf("after remove %+v", l)
	}
}

func TestUnpairDelivered(t *testing.T) {
	r := newRig(t, true)
	res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0)
	if err != nil || res != Delivered {
		t.Fatalf("%v %v", res, err)
	}
	if _, ok := r.store.Get(r.phone.ID()); ok {
		t.Fatal("phone not forgotten")
	}
	if l, _ := r.tombs.List(); len(l) != 0 {
		t.Fatal("no tombstone needed after delivery")
	}
	got := r.pushed()
	if len(got) != 1 || got[0].Kind != proto.KindPairRevoke || got[0].To != r.phone.ID() {
		t.Fatalf("pushes %v", got)
	}
	pt, err := proto.Open(r.phone, r.desktop.Peer(), got[0], t0)
	var rv msg.PairRevoke
	if err != nil || json.Unmarshal(pt, &rv) != nil || rv.Reason != msg.ReasonUnpaired {
		t.Fatalf("payload %+v %v", rv, err)
	}
}

func TestUnpairTransientFailureKeepsTombstoneAndRetries(t *testing.T) {
	r := newRig(t, true)
	r.setResult(errors.New("relay unreachable"))
	res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0)
	if err != nil || res != Pending {
		t.Fatalf("%v %v", res, err)
	}
	if _, ok := r.store.Get(r.phone.ID()); ok {
		t.Fatal("phone must be forgotten immediately")
	}
	l, _ := r.tombs.List()
	if len(l) != 1 || l[0].PhoneID != r.phone.ID() || l[0].Grant == nil || len(l[0].KEM) != 65 || l[0].LastError == "" {
		t.Fatalf("tombstone %+v", l)
	}
	// Still failing: kept, attempt counted, freshly sealed.
	later := t0.Add(time.Hour)
	if d, e, p := RetryAll(context.Background(), r.desktop, r.tombs, r.push, later, nil); d != 0 || e != 0 || p != 1 {
		t.Fatalf("retry: %d %d %d", d, e, p)
	}
	// Relay works again: delivered and removed.
	r.setResult(nil)
	if d, _, p := RetryAll(context.Background(), r.desktop, r.tombs, r.push, later.Add(time.Hour), nil); d != 1 || p != 0 {
		t.Fatalf("retry 2: %d %d", d, p)
	}
	if l, _ := r.tombs.List(); len(l) != 0 {
		t.Fatal("tombstone kept after delivery")
	}
	got := r.pushed()
	if len(got) != 3 || got[0].ID == got[1].ID || got[1].ID == got[2].ID || got[2].TS != later.Add(time.Hour).Unix() {
		t.Fatalf("every attempt must be re-sealed with a fresh id and timestamp")
	}
}

func TestUnpairFinalRelayAnswersDropTombstone(t *testing.T) {
	for _, final := range []error{relay.ErrNotRegistered, relay.ErrGrantRejected, relay.ErrTokenInvalid} {
		r := newRig(t, true)
		r.setResult(final)
		res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0)
		if err != nil || res != AlreadyUnknown {
			t.Fatalf("%v: %v %v", final, res, err)
		}
		if l, _ := r.tombs.List(); len(l) != 0 {
			t.Fatalf("%v: tombstone kept", final)
		}
	}
}

func TestUnpairWithoutGrant(t *testing.T) {
	r := newRig(t, false)
	res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0)
	if err != nil || res != NoGrant || len(r.pushed()) != 0 {
		t.Fatalf("%v %v pushes=%d", res, err, len(r.pushed()))
	}
	if _, ok := r.store.Get(r.phone.ID()); ok {
		t.Fatal("phone not forgotten")
	}
	if _, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, "nobody", relays, r.push, t0); err == nil {
		t.Fatal("unknown phone must be an error")
	}
}

func TestTombstoneExpiresAfterSevenDays(t *testing.T) {
	r := newRig(t, true)
	r.setResult(errors.New("offline"))
	_, _ = Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0)
	before := len(r.pushed())
	if _, e, p := RetryAll(context.Background(), r.desktop, r.tombs, r.push, t0.Add(MaxAge-time.Minute), nil); e != 0 || p != 1 {
		t.Fatal("expired too early")
	}
	if _, e, p := RetryAll(context.Background(), r.desktop, r.tombs, r.push, t0.Add(MaxAge+time.Minute), nil); e != 1 || p != 0 {
		t.Fatalf("expiry: %d %d", e, p)
	}
	if l, _ := r.tombs.List(); len(l) != 0 {
		t.Fatal("expired tombstone kept")
	}
	if len(r.pushed()) != before+1 {
		t.Fatal("an expired tombstone must not be pushed")
	}
}

// §6.8: a tombstone keeps the relay list in force when the phone was
// unpaired, and retries go through that list even after it changed.
func TestTombstoneKeepsTheRelayList(t *testing.T) {
	r := newRig(t, true)
	r.setResult(errors.New("all relays down"))
	if res, _ := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0); res != Pending {
		t.Fatalf("%v", res)
	}
	l, _ := r.tombs.List()
	if len(l) != 1 || len(l[0].Relays) != 2 || l[0].Relays[1] != "https://b.example" {
		t.Fatalf("stored %+v", l)
	}
	r.setResult(nil)
	RetryAll(context.Background(), r.desktop, r.tombs, r.push, t0.Add(time.Hour), nil)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.via) != 2 || len(r.via[1]) != 2 || r.via[1][0] != "https://a.example" {
		t.Fatalf("retried via %v", r.via)
	}
}

// Tombstones written before v1.2 name no relay: they load, and the push
// function gets nil (= the desktop's current relays, as before).
func TestOldTombstoneFileLoads(t *testing.T) {
	r := newRig(t, true)
	g, _ := msg.SignGrant(r.phone, r.desktop.ID(), t0)
	old, _ := json.Marshal(map[string]any{"tombstones": []map[string]any{{
		"phone_id": r.phone.ID(), "name": "Old", "kem": proto.B64(r.phone.KEMPublic()), "sig": proto.B64(r.phone.SigPublic()),
		"grant": g, "created": t0}}})
	if err := os.WriteFile(r.tombs.Path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, _, _ := RetryAll(context.Background(), r.desktop, r.tombs, r.push, t0.Add(time.Minute), nil); d != 1 {
		t.Fatalf("delivered %d", d)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.via) != 1 || r.via[0] != nil {
		t.Fatalf("via %v", r.via)
	}
}

// §6.8: 404 at the first relay but 503 at the second keeps the tombstone;
// only when every relay answered final is the phone given up.
func TestTombstoneKeptWhileAnyRelayFailedTransiently(t *testing.T) {
	r := newRig(t, true)
	failover := func(errs ...error) error {
		_, err := relay.Failover(context.Background(), len(errs), func(_ context.Context, i int) error { return errs[i] })
		return err
	}
	r.setResult(failover(relay.ErrNotRegistered, &relay.HTTPError{Op: "push", Code: 503}))
	if res, _ := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), relays, r.push, t0); res != Pending {
		t.Fatalf("%v", res)
	}
	if d, _, p := RetryAll(context.Background(), r.desktop, r.tombs, r.push, t0.Add(time.Hour), nil); d != 0 || p != 1 {
		t.Fatalf("retry: delivered %d pending %d", d, p)
	}
	r.setResult(failover(relay.ErrNotRegistered, relay.ErrGrantRejected))
	if d, _, p := RetryAll(context.Background(), r.desktop, r.tombs, r.push, t0.Add(2*time.Hour), nil); d != 1 || p != 0 {
		t.Fatalf("all final: delivered %d pending %d", d, p)
	}
}
