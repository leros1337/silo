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
	result  error
}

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

func (r *rig) push(_ context.Context, p store.Phone, env *proto.Envelope) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pushes = append(r.pushes, env)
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
	res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), r.push, t0)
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
	res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), r.push, t0)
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
		res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), r.push, t0)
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
	res, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), r.push, t0)
	if err != nil || res != NoGrant || len(r.pushed()) != 0 {
		t.Fatalf("%v %v pushes=%d", res, err, len(r.pushed()))
	}
	if _, ok := r.store.Get(r.phone.ID()); ok {
		t.Fatal("phone not forgotten")
	}
	if _, err := Unpair(context.Background(), r.desktop, r.store, r.tombs, "nobody", r.push, t0); err == nil {
		t.Fatal("unknown phone must be an error")
	}
}

func TestTombstoneExpiresAfterSevenDays(t *testing.T) {
	r := newRig(t, true)
	r.setResult(errors.New("offline"))
	_, _ = Unpair(context.Background(), r.desktop, r.store, r.tombs, r.phone.ID(), r.push, t0)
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
