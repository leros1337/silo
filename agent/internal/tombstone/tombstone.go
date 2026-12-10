// Package tombstone implements the desktop side of mutual unpairing
// (PROTOCOL.md §4.5): `silo-agent unpair` forgets the phone at once and, if
// the phone could not be told yet, keeps a tombstone (tombstones.json, 0600)
// so the daemon can retry pushing pair_revoke until it is acknowledged or
// seven days pass. Every attempt is re-sealed with a fresh id and timestamp.
package tombstone

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/agent/internal/relay"
	"github.com/leros1337/silo/agent/internal/store"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// MaxAge is how long the desktop keeps trying to deliver pair_revoke.
const MaxAge = 7 * 24 * time.Hour

// Tombstone is what is left of an unpaired phone: enough to tell it.
type Tombstone struct {
	PhoneID string     `json:"phone_id"`
	Name    string     `json:"name"`
	KEM     proto.B64  `json:"kem"`
	Sig     proto.B64  `json:"sig"`
	Grant   *msg.Grant `json:"grant,omitempty"`
	// Relays is the desktop's relay list when the phone was unpaired
	// (§6.8). Absent in tombstones from before v1.2: the current relays.
	Relays    []string  `json:"relays,omitempty"`
	Created   time.Time `json:"created"`
	Attempts  int       `json:"attempts,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

type file struct {
	Tombstones []Tombstone `json:"tombstones"`
}

// Store is tombstones.json.
type Store struct {
	Path string
	mu   sync.Mutex
}

func (s *Store) read() ([]Tombstone, error) {
	raw, err := fsutil.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	return f.Tombstones, nil
}

func (s *Store) write(ts []Tombstone) error {
	if ts == nil {
		ts = []Tombstone{}
	}
	raw, err := json.MarshalIndent(file{Tombstones: ts}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path, append(raw, '\n'), 0o600)
}

// List returns all tombstones.
func (s *Store) List() ([]Tombstone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// Put inserts or replaces a tombstone by phone id.
func (s *Store) Put(t Tombstone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return err
	}
	defer unlock()
	ts, err := s.read()
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(ts, func(x Tombstone) bool { return x.PhoneID == t.PhoneID }); i >= 0 {
		ts[i] = t
	} else {
		ts = append(ts, t)
	}
	return s.write(ts)
}

// Remove deletes a tombstone.
func (s *Store) Remove(phoneID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return err
	}
	defer unlock()
	ts, err := s.read()
	if err != nil {
		return err
	}
	return s.write(slices.DeleteFunc(ts, func(x Tombstone) bool { return x.PhoneID == phoneID }))
}

// PushFunc wakes a phone through relays (in order, with failover, §6.8) with
// an inline envelope. nil relays means the desktop's current ones.
type PushFunc func(ctx context.Context, relays []string, p store.Phone, env *proto.Envelope) error

// Seal builds a fresh pair_revoke envelope for the tombstoned phone.
func Seal(id *proto.Identity, t Tombstone, now time.Time) (*proto.Envelope, error) {
	peer, err := proto.NewPeer(t.KEM, t.Sig)
	if err != nil {
		return nil, err
	}
	pt, _ := json.Marshal(msg.PairRevoke{Reason: msg.ReasonUnpaired})
	return proto.Seal(id, peer, proto.KindPairRevoke, proto.RandomID(), now, pt)
}

// Final reports relay answers meaning the phone or grant is already gone,
// so there is nobody left to tell (404 / 403 / 410)
// at every relay it was pushed through (§6.8); if any relay failed
// transiently, it is retried.
func Final(err error) bool { return relay.AllFinal(err, relay.Gone) }

// deliver pushes one freshly sealed pair_revoke. done means "stop trying".
func deliver(ctx context.Context, id *proto.Identity, t Tombstone, push PushFunc, now time.Time) (done bool, final bool, err error) {
	env, err := Seal(id, t, now)
	if err != nil {
		return true, true, err // unusable keys: nothing can ever be delivered
	}
	err = push(ctx, t.Relays, store.Phone{ID: t.PhoneID, Name: t.Name, KEM: t.KEM, Sig: t.Sig, Grant: t.Grant}, env)
	switch {
	case err == nil:
		return true, false, nil
	case Final(err):
		return true, true, err
	}
	return false, false, err
}

// Result of Unpair.
type Result string

const (
	Delivered      Result = "delivered"       // the phone was told
	Pending        Result = "pending"         // tombstone kept; the daemon retries
	AlreadyUnknown Result = "already_unknown" // the relay no longer knows the phone/grant
	NoGrant        Result = "no_grant"        // no push path; the phone finds out on its next contact
)

// Unpair forgets phoneID now and tells it with pair_revoke through relays
// (the desktop's list now) if a grant is held, keeping a tombstone when
// delivery has to be retried.
func Unpair(ctx context.Context, id *proto.Identity, st *store.Store, tombs *Store, phoneID string, relays []string, push PushFunc, now time.Time) (Result, error) {
	p, ok := st.Get(phoneID)
	if !ok {
		return "", fmt.Errorf("no paired phone %q", phoneID)
	}
	if _, err := st.Remove(phoneID); err != nil {
		return "", err
	}
	if p.Grant == nil {
		return NoGrant, nil
	}
	t := Tombstone{PhoneID: p.ID, Name: p.Name, KEM: p.KEM, Sig: p.Sig, Grant: p.Grant,
		Relays: slices.Clone(relays), Created: now.UTC()}
	done, final, err := deliver(ctx, id, t, push, now)
	switch {
	case done && final:
		return AlreadyUnknown, nil
	case done:
		return Delivered, nil
	}
	t.Attempts, t.LastError = 1, err.Error()
	if err := tombs.Put(t); err != nil {
		return "", err
	}
	return Pending, nil
}

// RetryAll retries every tombstone (daemon start, relay reconnect),
// dropping the delivered, the finally-rejected and the expired ones.
func RetryAll(ctx context.Context, id *proto.Identity, tombs *Store, push PushFunc, now time.Time, log *slog.Logger) (delivered, expired, pending int) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ts, err := tombs.List()
	if err != nil {
		log.Warn("cannot read tombstones", "err", err)
		return 0, 0, 0
	}
	for _, t := range ts {
		if now.Sub(t.Created) > MaxAge {
			_ = tombs.Remove(t.PhoneID)
			log.Info("giving up telling an unpaired phone", "phone", t.Name, "id", t.PhoneID, "after", MaxAge)
			expired++
			continue
		}
		done, final, err := deliver(ctx, id, t, push, now)
		if done {
			_ = tombs.Remove(t.PhoneID)
			if final {
				log.Info("unpaired phone already unknown to the relay", "phone", t.Name, "err", err)
			} else {
				log.Info("told the unpaired phone (pair_revoke)", "phone", t.Name)
			}
			delivered++
			continue
		}
		t.Attempts++
		t.LastError = err.Error()
		_ = tombs.Put(t)
		pending++
	}
	return delivered, expired, pending
}
