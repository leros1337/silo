// Package relaymove moves paired phones to another relay, or another relay
// list, without re-pairing (PROTOCOL.md §4.6, §6.8). `silo-agent relay set`
// pushes a relay_update to every phone that has to learn about the change
// through the relays the phone is on now (in order, with failover), and keeps
// a record per phone in relay-moves.json (0600) until the phone confirms with
// a phone_update. Undelivered updates are retried by the daemon, re-sealed
// each time, for seven days. The daemon also uses it to tell a phone the
// backup relays after pairing, or when the phone starts supporting them.
package relaymove

import (
	"bytes"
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

// MaxAge is how long a move is retried or waited for.
const MaxAge = 7 * 24 * time.Hour

// Move is one phone on its way to another relay.
type Move struct {
	PhoneID string     `json:"phone_id"`
	Name    string     `json:"name"`
	KEM     proto.B64  `json:"kem"`
	Sig     proto.B64  `json:"sig"`
	Grant   *msg.Grant `json:"grant,omitempty"`
	// Via is the relay the phone can be pushed through: the one it was on
	// before the first unconfirmed move. ViaBackups follow it (§6.8: the
	// previous list, tried in order).
	Via        string   `json:"via"`
	ViaBackups []string `json:"via_backups,omitempty"`
	// To is the new primary relay ("" means none), ToBackups its backups.
	To        string   `json:"to,omitempty"`
	ToBackups []string `json:"to_backups,omitempty"`
	// List: the phone supports backup relays, so the relay_update carries
	// the whole list in relays (§6.8).
	List    bool      `json:"list,omitempty"`
	Created time.Time `json:"created"`
	// Pushed: Via accepted the relay_update; waiting for the phone_update.
	Pushed    bool   `json:"pushed,omitempty"`
	Attempts  int    `json:"attempts,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// ViaRelays is the list the relay_update is pushed through.
func (m Move) ViaRelays() []string { return joinList(m.Via, m.ViaBackups) }

// ToRelays is the new relay list (empty: no relay).
func (m Move) ToRelays() []string { return joinList(m.To, m.ToBackups) }

func joinList(primary string, backups []string) []string {
	if primary == "" {
		return nil
	}
	return append([]string{primary}, backups...)
}

func splitList(l []string) (string, []string) {
	if len(l) == 0 {
		return "", nil
	}
	return l[0], slices.Clone(l[1:])
}

// mergeLists is a followed by the entries of b not in a.
func mergeLists(a, b []string) []string {
	out := slices.Clone(a)
	for _, r := range b {
		if !slices.ContainsFunc(out, func(x string) bool { return sameRelay(x, r) }) {
			out = append(out, r)
		}
	}
	return out
}

func sameRelay(a, b string) bool { return msg.NormalizeRelayURL(a) == msg.NormalizeRelayURL(b) }

func sameList(a, b []string) bool { return slices.EqualFunc(a, b, sameRelay) }

func first(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func (m Move) phone() store.Phone {
	return store.Phone{ID: m.PhoneID, Name: m.Name, KEM: m.KEM, Sig: m.Sig, Grant: m.Grant}
}

type file struct {
	Moves []Move `json:"moves"`
}

// Store is relay-moves.json.
type Store struct {
	Path string
	mu   sync.Mutex
}

func (s *Store) read() ([]Move, error) {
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
	return f.Moves, nil
}

func (s *Store) write(ms []Move) error {
	if len(ms) == 0 {
		return fsutil.Remove(s.Path)
	}
	raw, err := json.MarshalIndent(file{Moves: ms}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path, append(raw, '\n'), 0o600)
}

// List returns all moves.
func (s *Store) List() ([]Move, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// Get returns the move for a phone.
func (s *Store) Get(phoneID string) (Move, bool, error) {
	ms, err := s.List()
	if err != nil {
		return Move{}, false, err
	}
	i := slices.IndexFunc(ms, func(m Move) bool { return m.PhoneID == phoneID })
	if i < 0 {
		return Move{}, false, nil
	}
	return ms[i], true, nil
}

// Put inserts or replaces a move by phone id.
func (s *Store) Put(m Move) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return err
	}
	defer unlock()
	ms, err := s.read()
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(ms, func(x Move) bool { return x.PhoneID == m.PhoneID }); i >= 0 {
		ms[i] = m
	} else {
		ms = append(ms, m)
	}
	return s.write(ms)
}

// Remove deletes a phone's move (unpaired, or nothing left to do).
func (s *Store) Remove(phoneID string) error {
	_, err := s.Complete(phoneID)
	return err
}

// Complete ends a phone's move: its phone_update arrived (or it was
// unpaired). It reports whether there was one.
func (s *Store) Complete(phoneID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return false, err
	}
	defer unlock()
	ms, err := s.read()
	if err != nil {
		return false, err
	}
	n := len(ms)
	ms = slices.DeleteFunc(ms, func(x Move) bool { return x.PhoneID == phoneID })
	if len(ms) == n {
		return false, nil
	}
	return true, s.write(ms)
}

// clockSlack tolerates the phone's clock running behind the desktop's.
const clockSlack = 5 * time.Minute

// CompleteIfMoved ends the move of the phone that sent a phone_update, but
// only if the update comes from after the move: no grant (moved to no relay,
// or no new relay can notify it yet), or a grant other than the one held when
// the move started (the phone issues a fresh grant after applying a
// relay_update) and not from before it. A phone that has not seen the
// relay_update yet (e.g. a key change) still sends its old grant, and the
// move stays open; that matters right after pairing, when the old grant is
// only seconds older than the move.
func (s *Store) CompleteIfMoved(p store.Phone) (bool, error) {
	m, ok, err := s.Get(p.ID)
	if err != nil || !ok {
		return false, err
	}
	if p.Grant != nil {
		if m.Grant != nil && sameGrant(*p.Grant, *m.Grant) {
			return false, nil
		}
		if time.Unix(p.Grant.IAT, 0).Before(m.Created.Add(-clockSlack)) {
			return false, nil
		}
	}
	return s.Complete(p.ID)
}

func sameGrant(a, b msg.Grant) bool {
	return a.IAT == b.IAT && a.Phone == b.Phone && a.Desktop == b.Desktop && bytes.Equal(a.Sig, b.Sig)
}

// PushFunc wakes a phone through the given relays, in order with failover
// (§6.8), with an inline envelope.
type PushFunc func(ctx context.Context, via []string, p store.Phone, env *proto.Envelope) error

// Seal builds a fresh relay_update for one move.
func Seal(id *proto.Identity, m Move, reply msg.Reply, now time.Time) (*proto.Envelope, error) {
	peer, err := proto.NewPeer(m.KEM, m.Sig)
	if err != nil {
		return nil, err
	}
	if reply.Endpoints == nil {
		reply.Endpoints = []string{}
	}
	reply.Relay = reply.Relay && m.To != ""
	u := msg.RelayUpdate{Relay: m.To, Reply: reply}
	if m.List && m.To != "" {
		u.Relays = m.ToRelays()
	}
	pt, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	return proto.Seal(id, peer, proto.KindRelayUpdate, proto.RandomID(), now, pt)
}

// Final reports relay answers meaning the phone or its grant is gone at the
// relay it was pushed through (404 / 403 / 410)
// at every relay it was pushed through (§6.8); if any relay failed
// transiently, it is retried: it has to be paired again.
func Final(err error) bool { return relay.AllFinal(err, relay.Gone) }

// Outcome of telling one phone.
type Outcome string

const (
	Pushed      Outcome = "pushed"       // told; waiting for its phone_update from the new relay
	Done        Outcome = "done"         // told, and nothing to wait for (moved to no relay)
	Pending     Outcome = "pending"      // could not reach the old relay now; retried
	NeedsRepair Outcome = "needs_repair" // no way to tell it: pair it again
	Unchanged   Outcome = "unchanged"    // nothing it has to learn (only backups changed, and it does not use them)
)

// Result for one phone.
type Result struct {
	Phone   store.Phone
	Outcome Outcome
	Err     error
}

// update changes a phone's move in place, only if it still exists (the
// phone's phone_update may have completed it meanwhile).
func (s *Store) update(phoneID string, change func(*Move)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.Path)
	if err != nil {
		return err
	}
	defer unlock()
	ms, err := s.read()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(ms, func(x Move) bool { return x.PhoneID == phoneID })
	if i < 0 {
		return nil
	}
	change(&ms[i])
	return s.write(ms)
}

// attempt pushes one freshly sealed relay_update and records the result.
// The move is stored before the push: a fast phone can answer with its
// phone_update (which completes the move) before the push call returns, and
// that answer must find the move and must not be undone afterwards.
func attempt(ctx context.Context, id *proto.Identity, moves *Store, m Move, reply msg.Reply, push PushFunc, now time.Time) (Outcome, error) {
	env, err := Seal(id, m, reply, now)
	if err != nil {
		_ = moves.Remove(m.PhoneID)
		return NeedsRepair, err
	}
	if err := moves.Put(m); err != nil {
		return Pending, err
	}
	err = push(ctx, m.ViaRelays(), m.phone(), env)
	switch {
	case err == nil && m.To == "":
		return Done, moves.Remove(m.PhoneID)
	case err == nil:
		return Pushed, moves.update(m.PhoneID, func(x *Move) {
			x.Pushed, x.LastError = true, ""
			x.Attempts++
		})
	case Final(err):
		_ = moves.Remove(m.PhoneID)
		return NeedsRepair, err
	}
	reason := err.Error()
	if uerr := moves.update(m.PhoneID, func(x *Move) {
		x.Attempts++
		x.LastError = reason
	}); uerr != nil {
		return Pending, uerr
	}
	return Pending, err
}

// Start moves every phone from relay list `from` to `to` (empty = none;
// primary first). A phone that supports backup relays (§6.8) is told about
// any change of the list; any other phone only about a new primary, as in v1.
// A phone with an unconfirmed earlier move is pushed through the relays it
// was on before that move (and, once that move was pushed, the ones it was
// told about). Phones without a grant, or with no relay to push through,
// cannot be told.
func Start(ctx context.Context, id *proto.Identity, phones []store.Phone, moves *Store, from, to []string,
	reply msg.Reply, push PushFunc, now time.Time) ([]Result, error) {
	var out []Result
	for _, p := range phones {
		r, err := startOne(ctx, id, p, moves, from, to, false, reply, push, now)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Tell sends one phone that supports backup relays the current list `relays`
// even though it did not change (§6.8: right after pairing, or when the phone
// newly announces the feature). It is pushed through that same list.
func Tell(ctx context.Context, id *proto.Identity, p store.Phone, moves *Store, relays []string,
	reply msg.Reply, push PushFunc, now time.Time) (Result, error) {
	return startOne(ctx, id, p, moves, relays, relays, true, reply, push, now)
}

func startOne(ctx context.Context, id *proto.Identity, p store.Phone, moves *Store, from, to []string, force bool,
	reply msg.Reply, push PushFunc, now time.Time) (Result, error) {
	list := p.Supports(msg.FeatureRelays)
	same := func(a, b []string) bool { return sameRelay(first(a), first(b)) }
	if list {
		same = sameList
	}
	prev, had, err := moves.Get(p.ID)
	if err != nil {
		return Result{}, err
	}
	via := from
	switch {
	case had && !prev.Pushed:
		via = prev.ViaRelays()
		if same(via, to) && !force {
			// Back to the relays the phone never left.
			_ = moves.Remove(p.ID)
			return Result{Phone: p, Outcome: Done}, nil
		}
	case had:
		if same(prev.ToRelays(), to) && !force {
			// Told already; still waiting for its phone_update.
			return Result{Phone: p, Outcome: Unchanged}, nil
		}
		via = mergeLists(prev.ViaRelays(), prev.ToRelays())
	case same(from, to) && !force:
		return Result{Phone: p, Outcome: Unchanged}, nil
	}
	if p.Grant == nil || len(via) == 0 {
		_ = moves.Remove(p.ID)
		return Result{Phone: p, Outcome: NeedsRepair}, nil
	}
	m := Move{PhoneID: p.ID, Name: p.Name, KEM: p.KEM, Sig: p.Sig, Grant: p.Grant, List: list, Created: now.UTC()}
	m.Via, m.ViaBackups = splitList(via)
	m.To, m.ToBackups = splitList(to)
	o, err := attempt(ctx, id, moves, m, reply, push, now)
	return Result{Phone: p, Outcome: o, Err: err}, nil
}

// RetryAll re-pushes moves the old relay has not accepted yet (daemon start,
// relay reconnect, periodically) and drops moves older than MaxAge, pushed or
// not.
func RetryAll(ctx context.Context, id *proto.Identity, moves *Store, reply msg.Reply, push PushFunc, now time.Time,
	log *slog.Logger) (pushed, done, failed, pending int) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ms, err := moves.List()
	if err != nil {
		log.Warn("cannot read relay moves", "err", err)
		return
	}
	for _, m := range ms {
		if now.Sub(m.Created) > MaxAge {
			_ = moves.Remove(m.PhoneID)
			log.Warn("giving up moving a phone to the new relay; pair it again", "phone", m.Name, "to", m.To, "pushed", m.Pushed)
			failed++
			continue
		}
		if m.Pushed {
			continue
		}
		switch o, err := attempt(ctx, id, moves, m, reply, push, now); o {
		case Pushed:
			log.Info("told the phone about the new relay", "phone", m.Name, "to", m.To)
			pushed++
		case Done:
			log.Info("told the phone this desktop no longer uses a relay", "phone", m.Name)
			done++
		case NeedsRepair:
			log.Warn("the old relay no longer reaches the phone; pair it again", "phone", m.Name, "err", err)
			failed++
		default:
			pending++
		}
	}
	return
}
