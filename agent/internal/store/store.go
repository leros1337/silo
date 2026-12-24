// Package store persists paired phones and their SSH keys (phones.json).
//
// The daemon is the writer; CLI processes (pair, status, keys) read the same
// file. Writes are atomic (temp + rename) and every read re-stats the file and
// reloads it when another process replaced it.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/leros1337/silo/agent/internal/fsutil"
	"github.com/leros1337/silo/proto/go/msg"
	"github.com/leros1337/silo/proto/go/proto"
)

// Key is one SSH public key held by a phone.
type Key struct {
	Name   string    `json:"name"`
	Blob   proto.B64 `json:"blob"`
	Policy string    `json:"policy"`
	// Timed marks a "Face ID, then timed" key (§4.4); Policy is then "presence".
	Timed bool `json:"timed,omitempty"`
	// Storage is "" (Secure Enclave) or msg.StorageSoftware.
	Storage string `json:"storage,omitempty"`
}

// Software reports whether this is a software (extractable) key (§8.2).
func (k Key) Software() bool { return msg.IsSoftware(k.Storage) }

// Phone is a paired phone.
type Phone struct {
	ID   string    `json:"id"`
	Name string    `json:"name"`
	KEM  proto.B64 `json:"kem"`
	Sig  proto.B64 `json:"sig"`
	// Grant is the phone's push grant for this desktop (§6.5); nil when the
	// phone could not register with a relay.
	Grant    *msg.Grant `json:"grant,omitempty"`
	Keys     []Key      `json:"keys"`
	PairedAt time.Time  `json:"paired_at"`
	// Features are the optional protocol features the phone announced.
	Features []string `json:"features,omitempty"`
}

// Supports reports whether the phone announced feature f (e.g. msg.FeatureAction).
func (p Phone) Supports(f string) bool { return msg.HasFeature(p.Features, f) }

// Peer returns the phone's public transport keys.
func (p Phone) Peer() (*proto.Peer, error) { return proto.NewPeer(p.KEM, p.Sig) }

func (p Phone) clone() Phone {
	p.Keys = slices.Clone(p.Keys)
	p.Features = slices.Clone(p.Features)
	if p.Grant != nil {
		g := *p.Grant
		g.Sig = slices.Clone(g.Sig)
		p.Grant = &g
	}
	return p
}

// legacyFields are phone-record fields from before relay grants (the APNs
// token); records carrying them are rewritten without them on load.
var legacyFields = []string{"apns", "apns_env"}

func hasLegacyFields(raw []byte) bool {
	var f struct {
		Phones []map[string]json.RawMessage `json:"phones"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return false
	}
	for _, p := range f.Phones {
		for _, k := range legacyFields {
			if _, ok := p[k]; ok {
				return true
			}
		}
	}
	return false
}

type file struct {
	Phones []Phone `json:"phones"`
}

// Store is a concurrency-safe view of phones.json.
type Store struct {
	path   string
	mu     sync.Mutex
	phones []Phone
	stat   fs.FileInfo // nil when the file did not exist at last load
}

// Open loads path (a missing file is an empty store).
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the backing file.
func (s *Store) Path() string { return s.path }

// Reload re-reads the file unconditionally.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *Store) loadLocked() error {
	st, err := os.Stat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		s.phones, s.stat = nil, nil
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := fsutil.ReadFile(s.path)
	if err != nil {
		return err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.phones, s.stat = f.Phones, st
	if hasLegacyFields(raw) {
		// Unknown fields were dropped by Unmarshal; persist that.
		return s.saveLocked(f.Phones)
	}
	return nil
}

// refreshLocked reloads when the file was replaced since the last load. A
// failed reload keeps the last good state.
func (s *Store) refreshLocked() {
	st, err := os.Stat(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if s.stat != nil {
			s.phones, s.stat = nil, nil
		}
		return
	case err != nil:
		return
	}
	if s.stat != nil && os.SameFile(s.stat, st) && st.ModTime().Equal(s.stat.ModTime()) && st.Size() == s.stat.Size() {
		return
	}
	_ = s.loadLocked()
}

// Phones returns a copy of all paired phones.
func (s *Store) Phones() []Phone {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	out := make([]Phone, len(s.phones))
	for i, p := range s.phones {
		out[i] = p.clone()
	}
	return out
}

// Get returns the phone with id.
func (s *Store) Get(id string) (Phone, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	for _, p := range s.phones {
		if p.ID == id {
			return p.clone(), true
		}
	}
	return Phone{}, false
}

// FindKey returns the phone owning an SSH public key blob.
func (s *Store) FindKey(blob []byte) (Phone, Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	for _, p := range s.phones {
		for _, k := range p.Keys {
			if bytes.Equal(k.Blob, blob) {
				return p.clone(), k, true
			}
		}
	}
	return Phone{}, Key{}, false
}

// Put inserts or replaces a phone by id and persists the store.
func (s *Store) Put(p Phone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.path)
	if err != nil {
		return err
	}
	defer unlock()
	s.refreshLocked()
	next := slices.Clone(s.phones)
	i := slices.IndexFunc(next, func(q Phone) bool { return q.ID == p.ID })
	if i >= 0 {
		next[i] = p.clone()
	} else {
		next = append(next, p.clone())
	}
	return s.saveLocked(next)
}

// Remove deletes a phone; it reports whether it existed.
func (s *Store) Remove(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := fsutil.Lock(s.path)
	if err != nil {
		return false, err
	}
	defer unlock()
	s.refreshLocked()
	next := slices.DeleteFunc(slices.Clone(s.phones), func(q Phone) bool { return q.ID == id })
	if len(next) == len(s.phones) {
		return false, nil
	}
	return true, s.saveLocked(next)
}

func (s *Store) saveLocked(phones []Phone) error {
	if phones == nil {
		phones = []Phone{}
	}
	raw, err := json.MarshalIndent(file{Phones: phones}, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(s.path, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	s.phones = phones
	if st, err := os.Stat(s.path); err == nil {
		s.stat = st
	}
	return nil
}
