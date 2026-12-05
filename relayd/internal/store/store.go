// Package store persists what a relay keeps (PROTOCOL.md §6.7): phone
// registrations and grant revocations. Nothing else is stored.
package store

import (
	"bytes"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	// ErrNotFound: no registration for that phone id.
	ErrNotFound = errors.New("store: phone not registered")
	// ErrTokenTaken: the APNs token belongs to another phone id (409).
	ErrTokenTaken = errors.New("store: token registered to another phone")
	// ErrKeyMismatch: the phone id was first registered with another key.
	// Self-certifying ids make this unreachable through the API, but the
	// store enforces the TOFU rule anyway.
	ErrKeyMismatch = errors.New("store: phone registered with a different key")
)

// Phone is one registration.
type Phone struct {
	ID      string    `json:"id"`
	SigPub  []byte    `json:"sig_pub"`
	Token   string    `json:"token"`
	Env     string    `json:"env"`
	Topic   string    `json:"topic"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
}

// Store is implemented by Memory (tests) and Bolt (production).
type Store interface {
	// Register creates or refreshes p.ID. The first registration fixes
	// SigPub and Created; later calls update token, env, topic and Updated.
	Register(p Phone) (Phone, error)
	// TakeToken registers p after deleting whichever other phone holds
	// p.Token, with its revocations (a confirmed §6.5 claim).
	TakeToken(p Phone) (Phone, error)
	Phone(id string) (Phone, error)
	// TokenOwner returns the id of the registered phone holding token, or
	// "" if none (a stale index entry counts as none).
	TokenOwner(token string) (string, error)
	// DeletePhone removes the registration and the phone's revocations.
	DeletePhone(id string) error
	// DeletePhoneIfToken removes the registration only if it still has
	// token (after APNs says the token is gone). Revocations are kept and
	// stamped with the registration's last refresh, so Sweep removes them
	// 180 days after it.
	DeletePhoneIfToken(id, token string) (bool, error)
	// Revoke rejects phone's grants for desktop with iat < before. The
	// highest before wins.
	Revoke(phone, desktop string, before int64, now time.Time) error
	// RevokedBefore returns the revocation bound, 0 if none.
	RevokedBefore(phone, desktop string) (int64, error)
	// Sweep deletes registrations not refreshed since cutoff, and
	// revocations older than cutoff whose phone is not registered. It
	// returns the number of registrations deleted.
	Sweep(cutoff time.Time) (int, error)
	Close() error
}

type revocation struct {
	Before  int64     `json:"before"`
	Updated time.Time `json:"updated"`
}

// Memory is an in-memory Store.
type Memory struct {
	mu     sync.Mutex
	phones map[string]Phone
	tokens map[string]string
	revs   map[string]map[string]revocation
}

func NewMemory() *Memory {
	return &Memory{phones: map[string]Phone{}, tokens: map[string]string{}, revs: map[string]map[string]revocation{}}
}

// merge applies the registration rules to the stored value (if any).
func merge(old *Phone, p Phone, holder string) (Phone, error) {
	if holder != "" && holder != p.ID {
		return Phone{}, ErrTokenTaken
	}
	if old != nil {
		if !bytes.Equal(old.SigPub, p.SigPub) {
			return Phone{}, ErrKeyMismatch
		}
		p.Created = old.Created
	} else {
		p.Created = p.Updated
	}
	return p, nil
}

func (m *Memory) Register(p Phone) (Phone, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.registerLocked(p)
}

func (m *Memory) registerLocked(p Phone) (Phone, error) {
	var old *Phone
	if o, ok := m.phones[p.ID]; ok {
		old = &o
	}
	np, err := merge(old, p, m.tokens[p.Token])
	if err != nil {
		return Phone{}, err
	}
	if old != nil && old.Token != np.Token {
		delete(m.tokens, old.Token)
	}
	np.SigPub = bytes.Clone(np.SigPub)
	m.phones[np.ID] = np
	m.tokens[np.Token] = np.ID
	return np, nil
}

func (m *Memory) TakeToken(p Phone) (Phone, error) {
	m.mu.Lock()
	if holder, ok := m.tokens[p.Token]; ok && holder != p.ID {
		if old, ok := m.phones[p.ID]; ok && !bytes.Equal(old.SigPub, p.SigPub) {
			m.mu.Unlock()
			return Phone{}, ErrKeyMismatch
		}
		m.deleteLocked(holder)
		delete(m.tokens, p.Token)
		delete(m.revs, holder)
	}
	defer m.mu.Unlock()
	return m.registerLocked(p)
}

func (m *Memory) Phone(id string) (Phone, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.phones[id]
	if !ok {
		return Phone{}, ErrNotFound
	}
	p.SigPub = bytes.Clone(p.SigPub)
	return p, nil
}

func (m *Memory) deleteLocked(id string) bool {
	p, ok := m.phones[id]
	if !ok {
		return false
	}
	delete(m.phones, id)
	if m.tokens[p.Token] == id {
		delete(m.tokens, p.Token)
	}
	return true
}

func (m *Memory) DeletePhone(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteLocked(id)
	delete(m.revs, id)
	return nil
}

func (m *Memory) DeletePhoneIfToken(id, token string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.phones[id]
	if !ok || p.Token != token {
		return false, nil
	}
	for d, rv := range m.revs[id] {
		if rv.Updated.Before(p.Updated) {
			rv.Updated = p.Updated
			m.revs[id][d] = rv
		}
	}
	return m.deleteLocked(id), nil
}

func (m *Memory) TokenOwner(token string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.tokens[token]
	if p, ok := m.phones[id]; !ok || p.Token != token {
		return "", nil
	}
	return id, nil
}

func (m *Memory) Revoke(phone, desktop string, before int64, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.revs[phone]
	if r == nil {
		r = map[string]revocation{}
		m.revs[phone] = r
	}
	cur := r[desktop]
	if before > cur.Before {
		cur.Before = before
	}
	cur.Updated = now
	r[desktop] = cur
	return nil
}

func (m *Memory) RevokedBefore(phone, desktop string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revs[phone][desktop].Before, nil
}

func (m *Memory) Sweep(cutoff time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0)
	for id, p := range m.phones {
		if p.Updated.Before(cutoff) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		m.deleteLocked(id)
	}
	for phone, r := range m.revs {
		if _, ok := m.phones[phone]; ok {
			continue
		}
		for d, rv := range r {
			if rv.Updated.Before(cutoff) {
				delete(r, d)
			}
		}
		if len(r) == 0 {
			delete(m.revs, phone)
		}
	}
	return len(ids), nil
}

func (m *Memory) Close() error { return nil }
