package server

import (
	"sync"
	"time"

	"github.com/leros1337/silo/proto/go/relayapi"
)

type stashEntry struct {
	id      string
	body    []byte
	expires time.Time
}

// stash holds large sealed sign_requests for the §6.3 fetch path: 120 s
// TTL, at most 16 per desktop (oldest evicted), not deleted on read, and a
// global byte cap so one process cannot be filled up.
type stash struct {
	mu       sync.Mutex
	m        map[string][]stashEntry // desktop -> entries, oldest first
	bytes    int
	maxBytes int
}

func newStash(maxBytes int) *stash { return &stash{m: map[string][]stashEntry{}, maxBytes: maxBytes} }

func (s *stash) liveLocked(desktop string, now time.Time) []stashEntry {
	list := s.m[desktop]
	live := list[:0]
	for _, e := range list {
		if now.Before(e.expires) {
			live = append(live, e)
		} else {
			s.bytes -= len(e.body)
		}
	}
	if len(live) == 0 {
		delete(s.m, desktop)
		return nil
	}
	s.m[desktop] = live
	return live
}

// put stores body under (desktop, id). It reports false when the global
// byte cap is reached.
func (s *stash) put(desktop, id string, body []byte, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.liveLocked(desktop, now)
	kept := make([]stashEntry, 0, len(list)+1)
	freed := 0
	for _, e := range list {
		if e.id == id {
			freed += len(e.body)
			continue
		}
		kept = append(kept, e)
	}
	for len(kept) >= relayapi.StashMaxPerDesktop {
		freed += len(kept[0].body)
		kept = kept[1:]
	}
	if s.bytes-freed+len(body) > s.maxBytes {
		return false
	}
	s.bytes += len(body) - freed
	s.m[desktop] = append(kept, stashEntry{id: id, body: body, expires: now.Add(relayapi.StashTTL)})
	return true
}

func (s *stash) get(desktop, id string, now time.Time) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.liveLocked(desktop, now) {
		if e.id == id {
			return e.body, true
		}
	}
	return nil, false
}

func (s *stash) gc(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for d := range s.m {
		s.liveLocked(d, now)
	}
}
