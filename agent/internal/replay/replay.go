// Package replay is the (from, kind, id) replay cache from PROTOCOL.md §3.3.
package replay

import (
	"sync"
	"time"
)

// DefaultTTL is the replay window required by the protocol.
const DefaultTTL = 10 * time.Minute

type key struct{ from, kind, id string }

// Cache remembers recently seen envelope tuples.
type Cache struct {
	ttl       time.Duration
	now       func() time.Time
	mu        sync.Mutex
	seen      map[key]time.Time
	lastPrune time.Time
}

// New creates a cache; now may be nil (time.Now).
func New(ttl time.Duration, now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{ttl: ttl, now: now, seen: map[key]time.Time{}}
}

// Check records the tuple and reports whether it is fresh (true) or a replay
// seen within the TTL (false).
func (c *Cache) Check(from, kind, id string) bool {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
	k := key{from, kind, id}
	if t, ok := c.seen[k]; ok && now.Sub(t) < c.ttl {
		return false
	}
	c.seen[k] = now
	return true
}

// Len returns the number of live entries (for tests / metrics).
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

func (c *Cache) pruneLocked(now time.Time) {
	if now.Sub(c.lastPrune) < c.ttl/10 {
		return
	}
	c.lastPrune = now
	for k, t := range c.seen {
		if now.Sub(t) >= c.ttl {
			delete(c.seen, k)
		}
	}
}
