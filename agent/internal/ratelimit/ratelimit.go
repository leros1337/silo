// Package ratelimit provides a token bucket and a bounded per-key limiter
// with an auth-failure lockout. Clocks are injected for tests.
package ratelimit

import (
	"sync"
	"time"
)

// Bucket is a token bucket. It is not safe for concurrent use on its own.
type Bucket struct {
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

// NewBucket starts full.
func NewBucket(rate, burst float64, now time.Time) *Bucket {
	return &Bucket{rate: rate, burst: burst, tokens: burst, last: now}
}

// Allow takes one token if available; otherwise it reports how long until
// one is.
func (b *Bucket) Allow(now time.Time) (bool, time.Duration) {
	if dt := now.Sub(b.last); dt > 0 {
		b.tokens = min(b.burst, b.tokens+dt.Seconds()*b.rate)
		b.last = now
	}
	if b.tokens >= 1-1e-9 {
		b.tokens--
		return true, 0
	}
	if b.rate <= 0 {
		return false, time.Hour
	}
	return false, time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
}

// Config configures a Limiter. Zero values get the defaults in brackets.
type Config struct {
	Rate       float64       // per-key requests per second [10]
	Burst      float64       // [20]
	FailLimit  int           // failures within FailWindow that trigger a lockout [10]
	FailWindow time.Duration // [1m]
	Lockout    time.Duration // [5m]
	IdleTTL    time.Duration // forget keys idle this long (unless locked) [10m]
	MaxEntries int           // hard cap on tracked keys [4096]
	Now        func() time.Time
}

type entry struct {
	bucket      *Bucket
	fails       int
	failStart   time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

// Limiter is a per-key (per remote IP) token bucket plus failure lockout.
type Limiter struct {
	c         Config
	mu        sync.Mutex
	m         map[string]*entry
	lastSweep time.Time
}

// NewLimiter applies defaults.
func NewLimiter(c Config) *Limiter {
	if c.Rate <= 0 {
		c.Rate = 10
	}
	if c.Burst <= 0 {
		c.Burst = 20
	}
	if c.FailLimit <= 0 {
		c.FailLimit = 10
	}
	if c.FailWindow <= 0 {
		c.FailWindow = time.Minute
	}
	if c.Lockout <= 0 {
		c.Lockout = 5 * time.Minute
	}
	if c.IdleTTL <= 0 {
		c.IdleTTL = 10 * time.Minute
	}
	if c.MaxEntries <= 0 {
		c.MaxEntries = 4096
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Limiter{c: c, m: map[string]*entry{}}
}

// Allow reports whether key may proceed; if not, after how long to retry.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	now := l.c.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.getLocked(key, now)
	if now.Before(e.lockedUntil) {
		return false, e.lockedUntil.Sub(now)
	}
	return e.bucket.Allow(now)
}

// Fail records an authentication / protocol failure for key.
func (l *Limiter) Fail(key string) {
	now := l.c.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.getLocked(key, now)
	if now.Sub(e.failStart) > l.c.FailWindow {
		e.fails, e.failStart = 0, now
	}
	e.fails++
	if e.fails >= l.c.FailLimit {
		e.lockedUntil = now.Add(l.c.Lockout)
		e.fails, e.failStart = 0, now
	}
}

// Len is the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

func (l *Limiter) getLocked(key string, now time.Time) *entry {
	if e, ok := l.m[key]; ok {
		e.lastSeen = now
		return e
	}
	if now.Sub(l.lastSweep) >= l.c.IdleTTL/10 || len(l.m) >= l.c.MaxEntries {
		l.sweepLocked(now)
	}
	for len(l.m) >= l.c.MaxEntries {
		l.evictOldestLocked(now)
	}
	e := &entry{bucket: NewBucket(l.c.Rate, l.c.Burst, now), failStart: now, lastSeen: now}
	l.m[key] = e
	return e
}

func (l *Limiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	for k, e := range l.m {
		if now.Sub(e.lastSeen) >= l.c.IdleTTL && !now.Before(e.lockedUntil) {
			delete(l.m, k)
		}
	}
}

// evictOldestLocked drops the least recently seen key, preferring unlocked ones.
func (l *Limiter) evictOldestLocked(now time.Time) {
	var victim string
	var vSeen time.Time
	vLocked := true
	for k, e := range l.m {
		locked := now.Before(e.lockedUntil)
		if victim == "" || (vLocked && !locked) || (locked == vLocked && e.lastSeen.Before(vSeen)) {
			victim, vSeen, vLocked = k, e.lastSeen, locked
		}
	}
	delete(l.m, victim)
}
