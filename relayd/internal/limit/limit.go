// Package limit implements keyed token-bucket rate limiting for relayd
// (PROTOCOL.md §6.6). Buckets start full, refill continuously at Rate/Per
// and hold at most Burst tokens.
package limit

import (
	"math"
	"sync"
	"time"
)

// Rule is one limit: Rate requests per Per, with bursts of up to Burst.
// The zero Rule disables limiting.
type Rule struct {
	Rate  float64
	Per   time.Duration
	Burst int
}

// Enabled reports whether the rule limits anything.
func (r Rule) Enabled() bool { return r.Rate > 0 && r.Per > 0 && r.Burst > 0 }

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter tracks one bucket per key.
type Limiter struct {
	rule    Rule
	perSec  float64
	now     func() time.Time
	mu      sync.Mutex
	buckets map[string]*bucket
}

// New creates a limiter for rule. now defaults to time.Now.
func New(rule Rule, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	l := &Limiter{rule: rule, now: now, buckets: map[string]*bucket{}}
	if rule.Enabled() {
		l.perSec = rule.Rate / rule.Per.Seconds()
	}
	return l
}

// Allow takes one token for key. When none is left it reports false and how
// long until one is available, rounded up to whole seconds (for Retry-After).
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if !l.rule.Enabled() {
		return true, 0
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(l.rule.Burst), last: now}
		l.buckets[key] = b
	}
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := (1 - b.tokens) / l.perSec
	secs := math.Ceil(wait - 1e-9)
	if secs < 1 {
		secs = 1
	}
	return false, time.Duration(secs) * time.Second
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = math.Min(float64(l.rule.Burst), b.tokens+el*l.perSec)
	}
	b.last = now
}

// GC forgets buckets that have refilled completely; they are
// indistinguishable from new ones.
func (l *Limiter) GC() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= float64(l.rule.Burst) {
			delete(l.buckets, k)
		}
	}
}

// Len is the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
