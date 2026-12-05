package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func newClock() *clock { return &clock{t: time.Unix(1764800000, 0)} }

func TestBucketBurstThenRate(t *testing.T) {
	c := newClock()
	b := NewBucket(10, 20, c.t) // 10/s, burst 20
	for i := range 20 {
		if ok, _ := b.Allow(c.now()); !ok {
			t.Fatalf("burst request %d refused", i)
		}
	}
	ok, wait := b.Allow(c.now())
	if ok || wait <= 0 || wait > 100*time.Millisecond {
		t.Fatalf("21st: ok=%v wait=%v", ok, wait)
	}
	c.add(100 * time.Millisecond) // one token
	if ok, _ := b.Allow(c.now()); !ok {
		t.Fatal("token should have refilled")
	}
	if ok, _ := b.Allow(c.now()); ok {
		t.Fatal("only one token refilled")
	}
	c.add(time.Hour) // refill caps at burst
	n := 0
	for {
		if ok, _ := b.Allow(c.now()); !ok {
			break
		}
		n++
	}
	if n != 20 {
		t.Fatalf("refill above burst: %d", n)
	}
}

func TestBucketClockGoingBackwards(t *testing.T) {
	c := newClock()
	b := NewBucket(1, 1, c.t)
	b.Allow(c.now())
	if ok, _ := b.Allow(c.now().Add(-time.Hour)); ok {
		t.Fatal("going back in time must not mint tokens")
	}
}

func limiter(c *clock) *Limiter {
	return NewLimiter(Config{Rate: 10, Burst: 20, FailLimit: 10, FailWindow: time.Minute, Lockout: 5 * time.Minute,
		IdleTTL: 10 * time.Minute, MaxEntries: 100, Now: c.now})
}

func TestLimiterPerKey(t *testing.T) {
	c := newClock()
	l := limiter(c)
	for range 20 {
		l.Allow("a")
	}
	if ok, retry := l.Allow("a"); ok || retry <= 0 {
		t.Fatalf("a should be throttled: %v %v", ok, retry)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b has its own bucket")
	}
}

func TestAuthFailureLockoutAndExpiry(t *testing.T) {
	c := newClock()
	l := limiter(c)
	for i := range 9 {
		l.Fail("ip")
		if ok, _ := l.Allow("ip"); !ok {
			t.Fatalf("locked after %d failures", i+1)
		}
	}
	l.Fail("ip") // 10th failure within the minute
	ok, retry := l.Allow("ip")
	if ok || retry != 5*time.Minute {
		t.Fatalf("lockout: ok=%v retry=%v", ok, retry)
	}
	c.add(4 * time.Minute)
	if ok, retry := l.Allow("ip"); ok || retry != time.Minute {
		t.Fatalf("still locked: %v %v", ok, retry)
	}
	c.add(time.Minute + time.Second)
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("lockout should have expired")
	}
	// The failure count restarted: one more failure does not re-lock.
	l.Fail("ip")
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("re-locked too early")
	}
}

func TestFailuresOutsideWindowDoNotAccumulate(t *testing.T) {
	c := newClock()
	l := limiter(c)
	for range 9 {
		l.Fail("ip")
	}
	c.add(61 * time.Second)
	for range 9 {
		l.Fail("ip")
	}
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("failures from an old window must not count")
	}
}

func TestEvictionIdleAndHardCap(t *testing.T) {
	c := newClock()
	l := limiter(c)
	for i := range 50 {
		l.Allow(fmt.Sprint("idle-", i))
	}
	c.add(11 * time.Minute)
	l.Allow("fresh")
	if n := l.Len(); n != 1 {
		t.Fatalf("idle entries not evicted: %d", n)
	}
	// Hard cap: never more than MaxEntries, newest kept.
	for i := range 250 {
		c.add(time.Millisecond)
		l.Allow(fmt.Sprint("flood-", i))
	}
	if n := l.Len(); n > 100 {
		t.Fatalf("cap exceeded: %d", n)
	}
	if !l.has("flood-249") {
		t.Fatal("newest entry evicted")
	}
}

func TestLockedEntrySurvivesIdleEviction(t *testing.T) {
	c := newClock()
	l := limiter(c)
	for range 10 {
		l.Fail("attacker")
	}
	c.add(4 * time.Minute) // idle TTL is 10m, so only lockout matters here
	l.Allow("other")
	if ok, _ := l.Allow("attacker"); ok {
		t.Fatal("attacker forgotten while locked")
	}
}

func TestConcurrent(t *testing.T) {
	l := NewLimiter(Config{Rate: 1000, Burst: 1000, MaxEntries: 10})
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 100 {
				l.Allow(fmt.Sprint(i, "-", j%20))
				l.Fail(fmt.Sprint(i))
			}
		}()
	}
	wg.Wait()
	if l.Len() > 10 {
		t.Fatalf("cap exceeded: %d", l.Len())
	}
}

func (l *Limiter) has(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.m[key]
	return ok
}
